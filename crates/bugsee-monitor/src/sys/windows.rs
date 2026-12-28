//
//  windows.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Spawn and reap on Windows.
//!
//! The monitor is created with `CreateProcessW` and a `STARTUPINFOEX` whose
//! `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` names exactly the handles it is to inherit:
//! the read end of the token pipe, the write end of the ready pipe, a duplicate of
//! the host's own process handle (so the exit wait and the identity check never
//! open the host by a bare pid) and three `NUL` standard handles. Nothing else the
//! host has open, in particular redirected output pipes, files and sockets, reaches
//! a monitor that outlives the host. `std::process::Command` cannot do this and is
//! not used here.
//!
//! The ready pipe's write end is in the list too, which the design's list does not
//! name: it carries the monitor's confirmation, sent after the endpoint is bound.
//!
//! The handles the child needs are inheritable and are closed in the parent as soon
//! as `CreateProcessW` returns. Until then, another thread of the host that starts
//! a process with `bInheritHandles` and no handle list of its own could inherit
//! them, so the window is kept short: the parent's own ends (the lifeline and the
//! ready reader) are never inheritable, and the work between creating the
//! inheritable handles and the call is only building strings and the attribute
//! list.
//!
//! **Job object.** The child is created suspended and put in a job object created
//! with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, so that the handshake deadline's
//! `kill_tree` ends it and everything it started (a re-exec host whose `main` did
//! not divert runs the application again, which can start workers) with one call
//! of `TerminateJobObject`. Once the monitor confirms its role the kill-on-close
//! limit is cleared and the host's job handle closed: a monitor must outlive its
//! host, and a kill-on-close job would end it the moment the host died.
//!
//! A host that already runs in a job hands it to the monitor. What to do about
//! that is decided in `jobplan`: ask to break away when the host's job allows it,
//! and otherwise stay inside it.
//!
//! The host also keeps the write end of the token pipe: when it closes it (or dies)
//! the monitor sees the pipe break, which is how a monitor is told "finish" without
//! a host exit.

use std::ffi::{c_void, OsString};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, ERROR_ACCESS_DENIED, HANDLE,
    INVALID_HANDLE_VALUE, TRUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileType, ReadFile, WriteFile, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_TYPE_PIPE, OPEN_EXISTING,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JobObjectExtendedLimitInformation,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
};
use windows_sys::Win32::System::Pipes::{CreatePipe, PeekNamedPipe};
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess,
    GetProcessId, InitializeProcThreadAttributeList, ResumeThread, SetPriorityClass,
    TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject, CREATE_BREAKAWAY_FROM_JOB,
    CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST, NORMAL_PRIORITY_CLASS,
    PROCESS_INFORMATION, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW,
};

use crate::jobplan::{self, JobPlan};
use crate::role::{RoleEnv, ROLE_ENV};
use crate::spawn::{ExitStatus, Ready, SpawnPath, MAX_WAIT};

const LIMIT_KILL_ON_JOB_CLOSE: u32 = jobplan::LIMIT_KILL_ON_JOB_CLOSE;

const SYNCHRONIZE: u32 = 0x0010_0000;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;

pub(crate) struct SpawnPlan {
    pub exe: PathBuf,
    pub args: Vec<OsString>,
    pub env_template: RoleEnv,
    pub frame: Vec<u8>,
    #[allow(dead_code)]
    pub force_fallback: bool,
}

/// An owned handle, closed on drop.
struct Handle(HANDLE);

// SAFETY: a kernel handle value may be used and closed from any thread.
unsafe impl Send for Handle {}

impl Handle {
    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: a handle this value owns, closed once.
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn last_error() -> io::Error {
    io::Error::last_os_error()
}

fn sa_inheritable() -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: TRUE,
    }
}

/// A pipe, neither end inheritable.
fn pipe() -> io::Result<(Handle, Handle)> {
    let (mut r, mut w): (HANDLE, HANDLE) = (null_mut(), null_mut());
    // SAFETY: valid out-pointers; default attributes make both ends non-inheritable.
    if unsafe { CreatePipe(&mut r, &mut w, null(), 0) } == 0 {
        return Err(last_error());
    }
    Ok((Handle(r), Handle(w)))
}

/// An inheritable duplicate of a handle of ours.
fn dup_inheritable(h: &Handle) -> io::Result<Handle> {
    let mut out: HANDLE = null_mut();
    // SAFETY: duplicating a handle we own within this process.
    let ok = unsafe {
        let me = GetCurrentProcess();
        DuplicateHandle(me, h.raw(), me, &mut out, 0, TRUE, DUPLICATE_SAME_ACCESS)
    };
    if ok == 0 {
        return Err(last_error());
    }
    Ok(Handle(out))
}

fn open_nul() -> io::Result<Handle> {
    let sa = sa_inheritable();
    let name: Vec<u16> = "NUL\0".encode_utf16().collect();
    // SAFETY: a NUL-terminated name and a valid attributes struct.
    let h = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa,
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(last_error());
    }
    Ok(Handle(h))
}

fn write_all(h: HANDLE, buf: &[u8]) -> io::Result<()> {
    let mut written = 0u32;
    // SAFETY: a valid buffer and out-pointer; the pipe is not overlapped.
    let ok = unsafe { WriteFile(h, buf.as_ptr(), buf.len() as u32, &mut written, null_mut()) };
    if ok == 0 || written as usize != buf.len() {
        return Err(last_error());
    }
    Ok(())
}

/// Bytes waiting in a pipe, or `None` when its other end is closed and it is empty.
pub(super) fn pipe_available(h: HANDLE) -> Option<u32> {
    let mut avail = 0u32;
    // SAFETY: valid out-pointer; no data is read.
    let ok = unsafe { PeekNamedPipe(h, null_mut(), 0, null_mut(), &mut avail, null_mut()) };
    if ok == 0 {
        return None;
    }
    Some(avail)
}

fn wide(os: &std::ffi::OsStr) -> Vec<u16> {
    os.encode_wide().collect()
}

fn command_line(exe: &std::path::Path, args: &[OsString]) -> Vec<u16> {
    let mut line: Vec<u16> = Vec::new();
    line.push(b'"' as u16);
    line.extend(wide(exe.as_os_str()));
    line.push(b'"' as u16);
    for a in args {
        line.push(b' ' as u16);
        line.push(b'"' as u16);
        line.extend(wide(a));
        line.push(b'"' as u16);
    }
    line.push(0);
    line
}

/// The environment block: the host's variables, ours replaced, sorted the way
/// Windows documents.
fn environment_block(role_value: &str) -> Vec<u16> {
    let mut vars: Vec<(String, Vec<u16>)> = Vec::new();
    for (k, v) in std::env::vars_os() {
        // Windows names are case-insensitive: drop any spelling of ours.
        if k.to_string_lossy().eq_ignore_ascii_case(ROLE_ENV) {
            continue;
        }
        let mut entry = wide(&k);
        entry.push(b'=' as u16);
        entry.extend(wide(&v));
        vars.push((k.to_string_lossy().to_uppercase(), entry));
    }
    let mut ours = wide(std::ffi::OsStr::new(ROLE_ENV));
    ours.push(b'=' as u16);
    ours.extend(wide(std::ffi::OsStr::new(role_value)));
    vars.push((ROLE_ENV.to_uppercase(), ours));
    vars.sort_by(|a, b| a.0.cmp(&b.0));
    let mut block = Vec::new();
    for (_, e) in vars {
        block.extend(e);
        block.push(0);
    }
    block.push(0);
    block
}

/// The limit flags of the job this process is in, and whether it is in one.
fn host_job() -> (bool, Option<u32>) {
    let mut in_job = 0;
    // SAFETY: the current process pseudo handle, no job handle, a valid out-pointer.
    let ok = unsafe { IsProcessInJob(GetCurrentProcess(), null_mut(), &mut in_job) };
    if ok == 0 {
        // Unknown: treated as "in a job we cannot read" (ask to break away).
        return (true, None);
    }
    if in_job == 0 {
        return (false, None);
    }
    // SAFETY: zeroed is a valid out-buffer for this plain struct.
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: a null job handle names the caller's own job; the buffer is the size
    // passed.
    let ok = unsafe {
        QueryInformationJobObject(
            null_mut(),
            JobObjectExtendedLimitInformation,
            &mut info as *mut _ as *mut c_void,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            null_mut(),
        )
    };
    (
        true,
        (ok != 0).then_some(info.BasicLimitInformation.LimitFlags),
    )
}

/// A new job object that ends its processes when its last handle closes.
fn kill_on_close_job() -> io::Result<Handle> {
    // SAFETY: no attributes and no name.
    let job = unsafe { CreateJobObjectW(null(), null()) };
    if job.is_null() {
        return Err(last_error());
    }
    let job = Handle(job);
    set_job_limits(&job, LIMIT_KILL_ON_JOB_CLOSE)?;
    Ok(job)
}

fn set_job_limits(job: &Handle, flags: u32) -> io::Result<()> {
    // SAFETY: zeroed is a valid all-clear limit structure.
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    info.BasicLimitInformation.LimitFlags = flags;
    // SAFETY: a job handle we own and a buffer of the size passed.
    let ok = unsafe {
        SetInformationJobObject(
            job.raw(),
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const c_void,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    Ok(())
}

pub(crate) struct Child {
    process: Handle,
    pid: u32,
    ready: Option<Handle>,
    lifeline: Option<Handle>,
    status: Option<ExitStatus>,
    /// The job that ends the child and its descendants, until the handshake is
    /// over. `None` when it could not be made or joined (the deadline kill then
    /// reaches the child only).
    job: Option<Handle>,
}

pub(crate) fn spawn(plan: &SpawnPlan) -> io::Result<Child> {
    // Asked first: the window in which the handles below are inheritable stays short.
    let (in_job, flags) = host_job();
    let job_plan = jobplan::plan(in_job, flags);
    let (token_r0, token_w) = pipe()?;
    let (ready_r, ready_w0) = pipe()?;
    write_all(token_w.raw(), &plan.frame)?;

    let (nul_in, nul_out, nul_err) = (open_nul()?, open_nul()?, open_nul()?);

    let mut host: HANDLE = null_mut();
    // SAFETY: duplicating the current process into itself with an inheritable copy.
    let ok = unsafe {
        let me = GetCurrentProcess();
        DuplicateHandle(
            me,
            me,
            me,
            &mut host,
            SYNCHRONIZE | PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
            TRUE,
            0,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    let host = Handle(host);

    // Only the child's two ends are made inheritable, and the originals closed.
    let token_r = dup_inheritable(&token_r0)?;
    let ready_w = dup_inheritable(&ready_w0)?;
    drop((token_r0, ready_w0));

    let mut env = plan.env_template.clone();
    env.token = token_r.raw() as usize as u64;
    env.ready = ready_w.raw() as usize as u64;
    env.host = host.raw() as usize as u64;
    let role_value = env.render();

    // Exactly these, and no others, are inherited.
    let mut inherit: [HANDLE; 6] = [
        token_r.raw(),
        ready_w.raw(),
        host.raw(),
        nul_in.raw(),
        nul_out.raw(),
        nul_err.raw(),
    ];

    let mut size = 0usize;
    // SAFETY: the documented size query: it fails with `ERROR_INSUFFICIENT_BUFFER`
    // and sets `size`.
    unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size) };
    // 8-byte alignment for the list.
    let mut storage = vec![0u64; size.div_ceil(8).max(1)];
    let list = storage.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
    // SAFETY: `storage` is at least `size` bytes and outlives every use of `list`,
    // and `inherit` outlives `CreateProcessW` below.
    unsafe {
        if InitializeProcThreadAttributeList(list, 1, 0, &mut size) == 0 {
            return Err(last_error());
        }
    }
    struct ListGuard(LPPROC_THREAD_ATTRIBUTE_LIST);
    impl Drop for ListGuard {
        fn drop(&mut self) {
            // SAFETY: the list was initialised above and is deleted once.
            unsafe { DeleteProcThreadAttributeList(self.0) };
        }
    }
    let _guard = ListGuard(list);
    // SAFETY: the handle array lives until after the process is created.
    unsafe {
        if UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            inherit.as_mut_ptr() as *const c_void,
            size_of_val(&inherit),
            null_mut(),
            null(),
        ) == 0
        {
            return Err(last_error());
        }
    }

    // SAFETY: zeroed is a valid all-null `STARTUPINFOEXW`; the fields set below are
    // the ones the API reads.
    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = nul_in.raw();
    si.StartupInfo.hStdOutput = nul_out.raw();
    si.StartupInfo.hStdError = nul_err.raw();
    si.lpAttributeList = list;

    let exe = {
        let mut w = wide(plan.exe.as_os_str());
        w.push(0);
        w
    };
    let block = environment_block(&role_value);
    let breakaway = matches!(job_plan, JobPlan::Breakaway | JobPlan::TryBreakaway);
    let create = |extra: u32| -> io::Result<PROCESS_INFORMATION> {
        // The command line is writable memory the API may modify: fresh each time.
        let mut cmdline = command_line(&plan.exe, &plan.args);
        // SAFETY: zeroed `PROCESS_INFORMATION` is a valid out-parameter.
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: every pointer is valid and NUL-terminated where the API needs it,
        // and `si.StartupInfo` is the first member of the `STARTUPINFOEXW` it was
        // cast from.
        let ok = unsafe {
            CreateProcessW(
                exe.as_ptr(),
                cmdline.as_mut_ptr(),
                null(),
                null(),
                TRUE,
                EXTENDED_STARTUPINFO_PRESENT
                    | CREATE_UNICODE_ENVIRONMENT
                    | CREATE_NO_WINDOW
                    | CREATE_NEW_PROCESS_GROUP
                    // Suspended until it is in its job: nothing it does can start a
                    // process outside the job.
                    | CREATE_SUSPENDED
                    // Named, never left out: a child inherits an idle or below-normal
                    // class from its creator unless the flags say otherwise.
                    | NORMAL_PRIORITY_CLASS
                    | extra,
                block.as_ptr() as *const c_void,
                null(),
                &si.StartupInfo as *const STARTUPINFOW,
                &mut pi,
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        Ok(pi)
    };
    // Both breakaway plans fall back the same way: the limits may have been
    // unreadable (`TryBreakaway`) or may have changed since they were read. A parent
    // job that forbids breakaway does not refuse; the monitor just stays in it (see
    // `jobplan`).
    let pi = if breakaway {
        match create(CREATE_BREAKAWAY_FROM_JOB) {
            Ok(pi) => Ok(pi),
            // The job does not allow it after all (or its limits could not be
            // read, so it was only a try): stay inside it.
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => create(0),
            Err(e) => Err(e),
        }
    } else {
        create(0)
    }?;
    let (process, thread) = (Handle(pi.hProcess), Handle(pi.hThread));
    // The child has its own copies: ours close now, before the job work, so the
    // handles are inheritable for as short a time as possible.
    drop((token_r, ready_w, host, nul_in, nul_out, nul_err));
    // Into its own job, then let it run. A job that cannot be made or joined (a
    // system without nested jobs, a host job that forbids it) leaves the deadline
    // kill to reach the child alone: that is the weaker guarantee, not a failure.
    let job = kill_on_close_job().ok().filter(|job| {
        // SAFETY: both handles are ours and valid.
        unsafe { AssignProcessToJobObject(job.raw(), process.raw()) != 0 }
    });
    // SAFETY: the suspended primary thread of the process just created.
    if unsafe { ResumeThread(thread.raw()) } == u32::MAX {
        let e = last_error();
        // SAFETY: a process handle we own.
        unsafe { TerminateProcess(process.raw(), 1) };
        return Err(e);
    }
    drop(thread);
    Ok(Child {
        process,
        pid: pi.dwProcessId,
        ready: Some(ready_r),
        lifeline: Some(token_w),
        status: None,
        job,
    })
}

impl Drop for Child {
    fn drop(&mut self) {
        // The host is done with it: closing the lifeline tells it to finish.
        self.lifeline = None;
        let _ = self.wait_timeout(Duration::from_millis(100));
    }
}

impl Child {
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    pub(crate) fn path(&self) -> SpawnPath {
        SpawnPath::CreateProcess
    }

    pub(crate) fn await_ready(&mut self, deadline: Duration) -> Ready {
        let Some(ready) = self.ready.as_ref().map(Handle::raw) else {
            return Ready::Closed;
        };
        let end = Instant::now() + deadline.min(MAX_WAIT);
        let result = loop {
            match pipe_available(ready) {
                Some(n) if n > 0 => {
                    let mut b = [0u8; 1];
                    let mut got = 0u32;
                    // SAFETY: one byte is available; valid buffer and out-pointer.
                    let ok = unsafe { ReadFile(ready, b.as_mut_ptr(), 1, &mut got, null_mut()) };
                    break if ok != 0 && got == 1 && b[0] == b'R' {
                        Ready::Confirmed
                    } else {
                        Ready::Closed
                    };
                }
                Some(_) => {}
                None => break Ready::Closed,
            }
            if self.try_wait().is_some() {
                break Ready::Closed;
            }
            if Instant::now() >= end {
                break Ready::TimedOut;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        // A timed-out wait can be resumed; any other outcome is final.
        if !matches!(result, Ready::TimedOut) {
            self.ready = None;
        }
        result
    }

    pub(crate) fn try_wait(&mut self) -> Option<ExitStatus> {
        if self.status.is_some() {
            return self.status;
        }
        // SAFETY: a process handle we own.
        let r = unsafe { WaitForSingleObject(self.process.raw(), 0) };
        if r == WAIT_OBJECT_0 {
            let mut code = 0u32;
            // SAFETY: valid out-pointer.
            let ok = unsafe { GetExitCodeProcess(self.process.raw(), &mut code) };
            let s = if ok != 0 {
                ExitStatus::Code(code as i32)
            } else {
                ExitStatus::Unknown
            };
            self.status = Some(s);
            return self.status;
        }
        None
    }

    pub(crate) fn wait_timeout(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let ms = timeout.min(MAX_WAIT).as_millis() as u32;
        // SAFETY: a process handle we own.
        let r = unsafe { WaitForSingleObject(self.process.raw(), ms) };
        if r == WAIT_TIMEOUT {
            return None;
        }
        self.try_wait()
    }

    pub(crate) fn kill(&mut self) {
        if self.status.is_none() {
            // SAFETY: a process handle we own cannot name a reused pid.
            unsafe { TerminateProcess(self.process.raw(), 1) };
        }
    }

    /// End the child and everything it started: its job (every process in it, and
    /// any that they start) in one call. For a child that turned out not to be a
    /// monitor (a re-exec host that never diverted) and may already have started
    /// workers of its own. Without a job, the child alone.
    pub(crate) fn kill_tree(&mut self) {
        if let Some(job) = &self.job {
            // SAFETY: a job handle we own.
            unsafe { TerminateJobObject(job.raw(), 1) };
        }
        self.kill();
    }

    /// The monitor confirmed its role: it is meant to outlive the host, which a job
    /// that ends its processes when the host's handle closes would prevent. The
    /// limit is cleared and the handle closed; the monitor stays a member of a job
    /// with no limits, which costs it nothing.
    pub(crate) fn end_handshake(&mut self) {
        if let Some(job) = self.job.take() {
            if set_job_limits(&job, 0).is_err() {
                // Closing the handle would end the monitor now. Keeping it open ends
                // the monitor when the host's handle table is torn down, which is
                // the host's death: the in-process evidence stands but the exit
                // record and the done marker are lost. The lesser harm of the two
                // (clearing a limit on a job we own is not expected to fail).
                std::mem::forget(job);
            }
        }
    }

    pub(crate) fn close_lifeline(&mut self) {
        self.lifeline = None;
    }
}

// ----------------------------------------------------------------------------
// The monitor side
// ----------------------------------------------------------------------------

pub(super) fn handle_of(n: u64) -> Option<HANDLE> {
    let h = usize::try_from(n).ok()? as HANDLE;
    (!h.is_null() && h != INVALID_HANDLE_VALUE).then_some(h)
}

/// Read the one-shot frame, only from a pipe.
pub(crate) fn read_token_frame(env: &RoleEnv) -> Option<Vec<u8>> {
    let h = handle_of(env.token)?;
    // SAFETY: `GetFileType` on a handle value is safe for any value; a bad one
    // returns `FILE_TYPE_UNKNOWN`.
    if unsafe { GetFileType(h) } != FILE_TYPE_PIPE {
        return None;
    }
    if pipe_available(h)? == 0 {
        return None;
    }
    let mut buf = vec![0u8; crate::role::FRAME_MAX + 256];
    let mut got = 0u32;
    // SAFETY: valid buffer and out-pointer; data is waiting so this cannot block.
    let ok = unsafe { ReadFile(h, buf.as_mut_ptr(), buf.len() as u32, &mut got, null_mut()) };
    if ok == 0 || got == 0 {
        return None;
    }
    buf.truncate(got as usize);
    Some(buf)
}

/// Whether the duplicated host handle names the process `pid`.
pub(crate) fn parent_is(pid: u32, env: &RoleEnv) -> bool {
    let Some(h) = handle_of(env.host) else {
        return false;
    };
    // SAFETY: zero for a handle that is not a process.
    unsafe { GetProcessId(h) == pid }
}

pub(crate) fn signal_ready(env: &RoleEnv) -> io::Result<()> {
    let h = handle_of(env.ready).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let r = write_all(h, b"R");
    // SAFETY: the handle this process was given for this purpose.
    unsafe { CloseHandle(h) };
    r
}

/// End this process at once, without the loader-lock work of `ExitProcess`, which
/// a wedged thread of the process may block.
pub(crate) fn terminate_now(code: i32) -> ! {
    // SAFETY: the pseudo-handle of the current process, and no pointers.
    unsafe { TerminateProcess(GetCurrentProcess(), code as u32) };
    // Not reached: the process is gone. Should the call fail, stop in a way no
    // handler can intercept.
    std::process::abort()
}

/// The monitor runs at normal priority, whatever class the host has. A child
/// inherits an idle or below-normal class from its creator unless the creation
/// flags name one, so `spawn` names `NORMAL_PRIORITY_CLASS`; this repeats it for a
/// monitor process that arrives here at some other class. Below normal, a monitor
/// on a machine whose cores are all busy was starved far past the start deadline
/// (measured: many seconds against a 3 s default), and starvation of its
/// acknowledgement is a risk when it has real work to do. It is blocked on I/O
/// whenever it has nothing to do, so normal priority costs an idle machine nothing.
pub(crate) fn set_priority() {
    // SAFETY: this process's own pseudo handle; a failure is ignored.
    unsafe { SetPriorityClass(GetCurrentProcess(), NORMAL_PRIORITY_CLASS) };
}

/// The host's exit status, once the host process has ended: waits up to `settle` for
/// the process object to be signalled (the kernel closes a dying process's handles
/// a moment before it signals it), then reads the status. `None` when the host is
/// still running, which is how a host that merely dropped its monitor looks.
pub(crate) fn host_exit_code(env: &RoleEnv, settle: Duration) -> Option<u32> {
    let h = handle_of(env.host)?;
    let ms = settle.min(MAX_WAIT).as_millis() as u32;
    // SAFETY: the host handle the monitor was given, validated by `parent_is`.
    let signalled = unsafe { WaitForSingleObject(h, ms) } == WAIT_OBJECT_0;
    let mut code = 0u32;
    // SAFETY: valid out-pointer.
    let read = unsafe { GetExitCodeProcess(h, &mut code) } != 0;
    // The status is set when termination begins, before the process object is
    // signalled (which waits for the address space to be torn down: seconds for a
    // host with gigabytes committed). A host that is still running reads as
    // `STILL_ACTIVE`; one that already has a status is dying, and that is its end.
    // (A host that really exits with 259 is recorded only if it is signalled within
    // the settle time; otherwise it gets no record, which is the safe side.)
    const STILL_ACTIVE: u32 = 259;
    (read && (signalled || code != STILL_ACTIVE)).then_some(code)
}

/// The host's working set in KiB, while it runs.
// The `K32` form lives in kernel32 itself: no extra library is loaded into a host
// that links this crate (the in-process handler does the same).
pub(crate) fn host_rss_kb(env: &RoleEnv) -> Option<u64> {
    let h = handle_of(env.host)?;
    // SAFETY: zeroed is a valid out-buffer for this plain struct.
    let mut counters: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
    counters.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    // SAFETY: the host handle (it has `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ`)
    // and a buffer of the size passed.
    let ok = unsafe { K32GetProcessMemoryInfo(h, &mut counters, counters.cb) };
    (ok != 0).then_some(counters.WorkingSetSize as u64 / 1024)
}
