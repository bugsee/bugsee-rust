//
//  unix.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Spawn and reap on Linux and macOS.
//!
//! # The child-side contract
//!
//! A monitor is started from a host that may be multithreaded, may have blocked or
//! ignored any signal, and may hold any number of inheritable descriptors. Whatever
//! mechanism starts it, the monitor must begin with: an empty signal mask, every
//! disposition at its default, its own session, the null device on descriptors 0 to
//! 2, the token pipe on 3, the ready pipe on 4, and nothing else open.
//!
//! * Linux, preferred: `clone3` with `CLONE_PIDFD` (a fork that returns a `pidfd`
//!   atomically with the child). The parent blocks every signal around the call,
//!   so no host handler can run in the child; everything the child needs (argv,
//!   envp, the descriptor plan) is built before the call, so the child allocates
//!   nothing and calls only async-signal-safe functions until `execve`.
//! * macOS, preferred: `posix_spawn` with the signal mask, default dispositions,
//!   new session and close-on-exec-by-default attributes set explicitly.
//! * Fallback on any failure of the above (`ENOSYS`, `EPERM` from a container's
//!   seccomp profile, `EINVAL`): `std::process::Command`, with the same contract
//!   applied in a `pre_exec` hook that has the same restrictions as the raw child.
//!
//! The parent keeps the write end of the token pipe for its whole life: the
//! monitor sees it close when the host is gone (the "lifeline"), whichever way the
//! host went.

use std::ffi::{c_int, CString, OsString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::role::{RoleEnv, ROLE_ENV};
use crate::spawn::{ExitStatus, Ready, SpawnPath, MAX_WAIT};

/// The descriptors the monitor is given.
const TOKEN_FD: c_int = 3;
const READY_FD: c_int = 4;
/// The first descriptor the monitor does not own.
const FIRST_FOREIGN_FD: c_int = 5;
/// The parent's own copies of descriptors the child will need are moved above
/// this, so the child's `dup2` onto 0 to 4 can never overwrite a source.
const HIGH_FD: c_int = 10;

pub(crate) struct SpawnPlan {
    pub exe: PathBuf,
    pub args: Vec<OsString>,
    pub env_template: RoleEnv,
    pub frame: Vec<u8>,
    pub force_fallback: bool,
}

// ----------------------------------------------------------------------------
// Small wrappers
// ----------------------------------------------------------------------------

fn cvt(ret: c_int) -> io::Result<c_int> {
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

/// A close-on-exec pipe. On macOS the flag is set after the call, so a `fork` and
/// `exec` on another thread of the host in that gap can inherit an end; the monitor
/// does not depend on the lifeline alone for that reason (it also watches its
/// parent).
fn pipe_cloexec() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as c_int; 2];
    #[cfg(target_os = "linux")]
    // SAFETY: `fds` is a valid array of two ints, as `pipe2` requires.
    cvt(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) })?;
    #[cfg(not(target_os = "linux"))]
    {
        // SAFETY: as above.
        cvt(unsafe { libc::pipe(fds.as_mut_ptr()) })?;
        for fd in fds {
            // SAFETY: `fd` was just returned by `pipe`.
            let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
    }
    // SAFETY: both descriptors are freshly created and owned by nobody else.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// A close-on-exec duplicate of `fd` at a number of at least [`HIGH_FD`].
fn dup_high(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `F_DUPFD_CLOEXEC` on a descriptor the caller owns.
    let n = cvt(unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, HIGH_FD) })?;
    // SAFETY: `n` is a new descriptor owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(n) })
}

fn write_all(fd: RawFd, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        // SAFETY: `buf` is a valid readable slice for its length.
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        buf = &buf[n as usize..];
    }
    Ok(())
}

/// Every signal blocked on this thread, restored on drop.
struct SignalsBlocked(libc::sigset_t);

impl SignalsBlocked {
    fn new() -> SignalsBlocked {
        // SAFETY: the sets are valid, writable and initialised by the calls that
        // fill them; `pthread_sigmask` only reads/writes them.
        unsafe {
            let mut all: libc::sigset_t = std::mem::zeroed();
            libc::sigfillset(&mut all);
            let mut old: libc::sigset_t = std::mem::zeroed();
            libc::pthread_sigmask(libc::SIG_SETMASK, &all, &mut old);
            SignalsBlocked(old)
        }
    }
}

impl Drop for SignalsBlocked {
    fn drop(&mut self) {
        // SAFETY: restores the mask saved in `new`.
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &self.0, std::ptr::null_mut());
        }
    }
}

/// The descriptors the host has open that are not the monitor's, found before the
/// spawn so the child need not look. Used where the kernel cannot close them in one
/// call (macOS fallback, Linux before 5.9). A descriptor another thread opens after
/// this scan is the narrow gap that `close_range` and `CLOEXEC_DEFAULT` do not have.
fn open_fds_to_drop() -> Vec<c_int> {
    #[cfg(target_os = "linux")]
    let dir = "/proc/self/fd";
    #[cfg(not(target_os = "linux"))]
    let dir = "/dev/fd";
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            if let Some(n) = e.file_name().to_str().and_then(|s| s.parse::<c_int>().ok()) {
                if n >= FIRST_FOREIGN_FD {
                    out.push(n);
                }
            }
        }
        return out;
    }
    // No directory to read: sweep a bounded range.
    let mut lim: libc::rlimit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is a valid out-parameter.
    let max = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } == 0 {
        lim.rlim_cur.min(65_536) as c_int
    } else {
        1024
    };
    (FIRST_FOREIGN_FD..max).collect()
}

// ----------------------------------------------------------------------------
// The child side. Everything from here to `execve` runs between a fork and an
// exec in a process that may have been forked from a multithreaded host: only
// async-signal-safe calls, no allocation, no locks, no panics.
// ----------------------------------------------------------------------------

/// What the child needs, fully built before the fork.
struct ChildPlan {
    null_fd: c_int,
    token_src: c_int,
    ready_src: c_int,
    /// Descriptors to close (or mark close-on-exec) where no range call exists.
    foreign: Vec<c_int>,
}

#[cfg(target_os = "linux")]
const SYS_CLOSE_RANGE: libc::c_long = 436;
#[cfg(target_os = "linux")]
const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;

/// Put the child into the state the contract requires. `exec_here` is true on the
/// raw path (stdio and every foreign descriptor are handled here) and false in a
/// `pre_exec` hook (the standard library has already set up stdio and owns the
/// descriptor that reports an `exec` failure, which must stay open until `exec`).
///
/// # Safety
/// Must only be called in a freshly forked child, before `exec`. Async-signal-safe.
unsafe fn child_setup(p: &ChildPlan, raw: bool) -> Result<(), ()> {
    // SAFETY (whole block): plain system calls on values built before the fork.
    unsafe {
        // Dispositions: every signal back to the default. SIGKILL and SIGSTOP
        // cannot be changed and glibc reserves two real-time ones; those return an
        // error that is deliberately ignored.
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = libc::SIG_DFL;
        libc::sigemptyset(&mut sa.sa_mask);
        let mut sig = 1;
        while sig < 65 {
            if sig != libc::SIGKILL && sig != libc::SIGSTOP {
                libc::sigaction(sig, &sa, std::ptr::null_mut());
            }
            sig += 1;
        }
        let mut empty: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut empty);
        if libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut()) != 0 {
            return Err(());
        }
        // Its own session: a terminal's Ctrl-C and hang-up go to the host's group,
        // not to a monitor that must outlive it by a short grace.
        libc::setsid();

        if raw {
            for fd in 0..3 {
                if libc::dup2(p.null_fd, fd) < 0 {
                    return Err(());
                }
            }
        }
        if libc::dup2(p.token_src, TOKEN_FD) < 0 || libc::dup2(p.ready_src, READY_FD) < 0 {
            return Err(());
        }

        #[cfg(target_os = "linux")]
        {
            let flags = if raw { 0 } else { CLOSE_RANGE_CLOEXEC };
            if libc::syscall(
                SYS_CLOSE_RANGE,
                FIRST_FOREIGN_FD as libc::c_uint,
                !0u32,
                flags,
            ) == 0
            {
                return Ok(());
            }
        }
        for &fd in &p.foreign {
            if raw {
                libc::close(fd);
            } else {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
        }
        Ok(())
    }
}

// ----------------------------------------------------------------------------
// The parent side
// ----------------------------------------------------------------------------

/// The descriptor number of the live monitor's lifeline write end, or -1. A fork
/// child inherits that end (it is close-on-exec only), and the monitor decides
/// the host is gone when every copy is closed: a child that outlives a clean stop
/// would hold the monitor for its whole goodbye grace. The fork hook points this
/// descriptor at the null device in the child (see
/// [`neuter_lifeline_in_fork_child`]). Cleared before the descriptor is closed, so
/// the number is never one that something else has been given.
///
/// Not covered: a fork from another thread while this monitor is being started
/// (the descriptor is recorded only when the spawn returns, so a child forked
/// before that keeps the end), while a restarted monitor replaces an old one,
/// and for the rest of a monitor's life when two hosts' monitors overlap (a
/// relaunch whose old keeping thread restarts its monitor after the new one began:
/// the later spawn's descriptor is the one recorded, and it is cleared when that
/// monitor ends).
/// A child made in such a window keeps that monitor's write end until it exits: a
/// clean stop then waits out the grace and ends the monitor by force, and a host
/// that dies leaves it to its re-parenting check. Nothing is lost.
static LIFELINE_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// Fork child only: replace the parent's lifeline write end with the null device,
/// leaving the parent's descriptor alone. Async-signal-safe (an atomic swap and
/// `open`/`dup2`/`fcntl`/`close`), idempotent, and a no-op without a monitor.
pub(crate) fn neuter_lifeline_in_fork_child() {
    // Taken, not just read: this process never needs the number again, and a
    // grandchild must not point it at the null device once the application has
    // reused it.
    let fd = LIFELINE_FD.swap(-1, std::sync::atomic::Ordering::AcqRel);
    if fd < 0 {
        return;
    }
    // SAFETY: as `Fd::neuter`: path literal and descriptors this process owns; a
    // failure leaves the descriptor as it was.
    unsafe {
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        if null >= 0 {
            libc::dup2(null, fd);
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::close(null);
        }
    }
}

pub(crate) struct Child {
    pid: libc::pid_t,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pidfd: Option<OwnedFd>,
    lifeline: Option<OwnedFd>,
    ready: Option<OwnedFd>,
    path: SpawnPath,
    status: Option<ExitStatus>,
}

struct Spawned {
    pid: libc::pid_t,
    pidfd: Option<OwnedFd>,
    path: SpawnPath,
}

pub(crate) fn spawn(plan: &SpawnPlan) -> io::Result<Child> {
    let (token_r, token_w) = pipe_cloexec()?;
    let (ready_r, ready_w) = pipe_cloexec()?;
    // The frame is far smaller than a pipe buffer, so this cannot block.
    write_all(token_w.as_raw_fd(), &plan.frame)?;

    let token_src = dup_high(token_r.as_raw_fd())?;
    let ready_src = dup_high(ready_w.as_raw_fd())?;
    // SAFETY: a NUL-terminated path; the result is checked.
    let null = cvt(unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) })?;
    // SAFETY: `null` is a new descriptor owned by nobody else.
    let null = dup_high(unsafe { OwnedFd::from_raw_fd(null) }.as_raw_fd())?;

    let mut env = plan.env_template.clone();
    env.token = TOKEN_FD as u64;
    env.ready = READY_FD as u64;
    env.host = 0;
    let role_value = env.render();

    let child_plan = ChildPlan {
        null_fd: null.as_raw_fd(),
        token_src: token_src.as_raw_fd(),
        ready_src: ready_src.as_raw_fd(),
        foreign: open_fds_to_drop(),
    };

    // Everything the raw child needs is built before any signal is blocked: the
    // allocation and the environment walk must not run with a synchronous fault
    // unable to reach the host's crash handler.
    let c_args = if plan.force_fallback {
        None
    } else {
        build_c_args(plan, &role_value).ok()
    };
    let _signals = SignalsBlocked::new();
    let spawned = {
        let mut first = Err(io::Error::from(io::ErrorKind::Unsupported));
        if let Some(c) = &c_args {
            first = spawn_preferred(c, &child_plan);
        }
        match first {
            Ok(s) => s,
            Err(_) => spawn_command(plan, &role_value, &child_plan)?,
        }
    };
    drop(_signals);

    // The child has its own copies now.
    drop((token_r, ready_w, token_src, ready_src, null));
    LIFELINE_FD.store(token_w.as_raw_fd(), std::sync::atomic::Ordering::Release);
    Ok(Child {
        pid: spawned.pid,
        pidfd: spawned.pidfd,
        lifeline: Some(token_w),
        ready: Some(ready_r),
        path: spawned.path,
        status: None,
    })
}

/// argv and envp as C strings, the way `execve` wants them.
struct CArgs {
    path: CString,
    /// Owners of the strings the two pointer arrays below point into.
    _argv: Vec<CString>,
    _envp: Vec<CString>,
    argv: Vec<*const libc::c_char>,
    envp: Vec<*const libc::c_char>,
}

fn build_c_args(plan: &SpawnPlan, role_value: &str) -> io::Result<CArgs> {
    let nul = |_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in a spawn argument");
    let path = CString::new(plan.exe.as_os_str().as_bytes()).map_err(nul)?;
    let mut argv = vec![path.clone()];
    for a in &plan.args {
        argv.push(CString::new(a.as_bytes()).map_err(nul)?);
    }
    let mut envp = Vec::new();
    for (k, v) in std::env::vars_os() {
        if k == ROLE_ENV {
            continue;
        }
        let mut kv = k.into_vec();
        kv.push(b'=');
        kv.extend_from_slice(v.as_bytes());
        envp.push(CString::new(kv).map_err(nul)?);
    }
    envp.push(CString::new(format!("{ROLE_ENV}={role_value}")).map_err(nul)?);
    let (argv_p, envp_p) = (ptrs(&argv), ptrs(&envp));
    Ok(CArgs {
        path,
        _argv: argv,
        _envp: envp,
        argv: argv_p,
        envp: envp_p,
    })
}

fn ptrs(v: &[CString]) -> Vec<*const libc::c_char> {
    let mut p: Vec<_> = v.iter().map(|c| c.as_ptr()).collect();
    p.push(std::ptr::null());
    p
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

#[cfg(target_os = "linux")]
fn spawn_preferred(c: &CArgs, cp: &ChildPlan) -> io::Result<Spawned> {
    const SYS_CLONE3: libc::c_long = 435;
    const CLONE_PIDFD: u64 = 0x1000;
    let (argv, envp) = (&c.argv, &c.envp);
    let mut pidfd: c_int = -1;
    let mut args = CloneArgs {
        flags: CLONE_PIDFD,
        pidfd: &mut pidfd as *mut c_int as u64,
        child_tid: 0,
        parent_tid: 0,
        exit_signal: libc::SIGCHLD as u64,
        stack: 0,
        stack_size: 0,
        tls: 0,
        set_tid: 0,
        set_tid_size: 0,
        cgroup: 0,
    };
    // SAFETY: `args` is a valid `clone_args` of the size passed; without
    // `CLONE_VM` the child gets a copy of the address space, so it is a plain
    // fork and may run the async-signal-safe code below on it. The child never
    // returns from this block: it execs or `_exit`s.
    let ret = unsafe {
        let ret = libc::syscall(
            SYS_CLONE3,
            &mut args as *mut CloneArgs,
            size_of::<CloneArgs>(),
        );
        if ret == 0 {
            if child_setup(cp, true).is_ok() {
                libc::execve(c.path.as_ptr(), argv.as_ptr(), envp.as_ptr());
            }
            libc::_exit(127);
        }
        ret
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel stored a new descriptor in `pidfd` for the child.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
    Ok(Spawned {
        pid: ret as libc::pid_t,
        pidfd: Some(pidfd),
        path: SpawnPath::PidfdClone,
    })
}

#[cfg(target_os = "macos")]
fn spawn_preferred(c: &CArgs, cp: &ChildPlan) -> io::Result<Spawned> {
    // `POSIX_SPAWN_SETSID`, which the `libc` crate does not name.
    const POSIX_SPAWN_SETSID: libc::c_short = 0x0400;
    let (argv, envp) = (&c.argv, &c.envp);
    // SAFETY: every call below is given valid, initialised out-parameters; the
    // attribute and file-action objects are destroyed on every path.
    unsafe {
        let mut attr: libc::posix_spawnattr_t = std::mem::zeroed();
        let mut fa: libc::posix_spawn_file_actions_t = std::mem::zeroed();
        if libc::posix_spawnattr_init(&mut attr) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::posix_spawn_file_actions_init(&mut fa) != 0 {
            libc::posix_spawnattr_destroy(&mut attr);
            return Err(io::Error::last_os_error());
        }
        let mut empty: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut empty);
        let mut all: libc::sigset_t = std::mem::zeroed();
        libc::sigfillset(&mut all);
        let mut rc = libc::posix_spawnattr_setsigmask(&mut attr, &empty);
        rc |= libc::posix_spawnattr_setsigdefault(&mut attr, &all);
        rc |= libc::posix_spawnattr_setflags(
            &mut attr,
            (libc::POSIX_SPAWN_SETSIGMASK
                | libc::POSIX_SPAWN_SETSIGDEF
                | libc::POSIX_SPAWN_CLOEXEC_DEFAULT) as libc::c_short
                | POSIX_SPAWN_SETSID,
        );
        let null = c"/dev/null".as_ptr();
        rc |= libc::posix_spawn_file_actions_addopen(&mut fa, 0, null, libc::O_RDONLY, 0);
        rc |= libc::posix_spawn_file_actions_addopen(&mut fa, 1, null, libc::O_WRONLY, 0);
        rc |= libc::posix_spawn_file_actions_addopen(&mut fa, 2, null, libc::O_WRONLY, 0);
        rc |= libc::posix_spawn_file_actions_adddup2(&mut fa, cp.token_src, TOKEN_FD);
        rc |= libc::posix_spawn_file_actions_adddup2(&mut fa, cp.ready_src, READY_FD);
        let mut pid: libc::pid_t = 0;
        let ret = if rc == 0 {
            libc::posix_spawn(
                &mut pid,
                c.path.as_ptr(),
                &fa,
                &attr,
                argv.as_ptr() as *const *mut libc::c_char,
                envp.as_ptr() as *const *mut libc::c_char,
            )
        } else {
            rc
        };
        libc::posix_spawn_file_actions_destroy(&mut fa);
        libc::posix_spawnattr_destroy(&mut attr);
        if ret != 0 {
            return Err(io::Error::from_raw_os_error(ret));
        }
        Ok(Spawned {
            pid,
            pidfd: None,
            path: SpawnPath::PosixSpawn,
        })
    }
}

fn spawn_command(plan: &SpawnPlan, role_value: &str, cp: &ChildPlan) -> io::Result<Spawned> {
    // Only plain integers cross into the hook.
    let hook = ChildPlan {
        null_fd: cp.null_fd,
        token_src: cp.token_src,
        ready_src: cp.ready_src,
        foreign: cp.foreign.clone(),
    };
    let mut cmd = Command::new(&plan.exe);
    cmd.args(&plan.args)
        .env(ROLE_ENV, role_value)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: the hook calls only `child_setup`, which is async-signal-safe, and
    // allocates nothing (`io::Error::last_os_error` is the allocation-free form).
    unsafe {
        cmd.pre_exec(move || {
            // Runs in the forked child before exec, as `child_setup` requires.
            child_setup(&hook, false).map_err(|()| io::Error::last_os_error())
        });
    }
    let child = cmd.spawn()?;
    let pid = child.id() as libc::pid_t;
    // Dropping a `std` child neither kills nor reaps it: this module reaps.
    drop(child);
    Ok(Spawned {
        pid,
        pidfd: None,
        path: SpawnPath::Command,
    })
}

fn decode_status(status: c_int) -> ExitStatus {
    if libc::WIFEXITED(status) {
        ExitStatus::Code(libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        ExitStatus::Signal(libc::WTERMSIG(status))
    } else {
        ExitStatus::Unknown
    }
}

impl Child {
    pub(crate) fn pid(&self) -> u32 {
        self.pid as u32
    }

    pub(crate) fn path(&self) -> SpawnPath {
        self.path
    }

    pub(crate) fn await_ready(&mut self, deadline: Duration) -> Ready {
        let Some(fd) = self.ready.as_ref().map(AsRawFd::as_raw_fd) else {
            return Ready::Closed;
        };
        let end = Instant::now() + deadline.min(MAX_WAIT);
        let result = loop {
            let left = end.saturating_duration_since(Instant::now());
            let mut p = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let ms = left.as_millis().min(i32::MAX as u128) as c_int;
            // SAFETY: one valid `pollfd`.
            let n = unsafe { libc::poll(&mut p, 1, ms) };
            if n < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break Ready::Closed;
            }
            if n == 0 {
                break Ready::TimedOut;
            }
            let mut b = [0u8; 1];
            // SAFETY: a one-byte writable buffer.
            let r = unsafe { libc::read(fd, b.as_mut_ptr().cast(), 1) };
            if r == 1 && b[0] == b'R' {
                break Ready::Confirmed;
            }
            if r < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break Ready::Closed;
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
        let r = self.reap_nohang();
        if r.is_some() {
            self.status = r;
        }
        r
    }

    /// One non-blocking reap. We are the only reaper while the child is a zombie,
    /// so the pid cannot have been reused; an `ECHILD` means something else (a
    /// host's `SIGCHLD` handler or `SIG_IGN`) reaped it and it is gone.
    fn reap_nohang(&mut self) -> Option<ExitStatus> {
        #[cfg(target_os = "linux")]
        if let Some(fd) = &self.pidfd {
            // SAFETY: `info` is a valid out-parameter; the pidfd is ours.
            unsafe {
                let mut info: libc::siginfo_t = std::mem::zeroed();
                let r = libc::waitid(
                    libc::P_PIDFD,
                    fd.as_raw_fd() as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG,
                );
                if r == 0 {
                    if info.si_pid() == 0 {
                        return None;
                    }
                    return Some(match info.si_code {
                        libc::CLD_EXITED => ExitStatus::Code(info.si_status()),
                        _ => ExitStatus::Signal(info.si_status()),
                    });
                }
                if io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
                    return Some(ExitStatus::Unknown);
                }
                // Anything else (a kernel without `waitid(P_PIDFD)`, before 5.4):
                // reap by pid below.
            }
        }
        let mut status: c_int = 0;
        // SAFETY: `status` is a valid out-parameter.
        let r = unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) };
        if r == 0 {
            None
        } else if r == self.pid {
            Some(decode_status(status))
        } else if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            None
        } else {
            Some(ExitStatus::Unknown)
        }
    }

    pub(crate) fn wait_timeout(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let end = Instant::now() + timeout.min(MAX_WAIT);
        loop {
            if let Some(s) = self.try_wait() {
                return Some(s);
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            self.block_for_exit(left.min(Duration::from_millis(50)));
        }
    }

    /// Sleep until the child may have ended, or `max` passes.
    fn block_for_exit(&self, max: Duration) {
        let ms = max.as_millis().max(1).min(i32::MAX as u128) as c_int;
        #[cfg(target_os = "linux")]
        if let Some(fd) = &self.pidfd {
            let mut p = libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid `pollfd`.
            unsafe { libc::poll(&mut p, 1, ms) };
            return;
        }
        #[cfg(target_os = "macos")]
        {
            // SAFETY: a fresh kqueue, a zeroed `kevent` filled in before use, and
            // the descriptor closed on every path.
            unsafe {
                let kq = libc::kqueue();
                if kq >= 0 {
                    let mut ev: libc::kevent = std::mem::zeroed();
                    ev.ident = self.pid as libc::uintptr_t;
                    ev.filter = libc::EVFILT_PROC;
                    ev.flags = libc::EV_ADD | libc::EV_ONESHOT;
                    ev.fflags = libc::NOTE_EXIT;
                    let mut out: libc::kevent = std::mem::zeroed();
                    let ts = libc::timespec {
                        tv_sec: (ms / 1000) as libc::time_t,
                        tv_nsec: ((ms % 1000) as libc::c_long) * 1_000_000,
                    };
                    // An already-exited child makes the registration fail with
                    // `ESRCH` immediately, which also ends this wait.
                    libc::kevent(kq, &ev, 1, &mut out, 1, &ts);
                    libc::close(kq);
                    return;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(ms as u64).min(Duration::from_millis(5)));
    }

    pub(crate) fn kill(&mut self) {
        // Learn first whether it is already gone (and perhaps reaped by someone
        // else), so a signal never goes to a pid that may have been reused.
        if self.try_wait().is_some() {
            return;
        }
        #[cfg(target_os = "linux")]
        if let Some(fd) = &self.pidfd {
            const SYS_PIDFD_SEND_SIGNAL: libc::c_long = 424;
            // SAFETY: a signal sent through our own pidfd cannot reach a reused pid.
            let r = unsafe {
                libc::syscall(
                    SYS_PIDFD_SEND_SIGNAL,
                    fd.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0u32,
                )
            };
            if r == 0 {
                return;
            }
            // `ESRCH` is "gone" (a host that ignores `SIGCHLD` or reaps with
            // `waitpid(-1)` can have it reaped already): never fall back to the
            // pid then. Any other refusal (a seccomp profile that allows `clone3`
            // but not this call, a kernel without it) falls back to the pid, which
            // is still ours: `try_wait` above just showed the child unreaped.
            if io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                self.status.get_or_insert(ExitStatus::Unknown);
                return;
            }
        }
        // No pidfd: the child is still unreaped as far as `try_wait` could tell (a
        // zombie at worst), so its pid is still ours, up to the narrow window the
        // design records for macOS and the fallback.
        // SAFETY: plain `kill`.
        unsafe { libc::kill(self.pid, libc::SIGKILL) };
    }

    /// End the child and everything it started in its own session: it is a session
    /// and process-group leader, and while it or any member remains the group id
    /// cannot be reused. For a child that turned out not to be a monitor (a re-exec host
    /// that never diverted) and may already have started workers of its own.
    pub(crate) fn kill_tree(&mut self) {
        // Before any reap by us. Once members of the group remain, its id stays
        // reserved even after the leader is gone, so this is also right when the
        // leader has already exited and left workers behind.
        if self.status.is_none() {
            // SAFETY: a negative pid addresses the group our child leads.
            unsafe { libc::kill(-self.pid, libc::SIGKILL) };
        }
        self.kill();
    }

    pub(crate) fn close_lifeline(&mut self) {
        self.release_lifeline();
    }

    /// The monitor confirmed its role. Nothing to give up on Unix: the process
    /// group needs no handle.
    pub(crate) fn end_handshake(&mut self) {}

    /// Close the lifeline, first forgetting its number if it is the one the fork
    /// hook would neuter.
    fn release_lifeline(&mut self) {
        if let Some(fd) = &self.lifeline {
            let _ = LIFELINE_FD.compare_exchange(
                fd.as_raw_fd(),
                -1,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            );
        }
        self.lifeline = None;
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        // The host is done with it: closing the lifeline tells it to finish. A short,
        // bounded wait reaps it in the usual case; one that is slow is left to end on
        // its own (its zombie goes with the host).
        self.release_lifeline();
        let _ = self.wait_timeout(Duration::from_millis(500));
    }
}

// ----------------------------------------------------------------------------
// The monitor side
// ----------------------------------------------------------------------------

fn fd_of(n: u64) -> Option<c_int> {
    c_int::try_from(n).ok().filter(|fd| *fd >= 0)
}

/// Read the one-shot frame, only from a pipe.
pub(crate) fn read_token_frame(env: &RoleEnv) -> Option<Vec<u8>> {
    // The spawner always uses these two numbers; a claim that names any other
    // descriptor (the application's own stdin, say) is not ours and is not read.
    if env.token != TOKEN_FD as u64 || env.ready != READY_FD as u64 {
        return None;
    }
    let fd = fd_of(env.token)?;
    // SAFETY: `fstat`, `poll` and `read` on a descriptor number; every out-
    // parameter is valid and a bad descriptor is an error return, not UB.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(fd, &mut st) != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFIFO {
            return None;
        }
        let mut p = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        if libc::poll(&mut p, 1, 1000) != 1 || p.revents & libc::POLLIN == 0 {
            return None;
        }
        let mut buf = vec![0u8; crate::role::FRAME_MAX + 256];
        let n = libc::read(fd, buf.as_mut_ptr().cast(), buf.len());
        if n <= 0 {
            return None;
        }
        buf.truncate(n as usize);
        Some(buf)
    }
}

/// Whether the process that started this one is `pid`.
pub(crate) fn parent_is(pid: u32, _env: &RoleEnv) -> bool {
    // SAFETY: `getppid` has no preconditions.
    unsafe { libc::getppid() as u32 == pid }
}

/// Tell the host the role was taken.
pub(crate) fn signal_ready(env: &RoleEnv) -> io::Result<()> {
    let fd = fd_of(env.ready).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: a host that closed its end must not kill this process.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    let r = write_all(fd, b"R");
    // SAFETY: closes a descriptor this process was given for this purpose.
    unsafe { libc::close(fd) };
    r
}

/// Whether the host is gone, without blocking: the lifeline reached end of file, or
/// the process that started this one is no longer its parent. The second check
/// covers a lifeline some other process still holds (a descriptor that leaked into
/// an unrelated child of the host, or a forked child of the host): the monitor must
/// never linger after its host.
pub(crate) fn host_gone(env: &RoleEnv, host_pid: u32) -> bool {
    super::ipc_unix::host_gone_fd(fd_of(env.token), host_pid)
}

/// Windows only: the host's exit status once it has ended (see `observer`).
pub(crate) fn host_exit_code(_env: &RoleEnv, _settle: Duration) -> Option<u32> {
    None
}
/// Windows only: the host's resident memory in KiB.
pub(crate) fn host_rss_kb(_env: &RoleEnv) -> Option<u64> {
    None
}

/// End this process at once, without running exit handlers of the host application
/// (atexit hooks, static destructors) that another, wedged thread may block.
pub(crate) fn terminate_now(code: i32) -> ! {
    // SAFETY: `_exit` takes no pointers and does not return.
    unsafe { libc::_exit(code) }
}

/// A monitor that is busy writing a dump must not compete with the host's own
/// recovery (or with whatever else the machine is doing).
pub(crate) fn set_priority() {
    // SAFETY: `setpriority` on this process; a failure is ignored.
    unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 10) };
}
