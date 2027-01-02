//! The write of the fatal call: which operating-system entry points it goes
//! through, whether it allocates or locks, and whether it finishes while another
//! thread holds the process heap's lock and the loader lock.
//!
//! The trace is taken from outside: this test is the debugger of a child process
//! and puts breakpoints on the entry points for the length of the write.

#![cfg(all(windows, any(target_arch = "x86", target_arch = "x86_64")))]

mod common;

use bugsee_winprobe::fatal::{Armed, Variant, FINAL_NAME, PROBE_LOCK};
use common::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashMap;
use std::ffi::c_void;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const DIR: &str = "BUGSEE_WINPROBE_DIR";
const VARIANT: &str = "BUGSEE_WINPROBE_VARIANT";
const HOLD_LOCKS: &str = "BUGSEE_WINPROBE_HOLD_LOCKS";
const MARK: u32 = 0xE042_5052;
const PAYLOAD: &[u8] = b"{\"name\":\"probe\"}";

/// The allocator wrapper: counts the allocations and frees of the armed thread.
struct Counting;
static ARMED_THREAD: AtomicU32 = AtomicU32::new(0);
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

fn count() {
    // SAFETY: no arguments.
    if ARMED_THREAD.load(Ordering::SeqCst) == unsafe { GetCurrentThreadId() } {
        ALLOCATIONS.fetch_add(1, Ordering::SeqCst);
    }
}

// SAFETY: forwards to the system allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        // SAFETY: the caller's contract.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        count();
        // SAFETY: the caller's contract.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentThreadId() -> u32;
    fn GetProcessHeap() -> *mut c_void;
    fn HeapLock(heap: *mut c_void) -> i32;
    fn Sleep(ms: u32);
    fn RaiseException(code: u32, flags: u32, n: u32, args: *const usize);
    fn GetModuleHandleA(name: *const u8) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn WaitForDebugEvent(event: *mut DebugEvent, ms: u32) -> i32;
    fn ContinueDebugEvent(process: u32, thread: u32, status: u32) -> i32;
    fn OpenProcess(access: u32, inherit: i32, id: u32) -> *mut c_void;
    fn OpenThread(access: u32, inherit: i32, id: u32) -> *mut c_void;
    fn ReadProcessMemory(
        process: *mut c_void,
        at: usize,
        into: *mut u8,
        n: usize,
        done: *mut usize,
    ) -> i32;
    fn WriteProcessMemory(
        process: *mut c_void,
        at: usize,
        from: *const u8,
        n: usize,
        done: *mut usize,
    ) -> i32;
    fn VirtualProtectEx(process: *mut c_void, at: usize, n: usize, new: u32, old: *mut u32) -> i32;
    fn FlushInstructionCache(process: *mut c_void, at: usize, n: usize) -> i32;
    fn GetThreadContext(thread: *mut c_void, context: *mut Context) -> i32;
    fn SetThreadContext(thread: *mut c_void, context: *const Context) -> i32;
    fn CloseHandle(h: *mut c_void) -> i32;
    fn GetCurrentProcess() -> *mut c_void;
    fn TerminateProcess(process: *mut c_void, code: u32) -> i32;
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn LdrLockLoaderLock(flags: u32, disposition: *mut u32, cookie: *mut usize) -> i32;
}

fn mark() {
    // SAFETY: a first-chance exception the debugger continues.
    unsafe { RaiseException(MARK, 0, 0, std::ptr::null()) };
}

/// The child: writes once. Under the debugger, between two marks it sees.
fn child(dir: &Path) {
    let variant = match std::env::var(VARIANT).as_deref() {
        Ok("allocates") => Variant::Allocates,
        Ok("locks") => Variant::Locks,
        Ok("win32") => Variant::Win32,
        Ok("empty") => {
            mark();
            mark();
            return;
        }
        _ => Variant::Correct,
    };
    let armed = Armed::new(dir).expect("arm");
    if let Ok(locks) = std::env::var(HOLD_LOCKS) {
        hold_locks(locks == "both");
        if variant != Variant::Correct {
            // Shows the parent that the child got as far as writing.
            assert_eq!(armed.write(PAYLOAD, Variant::Correct), 0);
        }
        let status = armed.write(PAYLOAD, variant);
        // Leaving through `ExitProcess` would wait for the locks the other
        // thread never lets go of, so end the process from outside them.
        // SAFETY: ends this child.
        unsafe { TerminateProcess(GetCurrentProcess(), u32::from(status != 0)) };
        return;
    }
    // The handle, not the path: the directory moves after arming.
    std::fs::rename(dir, dir.with_extension("moved")).expect("move the directory");
    if variant == Variant::Win32 {
        std::fs::create_dir(dir).expect("the old path, for the path-based variant");
    }
    // SAFETY: no arguments.
    ARMED_THREAD.store(unsafe { GetCurrentThreadId() }, Ordering::SeqCst);
    mark();
    let status = armed.write(PAYLOAD, variant);
    mark();
    ARMED_THREAD.store(0, Ordering::SeqCst);
    assert_eq!(status, 0, "the write failed: {status:#x}");
    let report = format!(
        "allocations={} locks={}",
        ALLOCATIONS.load(Ordering::SeqCst),
        PROBE_LOCK.taken()
    );
    std::fs::write(dir.with_extension("report"), report).expect("report");
}

/// Another thread takes the process heap's lock, and the loader lock if asked,
/// and keeps them.
fn hold_locks(loader_too: bool) {
    static HELD: AtomicU32 = AtomicU32::new(0);
    std::thread::spawn(move || {
        let mut cookie = 0;
        // SAFETY: never released, on purpose; the process ends with them held.
        unsafe {
            if loader_too {
                assert!(LdrLockLoaderLock(0, std::ptr::null_mut(), &mut cookie) >= 0);
            }
            assert!(HeapLock(GetProcessHeap()) != 0);
            HELD.store(1, Ordering::SeqCst);
            // The parent kills a child that outlives its limit.
            Sleep(u32::MAX);
        }
    });
    let started = Instant::now();
    while HELD.load(Ordering::SeqCst) == 0 {
        assert!(started.elapsed() < LIMIT, "the locks were never taken");
        std::hint::spin_loop();
    }
}

// ---------------------------------------------------------------------------
// The debugger.
// ---------------------------------------------------------------------------

/// `DEBUG_EVENT`, with room to spare for its union.
#[repr(C)]
struct DebugEvent {
    code: u32,
    process: u32,
    thread: u32,
    data: [usize; 41],
}

#[repr(C, align(16))]
struct Context([u8; 1232]);

const X64: bool = cfg!(target_arch = "x86_64");
const FLAGS_AT: usize = if X64 { 0x30 } else { 0 };
const EFLAGS_AT: usize = if X64 { 0x44 } else { 0xC0 };
const IP_AT: usize = if X64 { 0xF8 } else { 0xB8 };
const CONTEXT_CONTROL: u32 = if X64 { 0x0010_0001 } else { 0x0001_0001 };

/// Heap, then locks and waits, then the file system.
const ENTRY_POINTS: &[&str] = &[
    "RtlAllocateHeap",
    "RtlReAllocateHeap",
    "RtlFreeHeap",
    "NtAllocateVirtualMemory",
    "RtlEnterCriticalSection",
    "RtlTryEnterCriticalSection",
    "RtlAcquireSRWLockExclusive",
    "RtlAcquireSRWLockShared",
    "RtlTryAcquireSRWLockExclusive",
    "LdrLockLoaderLock",
    "NtWaitForSingleObject",
    "NtWaitForAlertByThreadId",
    "NtCreateFile",
    "NtOpenFile",
    "NtWriteFile",
    "NtSetInformationFile",
    "NtQueryInformationFile",
    "NtQueryVolumeInformationFile",
    "NtClose",
];

struct Process(*mut c_void);

impl Process {
    fn byte(&self, at: usize) -> u8 {
        let mut byte = 0;
        // SAFETY: one byte into one byte.
        let ok = unsafe { ReadProcessMemory(self.0, at, &mut byte, 1, std::ptr::null_mut()) };
        assert!(ok != 0, "read at {at:#x}");
        byte
    }

    fn set_byte(&self, at: usize, byte: u8) {
        let mut old = 0;
        // SAFETY: one byte of the child's code, its protection put back.
        unsafe {
            assert!(VirtualProtectEx(self.0, at, 1, 0x40, &mut old) != 0);
            assert!(WriteProcessMemory(self.0, at, &byte, 1, std::ptr::null_mut()) != 0);
            let mut ignored = 0;
            VirtualProtectEx(self.0, at, 1, old, &mut ignored);
            FlushInstructionCache(self.0, at, 1);
        }
    }
}

/// Points the thread at `ip` and sets its single-step flag.
fn step(thread: u32, ip: usize) {
    // SAFETY: the thread is stopped in a debug event; the buffer has the size and
    // alignment of a CONTEXT.
    unsafe {
        let handle = OpenThread(0x001F_FFFF, 0, thread);
        assert!(!handle.is_null(), "open thread");
        let mut context = Context([0; 1232]);
        context
            .0
            .as_mut_ptr()
            .add(FLAGS_AT)
            .cast::<u32>()
            .write(CONTEXT_CONTROL);
        assert!(GetThreadContext(handle, &mut context) != 0, "get context");
        let base = context.0.as_mut_ptr();
        base.add(IP_AT).cast::<usize>().write_unaligned(ip);
        let flags = base.add(EFLAGS_AT).cast::<u32>();
        flags.write(flags.read() | 0x100);
        assert!(SetThreadContext(handle, &context) != 0, "set context");
        CloseHandle(handle);
    }
}

/// Runs the child under the debugger and returns the entry points its writing
/// thread went through between the two marks.
fn trace(dir: &Path, variant: &str) -> Vec<&'static str> {
    const CONTINUE: u32 = 0x0001_0002;
    const NOT_HANDLED: u32 = 0x8001_0001;
    let entries: Vec<(usize, &'static str)> = {
        // SAFETY: ntdll is in every process of one width at the same address.
        let ntdll = unsafe { GetModuleHandleA(c"ntdll.dll".as_ptr().cast()) };
        ENTRY_POINTS
            .iter()
            .map(|&name| {
                let c = format!("{name}\0");
                // SAFETY: NUL-terminated.
                let at = unsafe { GetProcAddress(ntdll, c.as_ptr()) };
                assert!(!at.is_null(), "ntdll has no {name}");
                (at as usize, name)
            })
            .collect()
    };
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "the_write", "--nocapture", "--test-threads=1"])
        .env(DIR, dir)
        .env(VARIANT, variant)
        // A debugged process gets the debug heap otherwise.
        .env("_NO_DEBUG_HEAP", "1")
        .creation_flags(2) // DEBUG_ONLY_THIS_PROCESS
        .spawn()
        .expect("spawn");
    // SAFETY: our own child.
    let process = Process(unsafe { OpenProcess(0x001F_FFFF, 0, child.id()) });
    assert!(!process.0.is_null(), "open process");

    let mut original: HashMap<usize, u8> = HashMap::new();
    let mut stepping: HashMap<u32, usize> = HashMap::new();
    let mut traced = None;
    let mut seen = Vec::new();
    let mut first_breakpoint = true;
    let mut marks = 0;
    let started = Instant::now();
    let exit = loop {
        if started.elapsed() > LIMIT {
            let _ = child.kill();
            panic!("{variant}: the child ran past its limit");
        }
        let mut event = DebugEvent {
            code: 0,
            process: 0,
            thread: 0,
            data: [0; 41],
        };
        // SAFETY: the event buffer is larger than DEBUG_EVENT.
        if unsafe { WaitForDebugEvent(&mut event, 1000) } == 0 {
            continue;
        }
        let mut status = CONTINUE;
        match event.code {
            // An exception: code and flags, chained record, address.
            1 => {
                let code = event.data[0] as u32;
                let address = event.data[if X64 { 2 } else { 3 }];
                match code {
                    MARK => {
                        marks += 1;
                        if marks == 1 {
                            traced = Some(event.thread);
                            for &(at, _) in &entries {
                                original.insert(at, process.byte(at));
                                process.set_byte(at, 0xCC);
                            }
                        } else {
                            traced = None;
                            for (&at, &byte) in &original {
                                process.set_byte(at, byte);
                            }
                        }
                    }
                    // A breakpoint: one of ours, or the loader's first one.
                    0x8000_0003 | 0x4000_001F if original.contains_key(&address) => {
                        if traced == Some(event.thread) {
                            let entry = entries.iter().find(|e| e.0 == address).unwrap();
                            seen.push(entry.1);
                        }
                        process.set_byte(address, original[&address]);
                        step(event.thread, address);
                        stepping.insert(event.thread, address);
                    }
                    // The second spelling is what a 64-bit debugger sees of a 32-bit
                    // child; accepted in case.
                    0x8000_0003 | 0x4000_001F if first_breakpoint => first_breakpoint = false,
                    // The single step over a breakpoint's instruction is done.
                    0x8000_0004 | 0x4000_001E => match stepping.remove(&event.thread) {
                        Some(at) if traced.is_some() => process.set_byte(at, 0xCC),
                        Some(_) => {}
                        None => status = NOT_HANDLED,
                    },
                    _ => status = NOT_HANDLED,
                }
            }
            // The file handles that come with a new process and a loaded DLL.
            3 | 6 => {
                let file = event.data[0] as *mut c_void;
                if !file.is_null() {
                    // SAFETY: ours to close.
                    unsafe { CloseHandle(file) };
                }
            }
            // The process is gone.
            5 => {
                let code = event.data[0] as u32;
                // SAFETY: continuing the event just received.
                unsafe { ContinueDebugEvent(event.process, event.thread, CONTINUE) };
                break code;
            }
            _ => {}
        }
        // SAFETY: continuing the event just received.
        unsafe { ContinueDebugEvent(event.process, event.thread, status) };
    };
    let _ = child.wait();
    // SAFETY: opened above.
    unsafe { CloseHandle(process.0) };
    assert_eq!(exit, 0, "{variant}: the child failed");
    assert_eq!(marks, 2, "{variant}: both marks");
    seen
}

const HEAP: &[&str] = &["RtlAllocateHeap", "RtlReAllocateHeap", "RtlFreeHeap"];
const LOCKS: &[&str] = &[
    "RtlEnterCriticalSection",
    "RtlTryEnterCriticalSection",
    "RtlAcquireSRWLockExclusive",
    "RtlAcquireSRWLockShared",
    "RtlTryAcquireSRWLockExclusive",
    "LdrLockLoaderLock",
];

fn traced_write(variant: &str) -> (Vec<&'static str>, String) {
    let scratch = Scratch::new(variant);
    let dir = scratch.0.join("session");
    std::fs::create_dir(&dir).unwrap();
    let seen = trace(&dir, variant);
    let report = std::fs::read_to_string(dir.with_extension("report")).unwrap_or_default();
    if variant != "empty" {
        // Relative to the handle: the file is in the directory that moved. The
        // path-based variant wrote where the path now leads.
        let landed = if variant == "win32" {
            dir.clone()
        } else {
            dir.with_extension("moved")
        };
        assert_eq!(std::fs::read(landed.join(FINAL_NAME)).unwrap(), PAYLOAD);
    }
    println!("{variant}: {report} trace {seen:?}");
    (seen, report)
}

fn any_of(seen: &[&str], these: &[&str]) -> bool {
    seen.iter().any(|name| these.contains(name))
}

#[test]
fn the_write() {
    if let Ok(dir) = std::env::var(DIR) {
        child(Path::new(&dir));
        return;
    }
    // Nothing between the marks, nothing in the trace.
    assert_eq!(traced_write("empty").0, Vec::<&str>::new());

    let (seen, report) = traced_write("correct");
    assert_eq!(
        seen,
        [
            "NtQueryInformationFile",
            "NtQueryVolumeInformationFile",
            "NtCreateFile",
            "NtWriteFile",
            "NtSetInformationFile",
            "NtClose",
        ]
    );
    assert_eq!(report, "allocations=0 locks=0");

    // Each broken variant is caught, by the counter meant for it.
    let (seen, report) = traced_write("allocates");
    assert!(any_of(&seen, HEAP), "{seen:?}");
    assert!(!report.starts_with("allocations=0 "), "{report}");
    assert!(report.ends_with("locks=0"), "{report}");
    let (seen, report) = traced_write("locks");
    assert!(any_of(&seen, LOCKS), "{seen:?}");
    assert_eq!(report, "allocations=0 locks=1");
    // What the Win32 calls do behind the caller's back, which no wrapper of ours
    // sees: only the trace does.
    let (seen, report) = traced_write("win32");
    assert!(any_of(&seen, HEAP), "{seen:?}");
    assert_eq!(report, "allocations=0 locks=0");
}

/// The write while another thread holds `locks` ("heap", or "both" for the
/// loader lock as well): how it ends.
fn under_held_locks(variant: &str, locks: &str, limit: Duration) -> Outcome {
    let scratch = Scratch::new(variant);
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "the_write", "--nocapture", "--test-threads=1"])
        .env(DIR, &scratch.0)
        .env(VARIANT, variant)
        .env(HOLD_LOCKS, locks);
    let outcome = run_within(command, limit);
    let written = std::fs::read(scratch.0.join(FINAL_NAME)).unwrap_or_default();
    assert_eq!(written, PAYLOAD, "{variant}: {}", outcome.out);
    outcome
}

#[test]
fn the_write_finishes_with_the_heap_and_loader_locks_held() {
    let correct = under_held_locks("correct", "both", LIMIT);
    assert_eq!(correct.code, Some(0), "{}", correct.out);
    // The control: with the heap lock alone, the Win32 calls never come back.
    let win32 = under_held_locks("win32", "heap", Duration::from_secs(10));
    assert_eq!(win32.code, None, "{}", win32.out);
}
