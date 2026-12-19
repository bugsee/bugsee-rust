//
//  crash_sink_unix.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The call sequence of the Unix crash path through the sink set, observed
//! through real signals.
//!
//! A recording sink taps the primary (the in-process writer) and a second one is
//! added as a secondary. Each child process installs the handler, provokes one
//! fault and leaves a log of every call, in order, in a file (a fatal fault ends
//! the process, so the log is written as it goes). The parent compares the log
//! with a table, one row per path of the handler:
//!
//! * a fault the host recovers: `begin`, the host, `retract`; no `commit`, no flush;
//! * a fault the host declines, or nobody handles: `begin`, the host, then the fatal
//!   sequence (the secondary's `commit` before the primary's `unwind`, the flush
//!   last);
//! * the same on a small alternate stack, where the unwind runs before the host and
//!   is not repeated on the fatal branch;
//! * a nested `abort()` from the host's handler: the original fault's ticket is
//!   committed, the secondary has none (the chain slot keeps no more);
//! * a `SIGABRT` sent with `kill` (Linux tells it from `abort()`): committed under
//!   `NONE`, header only;
//! * a second fault in flight: `begin` hands back `NONE`, and the fatal sequence is
//!   the one for an event without a ticket (the primary writes the whole report
//!   first, then the secondary sends);
//! * no marker path (a `fork()` child): `begin` runs and nothing else;
//! * a failing or timed-out secondary changes nothing in the fatal and nested-abort
//!   cases.
//!
//! Each case runs in a child process that re-enters the same test function.

// The test hooks exist on the targets that have a crash handler.
#![cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]

use bugsee_native_api::{CrashEvent, EvidenceSink, Outcome, Ticket};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

/// Counts the allocations made while `COUNTING` is set on the calling thread. A
/// panicking allocator would abort inside its own panic, so this one only counts.
struct Counting;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
}

// SAFETY: forwards to the system allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.try_with(Cell::get).unwrap_or(false) {
            ALLOCS.fetch_add(1, Ordering::SeqCst);
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if COUNTING.try_with(Cell::get).unwrap_or(false) {
            ALLOCS.fetch_add(1, Ordering::SeqCst);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// What had been allocated when the secondary's `commit` ran (after `begin` and
/// `fatal_decided`, before the unwind).
static ALLOCS_AT_COMMIT: AtomicUsize = AtomicUsize::new(usize::MAX);

/// A secondary that notes the allocation count when it commits.
struct Snapshot;

// SAFETY: atomics only.
unsafe impl EvidenceSink for Snapshot {
    fn commit(&self, _: &CrashEvent, _: Ticket) -> Outcome {
        ALLOCS_AT_COMMIT.store(ALLOCS.load(Ordering::SeqCst), Ordering::SeqCst);
        Outcome::Done
    }
}

fn report_allocs() {
    COUNTING.with(|c| c.set(false));
    let msg = format!(
        "ALLOCS_AT_COMMIT {}\nALLOCS {}\n",
        ALLOCS_AT_COMMIT.load(Ordering::SeqCst),
        ALLOCS.load(Ordering::SeqCst)
    );
    // SAFETY: write(2) of a live buffer.
    unsafe { libc::write(1, msg.as_ptr().cast(), msg.len()) };
}

/// A secondary that only counts, so the measured window allocates nothing of its
/// own.
struct Counter {
    begin: AtomicUsize,
    unwind: AtomicUsize,
    commit: AtomicUsize,
    retract: AtomicUsize,
}

static COUNTER: Counter = Counter {
    begin: AtomicUsize::new(0),
    unwind: AtomicUsize::new(0),
    commit: AtomicUsize::new(0),
    retract: AtomicUsize::new(0),
};

// SAFETY: atomics only.
unsafe impl EvidenceSink for &'static Counter {
    fn begin(&self, _: &CrashEvent) -> Ticket {
        self.begin.fetch_add(1, Ordering::SeqCst);
        Ticket::from_raw(5)
    }
    fn unwind(&self, _: &CrashEvent, _: Ticket) {
        self.unwind.fetch_add(1, Ordering::SeqCst);
    }
    fn commit(&self, _: &CrashEvent, _: Ticket) -> Outcome {
        self.commit.fetch_add(1, Ordering::SeqCst);
        Outcome::Done
    }
    fn retract(&self, _: Ticket) {
        self.retract.fetch_add(1, Ordering::SeqCst);
    }
}

const KIND_ENV: &str = "BUGSEE_SINK_KIND";
const PATH_ENV: &str = "BUGSEE_SINK_MARKER";
const LOG_ENV: &str = "BUGSEE_SINK_LOG";
const SURVIVED: i32 = 7;
/// The ticket the recording secondary hands out, to tell it from the primary's.
const SECONDARY_TICKET: u64 = 77;

fn log_line(line: &str) {
    let path = std::env::var(LOG_ENV).expect("log path");
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open log");
    writeln!(f, "{line}").expect("write log");
}

/// What the front-end normalised an event to, one line per call, for the table.
fn log_event(call: &str, ev: &CrashEvent) {
    let path = format!("{}.ev", std::env::var(LOG_ENV).expect("log path"));
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open event log");
    writeln!(
        f,
        "{call} {:?} {:?} {:?} may_recover={} signo={}",
        ev.kind, ev.origin, ev.frames, ev.may_recover, ev.signo
    )
    .expect("write event log");
}

/// Records every call, in order, to the log file.
struct Recorder {
    name: &'static str,
    /// What `begin` returns (0 is `Ticket::NONE`).
    ticket: u64,
    /// What `commit` reports.
    outcome: Outcome,
}

impl Recorder {
    /// The writer's tickets are generations, which depend on the run, so the log
    /// shows only whether there was one; the secondary's own value is shown as it
    /// is.
    fn show(&self, t: Ticket) -> String {
        match (self.ticket, t.is_none()) {
            (0, true) => "none".into(),
            (0, false) => "ticket".into(),
            _ => t.raw().to_string(),
        }
    }
}

// SAFETY: a test sink; it allocates and does file I/O, which is fine for the
// plain faults these tests provoke (the faulting thread is never inside the
// allocator).
unsafe impl EvidenceSink for Recorder {
    fn begin(&self, ev: &CrashEvent) -> Ticket {
        log_line(&format!("{}:begin", self.name));
        if self.name == "P" {
            log_event("begin", ev);
        }
        Ticket::from_raw(self.ticket)
    }
    fn unwind(&self, _: &CrashEvent, t: Ticket) {
        log_line(&format!("{}:unwind({})", self.name, self.show(t)));
    }
    fn commit(&self, ev: &CrashEvent, t: Ticket) -> Outcome {
        log_line(&format!("{}:commit({})", self.name, self.show(t)));
        if self.name == "P" {
            log_event("commit", ev);
        }
        self.outcome
    }
    fn fatal_decided(&self, t: Ticket) {
        log_line(&format!("{}:fatal_decided({})", self.name, self.show(t)));
    }
    fn retract(&self, t: Ticket) {
        log_line(&format!("{}:retract({})", self.name, self.show(t)));
    }
}

fn flush_tap() {
    log_line("flush");
}

/// Tap the primary, optionally add a secondary with this commit outcome, and
/// install the handler.
fn install(secondary: Option<Outcome>) -> bugsee_native::NativeHandler {
    bugsee_native::tap_primary_sink_for_test(Arc::new(Recorder {
        name: "P",
        ticket: 0,
        outcome: Outcome::Done,
    }));
    if let Some(outcome) = secondary {
        bugsee_native::add_secondary_sink_for_test(Arc::new(Recorder {
            name: "S",
            ticket: SECONDARY_TICKET,
            outcome,
        }));
    }
    bugsee_native::tap_flush_for_test(flush_tap);
    let marker = PathBuf::from(std::env::var(PATH_ENV).expect("marker path"));
    bugsee_native::install(marker).expect("install handler")
}

fn put_default_back() {
    // SAFETY: async-signal-safe calls only.
    unsafe {
        let mut dfl: libc::sigaction = std::mem::zeroed();
        dfl.sa_sigaction = libc::SIG_DFL;
        libc::sigemptyset(&mut dfl.sa_mask);
        libc::sigaction(libc::SIGSEGV, &dfl, std::ptr::null_mut());
        libc::sigaction(libc::SIGBUS, &dfl, std::ptr::null_mut());
    }
}

static PAGE: AtomicUsize = AtomicUsize::new(0);
static ENTERED: AtomicBool = AtomicBool::new(false);

fn make_writable(info: *mut libc::siginfo_t) {
    // SAFETY: async-signal-safe calls on a page this process mapped.
    unsafe {
        let addr = (*info).si_addr() as usize & !4095;
        libc::mprotect(addr as *mut _, 4096, libc::PROT_READ | libc::PROT_WRITE);
    }
}

/// Log that the host runs, and whether the marker has its frames yet (the header
/// alone carries one, the interrupted PC).
fn log_host() {
    let marker =
        std::fs::read_to_string(std::env::var(PATH_ENV).expect("marker path")).unwrap_or_default();
    let frames = marker.lines().filter(|l| l.starts_with("frame=0x")).count();
    log_line(if frames > 1 {
        "host(frames)"
    } else {
        "host(header)"
    });
}

/// A host that fixes the fault and logs.
extern "C" fn host_recover(_: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    log_host();
    make_writable(info);
}

/// A host that fixes the fault and logs nothing, so nothing in the measured
/// window but the SDK's own path can allocate.
extern "C" fn host_recover_silent(
    _: libc::c_int,
    info: *mut libc::siginfo_t,
    _: *mut libc::c_void,
) {
    make_writable(info);
}

/// A host that gives up: the default action is back when it returns.
extern "C" fn host_decline(_: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
    log_host();
    put_default_back();
}

/// A host that ends the process with `abort()` from inside its handler.
extern "C" fn host_abort(_: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
    log_line("host");
    // SAFETY: ends the process.
    unsafe { libc::abort() };
}

/// A host that relaunches the SDK for another session while it handles the fault,
/// then ends the process with `abort()`.
extern "C" fn host_relaunch_then_abort(
    _: libc::c_int,
    _: *mut libc::siginfo_t,
    _: *mut libc::c_void,
) {
    log_line("host");
    let next = format!(
        "{}.relaunched",
        std::env::var(PATH_ENV).expect("marker path")
    );
    std::mem::forget(bugsee_native::install(PathBuf::from(next)).expect("relaunch"));
    // SAFETY: ends the process.
    unsafe { libc::abort() };
}

/// A host that is sent a `SIGABRT` the way `kill` delivers one (`si_code ==
/// SI_USER`). The kernel only lets a thread forge that for ITSELF, hence a handler
/// that signals its own thread.
#[cfg(any(target_os = "linux", target_os = "android"))]
extern "C" fn host_kill_abort(_: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
    log_line("host");
    // SAFETY: async-signal-safe syscall, to our own thread.
    unsafe {
        let mut si: libc::siginfo_t = std::mem::zeroed();
        si.si_signo = libc::SIGABRT;
        si.si_code = libc::SI_USER;
        libc::syscall(
            libc::SYS_rt_tgsigqueueinfo,
            libc::getpid() as libc::c_long,
            libc::syscall(libc::SYS_gettid) as libc::c_long,
            libc::SIGABRT as libc::c_long,
            &si as *const libc::siginfo_t,
        );
    }
}

/// The host of the thread that faults first: it never leaves its handler, so the
/// fault stays in flight, and the second thread's fault is the one that ends the
/// process.
extern "C" fn host_stuck_then_decline(
    _: libc::c_int,
    _: *mut libc::siginfo_t,
    _: *mut libc::c_void,
) {
    if !ENTERED.load(Ordering::SeqCst) {
        log_line("host-first");
        ENTERED.store(true, Ordering::SeqCst);
        loop {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    log_line("host-second");
    put_default_back();
}

/// Like [`host_stuck_then_decline`], but the second fault's host recovers it.
extern "C" fn host_stuck_then_recover(
    _: libc::c_int,
    info: *mut libc::siginfo_t,
    _: *mut libc::c_void,
) {
    if !ENTERED.load(Ordering::SeqCst) {
        log_line("host-first");
        ENTERED.store(true, Ordering::SeqCst);
        loop {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    log_line("host-second");
    make_writable(info);
}

fn install_host(
    handler: extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void),
    sig: libc::c_int,
) {
    // SAFETY: zeroed + filled sigaction.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handler as *const () as usize;
        sa.sa_flags = libc::SA_ONSTACK | libc::SA_SIGINFO;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(sig, &sa, std::ptr::null_mut());
        // A protection fault is SIGBUS on some platforms (macOS).
        if sig == libc::SIGSEGV {
            libc::sigaction(libc::SIGBUS, &sa, std::ptr::null_mut());
        }
    }
}

fn guarded_page() -> *mut u8 {
    // SAFETY: anonymous mapping.
    unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(p, libc::MAP_FAILED);
        PAGE.store(p as usize, Ordering::SeqCst);
        p as *mut u8
    }
}

fn fault_on_guarded_page() {
    let p = guarded_page();
    // SAFETY: deliberate fault.
    unsafe { std::ptr::write_volatile(p, 1) };
}

#[inline(never)]
fn fault_on_null() {
    // SAFETY: deliberate null write.
    unsafe { std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1) };
}

/// The bytes the kernel's signal frame takes on this machine (it depends on the
/// CPU), so a "small" alternate stack can be sized from it.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn kernel_frame_bytes() -> usize {
    static AT: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn probe(_: libc::c_int) {
        let here = 0u8;
        AT.store(std::ptr::addr_of!(here) as usize, Ordering::SeqCst);
    }
    std::thread::spawn(|| {
        // SAFETY: mmap/sigaltstack/sigaction with filled structs, on a thread of
        // its own so the caller's alternate stack is untouched.
        unsafe {
            let size = 128 * 1024;
            let p = libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(p, libc::MAP_FAILED);
            let st = libc::stack_t {
                ss_sp: p,
                ss_flags: 0,
                ss_size: size,
            };
            assert_eq!(libc::sigaltstack(&st, std::ptr::null_mut()), 0);
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = probe as *const () as usize;
            sa.sa_flags = libc::SA_ONSTACK;
            libc::sigemptyset(&mut sa.sa_mask);
            let mut old: libc::sigaction = std::mem::zeroed();
            libc::sigaction(libc::SIGUSR2, &sa, &mut old);
            libc::raise(libc::SIGUSR2);
            libc::sigaction(libc::SIGUSR2, &old, std::ptr::null_mut());
            let top = p as usize + size;
            AT.store(top - AT.load(Ordering::SeqCst), Ordering::SeqCst);
            libc::munmap(p, size);
        }
    })
    .join()
    .unwrap();
    AT.load(Ordering::SeqCst)
}

/// Make the calling thread's alternate stack one the handler counts as small
/// (under 32 KiB below the signal frame) yet big enough for the unwind (the
/// handler needs 8 KiB left).
fn use_small_alt_stack() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let size = kernel_frame_bytes() + 16 * 1024;
    // The smallest alternate stack the platform accepts.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let size = 32 * 1024;
    use_alt_stack_of(size);
}

/// Give the calling thread an alternate stack the handler does not count as small
/// (a spawned thread otherwise has Rust's own, which it does).
fn use_big_alt_stack() {
    use_alt_stack_of(256 * 1024);
}

fn use_alt_stack_of(size: usize) {
    // SAFETY: mmap/sigaltstack with filled structs; the mapping lives for the rest
    // of the (short-lived, child) process.
    unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(p, libc::MAP_FAILED);
        let st = libc::stack_t {
            ss_sp: p,
            ss_flags: 0,
            ss_size: size,
        };
        assert_eq!(libc::sigaltstack(&st, std::ptr::null_mut()), 0);
    }
}

fn run_as_child_if_requested() {
    let Ok(kind) = std::env::var(KIND_ENV) else {
        return;
    };
    // Where the faulting function is, as the test binary may be loaded anywhere.
    println!("FAULT_SITE {:x}", fault_on_null as *const () as usize);
    match kind.as_str() {
        // Nobody but the runtime's own handler: it declines.
        "fatal_unhosted" | "fatal_unhosted_failed" | "fatal_unhosted_timed_out" => {
            let outcome = match kind.as_str() {
                "fatal_unhosted" => Outcome::Done,
                "fatal_unhosted_failed" => Outcome::Failed,
                _ => Outcome::TimedOut,
            };
            let _handler = install(Some(outcome));
            fault_on_null();
        }
        // Nobody at all: the default action is the previous disposition.
        "fatal_no_host" => {
            put_default_back();
            let _handler = install(Some(Outcome::Done));
            fault_on_null();
        }
        "fatal_primary_only" => {
            let _handler = install(None);
            fault_on_null();
        }
        "recovered_host" => {
            install_host(host_recover, libc::SIGSEGV);
            let _handler = install(Some(Outcome::Done));
            fault_on_guarded_page();
            std::process::exit(SURVIVED);
        }
        "recovered_host_primary_only" => {
            install_host(host_recover, libc::SIGSEGV);
            let _handler = install(None);
            fault_on_guarded_page();
            std::process::exit(SURVIVED);
        }
        "declining_host" => {
            install_host(host_decline, libc::SIGSEGV);
            let _handler = install(Some(Outcome::Done));
            fault_on_null();
        }
        "nested_abort" | "nested_abort_failed" => {
            install_host(host_abort, libc::SIGSEGV);
            let outcome = if kind == "nested_abort" {
                Outcome::Done
            } else {
                Outcome::Failed
            };
            let _handler = install(Some(outcome));
            fault_on_null();
        }
        "relaunch_in_host" => {
            install_host(host_relaunch_then_abort, libc::SIGSEGV);
            let _handler = install(Some(Outcome::Done));
            fault_on_null();
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        "sent_abort" => {
            install_host(host_kill_abort, libc::SIGSEGV);
            let _handler = install(Some(Outcome::Done));
            fault_on_null();
        }
        "small_alt_stack_recovered" => {
            install_host(host_recover, libc::SIGSEGV);
            let _handler = install(Some(Outcome::Done));
            // The SDK gave the installing thread an alternate stack of its own; a
            // spawned thread keeps whatever it has.
            std::thread::spawn(|| {
                use_small_alt_stack();
                fault_on_guarded_page();
            })
            .join()
            .unwrap();
            std::process::exit(SURVIVED);
        }
        "small_alt_stack_declined" => {
            install_host(host_decline, libc::SIGSEGV);
            let _handler = install(Some(Outcome::Done));
            std::thread::spawn(|| {
                use_small_alt_stack();
                fault_on_null();
            })
            .join()
            .unwrap();
        }
        "second_fault_in_flight" => {
            install_host(host_stuck_then_decline, libc::SIGSEGV);
            let _handler = install(Some(Outcome::Done));
            let first = std::thread::spawn(|| {
                use_big_alt_stack();
                fault_on_guarded_page();
            });
            // The first fault is in its host's handler, which does not return.
            while !ENTERED.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
            fault_on_null();
            let _ = first.join();
        }
        "second_fault_recovered" => {
            install_host(host_stuck_then_recover, libc::SIGSEGV);
            let _handler = install(Some(Outcome::Done));
            std::thread::spawn(|| {
                use_big_alt_stack();
                fault_on_guarded_page();
            });
            while !ENTERED.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
            // The first fault is still in its host's handler: this one is second.
            fault_on_guarded_page();
            std::process::exit(SURVIVED);
        }
        "no_marker_path" => {
            install_host(host_decline, libc::SIGSEGV);
            let _handler = install(Some(Outcome::Done));
            // SAFETY: the child only faults, writes a log line and exits; the
            // fork hook has cleared the marker path in it.
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                fault_on_null();
                // SAFETY: not reached.
                unsafe { libc::_exit(0) };
            }
            let mut status = 0;
            // SAFETY: waits for the process just forked.
            unsafe { libc::waitpid(pid, &mut status, 0) };
            std::process::exit(if libc::WIFSIGNALED(status) {
                100 + libc::WTERMSIG(status)
            } else {
                0
            });
        }
        "recovered_no_alloc" => {
            install_host(host_recover_silent, libc::SIGSEGV);
            let marker = PathBuf::from(std::env::var(PATH_ENV).expect("marker path"));
            bugsee_native::add_secondary_sink_for_test(Arc::new(&COUNTER));
            let _handler = bugsee_native::install(marker).expect("install handler");
            let p = guarded_page();
            COUNTING.with(|c| c.set(true));
            // SAFETY: deliberate fault the host recovers from. The real writer runs
            // `begin` and `retract` on this thread.
            unsafe { std::ptr::write_volatile(p, 1) };
            COUNTING.with(|c| c.set(false));
            println!("ALLOCS {}", ALLOCS.load(Ordering::SeqCst));
            println!(
                "CALLS begin={} unwind={} commit={} retract={}",
                COUNTER.begin.load(Ordering::SeqCst),
                COUNTER.unwind.load(Ordering::SeqCst),
                COUNTER.commit.load(Ordering::SeqCst),
                COUNTER.retract.load(Ordering::SeqCst)
            );
            std::process::exit(SURVIVED);
        }
        "fatal_no_alloc" => {
            let marker = PathBuf::from(std::env::var(PATH_ENV).expect("marker path"));
            bugsee_native::add_secondary_sink_for_test(Arc::new(Snapshot));
            let _handler = bugsee_native::install(marker).expect("install handler");
            // The in-flight flush runs after the last sink: report what was
            // allocated up to there, from inside the dying handler.
            bugsee_native::tap_flush_for_test(report_allocs);
            COUNTING.with(|c| c.set(true));
            fault_on_null();
        }
        other => panic!("unknown kind {other}"),
    }
    std::process::exit(0);
}

struct Run {
    status: std::process::ExitStatus,
    log: Vec<String>,
    /// The event the primary was begun with or committed, one line per call.
    events: Vec<String>,
    stdout: String,
    /// The marker the child left behind.
    marker: String,
    /// The marker of a second session the child relaunched into, if any.
    relaunched: String,
}

fn run_child(kind: &str) -> Run {
    let dir = std::env::temp_dir().join(format!("bugsee-sink-{}-{kind}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("calls.log");
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["unix_sink_sequences", "--exact", "--nocapture"])
        .env(KIND_ENV, kind)
        .env(PATH_ENV, dir.join("crash_info.bgsfile"))
        .env(LOG_ENV, &log)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn child");
    let pid = child.id() as libc::pid_t;
    // A child that hangs must fail the test, not the suite.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    let output = match rx.recv_timeout(std::time::Duration::from_secs(60)) {
        Ok(out) => out.unwrap(),
        Err(_) => {
            // SAFETY: kills the child we spawned.
            unsafe { libc::kill(pid, libc::SIGKILL) };
            let seen = std::fs::read_to_string(&log).unwrap_or_default();
            panic!("{kind}: the child hung; log so far: {seen:?}");
        }
    };
    let lines = |path: PathBuf| -> Vec<String> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    };
    let run = Run {
        status: output.status,
        log: lines(log.clone()),
        events: lines(dir.join("calls.log.ev")),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        marker: std::fs::read_to_string(dir.join("crash_info.bgsfile")).unwrap_or_default(),
        relaunched: std::fs::read_to_string(dir.join("crash_info.bgsfile.relaunched"))
            .unwrap_or_default(),
    };
    let _ = std::fs::remove_dir_all(&dir);
    run
}

impl Run {
    /// Died of a memory fault (a protection fault is `SIGBUS` on macOS).
    fn died_of_fault(&self) -> bool {
        matches!(self.status.signal(), Some(libc::SIGSEGV | libc::SIGBUS))
    }

    /// The walk starts at the interrupted code, not in the handler or the sink set:
    /// the faulting function is among the first frames (in an unoptimised build the
    /// write itself is a call, so it may be the second).
    fn assert_walk_starts_at_the_fault(&self) {
        let site = self
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("FAULT_SITE "))
            .expect("the child reports the faulting function");
        let site = usize::from_str_radix(site, 16).unwrap();
        let first: Vec<usize> = self
            .marker
            .lines()
            .filter_map(|l| l.strip_prefix("frame=0x"))
            .map(|h| usize::from_str_radix(h, 16).unwrap())
            .take(3)
            .collect();
        assert!(
            first.iter().any(|f| (site..site + 0x100).contains(f)),
            "none of the first frames {first:x?} is in the faulting function at {site:#x}"
        );
    }

    fn frame_lines(&self) -> usize {
        self.marker
            .lines()
            .filter(|l| l.starts_with("frame=0x"))
            .count()
    }
}

/// Every call of a fatal fault with a secondary and a ticketed primary, in order.
const FATAL: [&str; 7] = [
    "P:begin",
    "S:begin",
    "P:fatal_decided(ticket)",
    "S:commit(77)",
    "P:unwind(ticket)",
    "P:commit(ticket)",
    "flush",
];

const EVENT: &str = "Signal Fault Full may_recover=true signo=11";
const FATAL_EVENT: &str = "Signal Fault Full may_recover=false signo=11";

#[test]
fn unix_sink_sequences() {
    run_as_child_if_requested();

    // A fatal fault: the secondary's commit precedes the primary's unwind, and the
    // flush comes after the last sink. The header and the frames are on disk.
    let run = run_child("fatal_unhosted");
    assert!(run.died_of_fault(), "{:?}", run.status);
    assert_eq!(run.log, FATAL);
    assert_eq!(
        run.events,
        [format!("begin {EVENT}"), format!("commit {FATAL_EVENT}")]
    );
    assert!(run.marker.contains("signal=11"), "{:?}", run.marker);
    assert!(run.frame_lines() > 1, "{:?}", run.marker);
    run.assert_walk_starts_at_the_fault();

    // With no handler before ours at all (the default action), the same.
    let run = run_child("fatal_no_host");
    assert!(run.died_of_fault(), "{:?}", run.status);
    assert_eq!(run.log, FATAL);
    assert!(run.frame_lines() > 1, "{:?}", run.marker);

    // A secondary that failed or gave up is the same sequence as one that sent.
    for kind in ["fatal_unhosted_failed", "fatal_unhosted_timed_out"] {
        assert_eq!(run_child(kind).log, FATAL, "{kind}");
    }

    // Primary only: begin, then fatal_decided, unwind, commit; the flush last.
    let run = run_child("fatal_primary_only");
    assert_eq!(
        run.log,
        [
            "P:begin",
            "P:fatal_decided(ticket)",
            "P:unwind(ticket)",
            "P:commit(ticket)",
            "flush"
        ]
    );

    // A host that recovered the fault: begin before the host ran, then a retract
    // that gives each sink its own ticket. No unwind, no commit and no flush, and
    // no marker left.
    let run = run_child("recovered_host");
    assert_eq!(run.status.code(), Some(SURVIVED), "{:?}", run.status);
    assert_eq!(
        run.log,
        [
            "P:begin",
            "S:begin",
            "host(header)",
            "P:retract(ticket)",
            "S:retract(77)"
        ]
    );
    assert_eq!(run.events, [format!("begin {EVENT}")]);
    assert_eq!(run.marker, "");
    let run = run_child("recovered_host_primary_only");
    assert_eq!(run.status.code(), Some(SURVIVED), "{:?}", run.status);
    assert_eq!(run.log, ["P:begin", "host(header)", "P:retract(ticket)"]);

    // A host that declined: the fatal sequence follows the host.
    let run = run_child("declining_host");
    assert!(run.died_of_fault(), "{:?}", run.status);
    assert_eq!(
        run.log,
        [
            "P:begin",
            "S:begin",
            "host(header)",
            "P:fatal_decided(ticket)",
            "S:commit(77)",
            "P:unwind(ticket)",
            "P:commit(ticket)",
            "flush"
        ]
    );
    assert!(run.frame_lines() > 1, "{:?}", run.marker);
    run.assert_walk_starts_at_the_fault();

    // A host that ends the process with `abort()` from inside its handler: the
    // nested handler completes the ORIGINAL fault's report. Its event is built
    // from the chain slot, which keeps the primary's ticket only, so the
    // secondary commits under none.
    let run = run_child("nested_abort");
    assert_eq!(run.status.signal(), Some(libc::SIGABRT), "{:?}", run.status);
    let nested = [
        "P:begin",
        "S:begin",
        "host",
        "P:fatal_decided(ticket)",
        "S:commit(0)",
        "P:unwind(ticket)",
        "P:commit(ticket)",
        "flush",
    ];
    assert_eq!(run.log, nested);
    assert_eq!(
        run.events,
        [
            format!("begin {EVENT}"),
            "commit Signal NestedAbort Full may_recover=false signo=11".to_string()
        ]
    );
    assert!(run.marker.contains("signal=11"), "{:?}", run.marker);
    assert!(run.frame_lines() > 1, "{:?}", run.marker);
    run.assert_walk_starts_at_the_fault();
    assert_eq!(run_child("nested_abort_failed").log, nested);

    // The SDK relaunched into another session while the host handled the fault,
    // and the host then aborted: the original fault's frames go to the file its
    // header is in, and the new session's file is untouched. (The nested handler
    // loads the set of the new session, so the first session's sinks see no
    // `commit`: the sink sets are not yet tracked per fault, which the later
    // relaunch work does.)
    let run = run_child("relaunch_in_host");
    assert_eq!(run.status.signal(), Some(libc::SIGABRT), "{:?}", run.status);
    assert!(run.marker.contains("signal=11"), "{:?}", run.marker);
    assert!(run.frame_lines() > 1, "{:?}", run.marker);
    assert_eq!(run.relaunched, "");
    assert_eq!(run.marker.matches("signal=").count(), 1, "{:?}", run.marker);
    // The first session's sinks began the fault; the second session's set (with
    // no test sinks) finished it, and the flush ran once.
    assert_eq!(run.log, ["P:begin", "S:begin", "host", "flush"]);

    // A `SIGABRT` sent with `kill` from the host's handler (only Linux can tell it
    // from `abort()`): reported as itself, header only, committed under none (no
    // `begin` ran for it), the primary first.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let run = run_child("sent_abort");
        assert_eq!(run.status.signal(), Some(libc::SIGABRT), "{:?}", run.status);
        assert_eq!(
            run.log,
            [
                "P:begin",
                "S:begin",
                "host",
                "P:fatal_decided(none)",
                "P:commit(none)",
                "S:commit(0)",
                "flush"
            ]
        );
        assert_eq!(
            run.events,
            [
                format!("begin {EVENT}"),
                "commit Signal SentSignal HeaderOnly may_recover=false signo=6".to_string()
            ]
        );
        assert!(run.marker.contains("signal=6"), "{:?}", run.marker);
        assert_eq!(run.frame_lines(), 1, "header only: {:?}", run.marker);
    }

    // A small alternate stack: the frames are written BEFORE the host runs (so
    // `unwind` follows `begin`), and a recovered fault only retracts.
    let run = run_child("small_alt_stack_recovered");
    assert_eq!(run.status.code(), Some(SURVIVED), "{:?}", run.status);
    assert_eq!(
        run.log,
        [
            "P:begin",
            "S:begin",
            "P:unwind(ticket)",
            "host(frames)",
            "P:retract(ticket)",
            "S:retract(77)"
        ]
    );
    assert_eq!(run.marker, "");
    // ... and a declined one does not unwind again: the frames are on disk.
    let run = run_child("small_alt_stack_declined");
    assert!(run.died_of_fault(), "{:?}", run.status);
    assert_eq!(
        run.log,
        [
            "P:begin",
            "S:begin",
            "P:unwind(ticket)",
            "host(frames)",
            "P:fatal_decided(ticket)",
            "S:commit(77)",
            "P:commit(ticket)",
            "flush"
        ]
    );
    let frames: Vec<_> = run
        .marker
        .lines()
        .filter(|l| l.starts_with("frame=0x"))
        .collect();
    assert!(frames.len() > 1, "{:?}", run.marker);
    run.assert_walk_starts_at_the_fault();
    assert_eq!(
        run.marker.matches("signal=").count(),
        1,
        "one header: {:?}",
        run.marker
    );

    // A second fault while the first is in flight: it gets no ticket from the
    // primary (the secondary's own is unaffected), and as it is fatal the primary
    // writes the whole report first, then the secondary sends.
    let run = run_child("second_fault_in_flight");
    assert!(run.died_of_fault(), "{:?}", run.status);
    assert_eq!(
        run.log,
        [
            "P:begin",
            "S:begin",
            "host-first",
            "P:begin",
            "S:begin",
            "host-second",
            "P:fatal_decided(none)",
            "P:commit(none)",
            "S:commit(77)",
            "flush"
        ]
    );
    // The report is the second fault's (a write to address 0), whole.
    assert!(run.marker.contains("address=0x0\n"), "{:?}", run.marker);
    assert!(run.frame_lines() > 1, "{:?}", run.marker);
    run.assert_walk_starts_at_the_fault();

    // A second fault in flight that the host recovers: the primary has no ticket
    // to retract, and the secondary, which has one, still gets its `retract`.
    let run = run_child("second_fault_recovered");
    assert_eq!(run.status.code(), Some(SURVIVED), "{:?}", run.status);
    assert_eq!(
        run.log,
        [
            "P:begin",
            "S:begin",
            "host-first",
            "P:begin",
            "S:begin",
            "host-second",
            "P:retract(none)",
            "S:retract(77)"
        ]
    );

    // No marker path (a fork child): `begin` is still called and nothing after it
    // is, and so no flush either.
    let run = run_child("no_marker_path");
    let code = run.status.code();
    assert!(
        code == Some(100 + libc::SIGSEGV) || code == Some(100 + libc::SIGBUS),
        "{:?}",
        run.status
    );
    assert_eq!(run.log, ["P:begin", "S:begin", "host(header)"]);
    assert_eq!(run.marker, "");
}

#[test]
fn unix_recovered_path_does_not_allocate() {
    // `begin` and `retract` of the real writer, through a real fault, allocate
    // nothing. The counting secondary shows the event really went through the set.
    let run = run_child("recovered_no_alloc");
    assert_eq!(run.status.code(), Some(SURVIVED), "{}", run.stdout);
    assert!(
        run.stdout.lines().any(|l| l == "ALLOCS 0"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout
            .lines()
            .any(|l| l == "CALLS begin=1 unwind=0 commit=0 retract=1"),
        "{}",
        run.stdout
    );
}

#[test]
fn unix_fatal_path_does_not_allocate() {
    // `begin` and `fatal_decided` (up to the secondaries' `commit`) allocate
    // nothing, and neither does the rest of the sequence up to the flush on Apple.
    // The unwind that follows the secondaries is best effort by contract (on Linux
    // the unwinder is the system's), so there it is reported, not required.
    let run = run_child("fatal_no_alloc");
    assert!(run.died_of_fault(), "{:?} {}", run.status, run.stdout);
    assert!(
        run.stdout.lines().any(|l| l == "ALLOCS_AT_COMMIT 0"),
        "{}",
        run.stdout
    );
    #[cfg(target_vendor = "apple")]
    assert!(
        run.stdout.lines().any(|l| l == "ALLOCS 0"),
        "{}",
        run.stdout
    );
    // The real writer did write: the header, so the measured path was the real one.
    assert!(run.marker.contains("signal=11"), "{:?}", run.marker);
}
