//
//  crash_sink_windows.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The call sequence of the Windows crash path through the sink set, observed
//! through real hooked events.
//!
//! A recording sink taps the primary (the in-process writer) and a second one is
//! added as a secondary. Each child process installs the handler, provokes one
//! event and leaves a log of every call, in order, in a file (a fatal event ends
//! the process, so the log is written as it goes). The parent compares the log with
//! a table:
//!
//! * a fatal event: `begin` before anything else, the secondary's `commit` before
//!   the primary's `unwind`, the primary's `commit`, and the in-flight flush after
//!   the last sink;
//! * a failing or timed-out secondary changes nothing in that sequence;
//! * an event the host may recover from: `begin` and `unwind`, no `commit`, and a
//!   `retract` that gives each sink its own ticket once the host's handler returned
//!   (or none at all while the host's `SIGABRT` function leaves the event undecided).
//!
//! Each case runs in a child process that re-enters the same test function.

#![cfg(windows)]

use bugsee_native_api::{CrashEvent, EvidenceSink, Outcome, Ticket};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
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

fn report_allocs() {
    COUNTING.with(|c| c.set(false));
    let mut out = std::io::stdout();
    let _ = writeln!(out, "ALLOCS {}", ALLOCS.load(Ordering::SeqCst));
    let _ = out.flush();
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
    fn retract(&self, _: u32, _: Ticket) {
        self.retract.fetch_add(1, Ordering::SeqCst);
    }
}

/// A host invalid-parameter handler that does nothing, so nothing in the measured
/// window but the SDK's own path can allocate.
unsafe extern "C" fn host_invalid_parameter_silent(
    _: *const u16,
    _: *const u16,
    _: *const u16,
    _: u32,
    _: usize,
) {
}

const KIND_ENV: &str = "BUGSEE_SINK_KIND";
const PATH_ENV: &str = "BUGSEE_SINK_MARKER";
const LOG_ENV: &str = "BUGSEE_SINK_LOG";
const SURVIVED: i32 = 7;
const SIGABRT: i32 = 22;
/// The ticket the recording secondary hands out, to tell it from the primary's.
const SECONDARY_TICKET: u64 = 77;

type InvalidParameterHandler = unsafe extern "C" fn(*const u16, *const u16, *const u16, u32, usize);

unsafe extern "C" {
    fn _set_invalid_parameter_handler(
        new: Option<InvalidParameterHandler>,
    ) -> Option<InvalidParameterHandler>;
    fn signal(sig: i32, handler: usize) -> usize;
    fn raise(sig: i32) -> i32;
    fn _purecall() -> i32;
}

unsafe extern "C-unwind" {
    /// Fails (returns -1) through the invalid-parameter handler: no such descriptor.
    fn _close(fd: i32) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn RaiseException(code: u32, flags: u32, nargs: u32, args: *const usize);
}

fn log_line(line: &str) {
    let path = std::env::var(LOG_ENV).expect("log path");
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open log");
    writeln!(f, "{line}").expect("write log");
}

/// The faulting thread `begin` was given. `retract` must be handed the same one.
static BEGIN_TID: AtomicU32 = AtomicU32::new(0);

/// Records every call, in order, to the log file.
struct Recorder {
    name: &'static str,
    /// What `begin` returns (0 is `Ticket::NONE`).
    ticket: u64,
    /// What `commit` reports.
    outcome: Outcome,
}

impl Recorder {
    /// The writer's tickets are addresses, so the log shows only whether there was
    /// one; the secondary's own value is shown as it is.
    fn show(&self, t: Ticket) -> String {
        match (self.ticket, t.is_none()) {
            (0, true) => "none".into(),
            (0, false) => "ticket".into(),
            _ => t.raw().to_string(),
        }
    }
}

// SAFETY: a test sink; it allocates and does file I/O, which is fine for the
// plain access violations and CRT events these tests provoke.
unsafe impl EvidenceSink for Recorder {
    fn begin(&self, ev: &CrashEvent) -> Ticket {
        log_line(&format!("{}:begin", self.name));
        if self.name == "P" {
            BEGIN_TID.store(ev.tid, Ordering::SeqCst);
            // What the front-end normalised the event to, for the table.
            let path = format!("{}.ev", std::env::var(LOG_ENV).expect("log path"));
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .expect("open event log");
            writeln!(
                f,
                "{:?} {:?} may_recover={} native_code={:#x} signo={} fault_seq={}",
                ev.kind, ev.origin, ev.may_recover, ev.native_code as u32, ev.signo, ev.fault_seq
            )
            .expect("write event log");
        }
        Ticket::from_raw(self.ticket)
    }
    fn unwind(&self, _: &CrashEvent, t: Ticket) {
        log_line(&format!("{}:unwind({})", self.name, self.show(t)));
    }
    fn commit(&self, _: &CrashEvent, t: Ticket) -> Outcome {
        log_line(&format!("{}:commit({})", self.name, self.show(t)));
        self.outcome
    }
    fn fatal_decided(&self, t: Ticket) {
        log_line(&format!("{}:fatal_decided({})", self.name, self.show(t)));
    }
    fn retract(&self, tid: u32, t: Ticket) {
        // The thread `retract` names is the faulting thread `begin` was given, not
        // whichever thread settles the event.
        if tid == 0 || tid != BEGIN_TID.load(Ordering::SeqCst) {
            log_line(&format!(
                "BAD_TID retract={tid} begin={}",
                BEGIN_TID.load(Ordering::SeqCst)
            ));
        }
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
    bugsee_native::tap_flush_for_test(flush_tap);
    let marker = PathBuf::from(std::env::var(PATH_ENV).expect("marker path"));
    let mut config = bugsee_native::BackendConfig::new(marker);
    if let Some(outcome) = secondary {
        config = config.with_sink(Arc::new(Recorder {
            name: "S",
            ticket: SECONDARY_TICKET,
            outcome,
        }));
    }
    bugsee_native::install_with(&bugsee_native::InProcessBackend, config).expect("install handler")
}

unsafe extern "C" fn host_invalid_parameter(
    _: *const u16,
    _: *const u16,
    _: *const u16,
    _: u32,
    _: usize,
) {
    log_line("host");
}

/// What the chaining host handler below was given as its previous handler.
static HOST_PREVIOUS: AtomicUsize = AtomicUsize::new(0);

/// A host invalid-parameter handler that chains to what it displaced (the SDK's
/// handler, once the SDK is behind it) and then returns.
unsafe extern "C" fn host_invalid_parameter_chaining(
    expr: *const u16,
    func: *const u16,
    file: *const u16,
    line: u32,
    reserved: usize,
) {
    log_line("host");
    let prev = HOST_PREVIOUS.load(Ordering::SeqCst);
    if prev != 0 {
        // SAFETY: stored from the value `_set_invalid_parameter_handler` returned.
        unsafe {
            std::mem::transmute::<usize, InvalidParameterHandler>(prev)(
                expr, func, file, line, reserved,
            )
        };
    }
}

/// A host `SIGABRT` function that only returns.
extern "C" fn host_abort_quiet(_sig: i32) {
    log_line("host");
}

fn run_as_child_if_requested() {
    let Ok(kind) = std::env::var(KIND_ENV) else {
        return;
    };
    match kind.as_str() {
        "fatal_uef" | "fatal_uef_failed" | "fatal_uef_timed_out" => {
            let outcome = match kind.as_str() {
                "fatal_uef" => Outcome::Done,
                "fatal_uef_failed" => Outcome::Failed,
                _ => Outcome::TimedOut,
            };
            let _handler = install(Some(outcome));
            // SAFETY: deliberate null write; nobody handles it.
            unsafe {
                std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1)
            };
        }
        "fatal_veh" => {
            let _handler = install(Some(Outcome::Done));
            // SAFETY: raises heap corruption as an exception nobody handles; the
            // vectored handler reports it, the unhandled filter must not again.
            unsafe { RaiseException(0xC000_0374, 0, 0, std::ptr::null()) };
        }
        "fatal_primary_only" => {
            let _handler = install(None);
            // SAFETY: deliberate null write; nobody handles it.
            unsafe {
                std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1)
            };
        }
        "recovered_iph" => {
            // SAFETY: registers a handler with the documented signature.
            unsafe { _set_invalid_parameter_handler(Some(host_invalid_parameter)) };
            let _handler = install(Some(Outcome::Done));
            // SAFETY: deliberately invalid argument; the host handler returns.
            unsafe { _close(-1) };
            std::process::exit(SURVIVED);
        }
        // The handler in force before the SDK is installed over it again, adopted
        // by a check, and installed over ours once more: the event reaches the SDK
        // only through that handler, which is still running above it.
        "iph_host_on_top_stops" => {
            // SAFETY: registers handlers with the documented signature.
            unsafe { _set_invalid_parameter_handler(Some(host_invalid_parameter_chaining)) };
            let _handler = install(Some(Outcome::Done));
            // The host installs it again over ours (so it calls ours), and a check
            // adopts it.
            // SAFETY: as above.
            let prev =
                unsafe { _set_invalid_parameter_handler(Some(host_invalid_parameter_chaining)) };
            HOST_PREVIOUS.store(prev.map_or(0, |f| f as usize), Ordering::SeqCst);
            if bugsee_native::reassert_crash_handlers()
                != (bugsee_native::HandlerCheck::Checked { replaced: 1 })
            {
                std::process::exit(3);
            }
            // And over ours once more, with no check since.
            // SAFETY: as above.
            let prev =
                unsafe { _set_invalid_parameter_handler(Some(host_invalid_parameter_chaining)) };
            HOST_PREVIOUS.store(prev.map_or(0, |f| f as usize), Ordering::SeqCst);
            // SAFETY: deliberately invalid argument; the host handler returns.
            unsafe { _close(-1) };
            std::process::exit(SURVIVED);
        }
        "recovered_iph_primary_only" => {
            // SAFETY: registers a handler with the documented signature.
            unsafe { _set_invalid_parameter_handler(Some(host_invalid_parameter)) };
            let _handler = install(None);
            // SAFETY: deliberately invalid argument; the host handler returns.
            unsafe { _close(-1) };
            std::process::exit(SURVIVED);
        }
        "recovered_iph_no_alloc" => {
            // SAFETY: registers a handler with the documented signature.
            unsafe { _set_invalid_parameter_handler(Some(host_invalid_parameter_silent)) };
            let marker = PathBuf::from(std::env::var(PATH_ENV).expect("marker path"));
            let config = bugsee_native::BackendConfig::new(marker).with_sink(Arc::new(&COUNTER));
            let _handler = bugsee_native::install_with(&bugsee_native::InProcessBackend, config)
                .expect("install handler");
            COUNTING.with(|c| c.set(true));
            // SAFETY: deliberately invalid argument; the host handler returns. The
            // real writer runs `begin`, `unwind` and `retract` on this thread.
            unsafe { _close(-1) };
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
        "fatal_purecall" | "fatal_crt_abort" => {
            let _handler = install(Some(Outcome::Done));
            if kind == "fatal_purecall" {
                // SAFETY: a pure virtual call; the CRT handler returns and the CRT
                // then aborts, which is the same event.
                unsafe { _purecall() };
            } else {
                // SAFETY: nobody handles it; the default action ends the process.
                unsafe { raise(SIGABRT) };
            }
        }
        "fatal_no_alloc" => {
            let marker = PathBuf::from(std::env::var(PATH_ENV).expect("marker path"));
            let _handler = bugsee_native::install(marker).expect("install handler");
            // The in-flight flush runs after the last sink: report what was
            // allocated up to there, from inside the dying handler.
            bugsee_native::tap_flush_for_test(report_allocs);
            COUNTING.with(|c| c.set(true));
            // SAFETY: deliberate null write; nobody handles it.
            unsafe {
                std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1)
            };
        }
        "undecided_abort" => {
            // SAFETY: registers a handler with the documented signature.
            unsafe { signal(SIGABRT, host_abort_quiet as *const () as usize) };
            let _handler = install(Some(Outcome::Done));
            // SAFETY: the host function returns, so `raise` returns.
            unsafe { raise(SIGABRT) };
            std::process::exit(SURVIVED);
        }
        other => panic!("unknown kind {other}"),
    }
    std::process::exit(0);
}

struct Run {
    code: Option<i32>,
    log: Vec<String>,
    /// The event the primary was begun with, one line per event.
    events: Vec<String>,
    stdout: String,
    /// The marker the child left behind.
    marker: String,
}

fn run_child(kind: &str) -> Run {
    let dir = std::env::temp_dir().join(format!("bugsee-sink-{}-{kind}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("calls.log");
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["windows_sink_sequences", "--exact", "--nocapture"])
        .env(KIND_ENV, kind)
        .env(PATH_ENV, dir.join("crash_info.bgsfile"))
        .env(LOG_ENV, &log);
    let output = cmd.output().expect("spawn child");
    let lines = |path: PathBuf| -> Vec<String> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    };
    let run = Run {
        code: output.status.code(),
        log: lines(log.clone()),
        events: lines(dir.join("calls.log.ev")),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        marker: std::fs::read_to_string(dir.join("crash_info.bgsfile")).unwrap_or_default(),
    };
    let _ = std::fs::remove_dir_all(&dir);
    run
}

/// Every call of a fatal event with a secondary, in order.
const FATAL: [&str; 7] = [
    "P:begin",
    "S:begin",
    "P:fatal_decided(ticket)",
    "S:commit(77)",
    "P:unwind(ticket)",
    "P:commit(ticket)",
    "flush",
];

#[test]
fn windows_sink_sequences() {
    run_as_child_if_requested();

    // A fatal unhandled exception: the secondary's commit precedes the primary's
    // unwind, and the flush comes after the last sink.
    let run = run_child("fatal_uef");
    assert_eq!(run.code.map(|c| c as u32), Some(0xC000_0005));
    assert_eq!(run.log, FATAL);
    assert_eq!(
        run.events,
        ["Exception Fault may_recover=false native_code=0xc0000005 signo=11 fault_seq=1"]
    );

    // A secondary that failed or gave up is the same sequence as one that sent.
    for kind in ["fatal_uef_failed", "fatal_uef_timed_out"] {
        assert_eq!(run_child(kind).log, FATAL, "{kind}");
    }

    // Heap corruption is reported once: one `begin`, whichever hook saw it.
    let run = run_child("fatal_veh");
    assert_eq!(run.log, FATAL);
    assert_eq!(
        run.events,
        ["HeapCorruption Fault may_recover=false native_code=0xc0000374 signo=6 fault_seq=1"]
    );

    // The CRT's own fail-fast paths take the same road, as synthetic events.
    let run = run_child("fatal_purecall");
    assert_eq!(run.log, FATAL);
    assert_eq!(
        run.events,
        ["PureCall CrtSynthetic may_recover=false native_code=0xc0000025 signo=6 fault_seq=1"]
    );
    let run = run_child("fatal_crt_abort");
    assert_eq!(run.log, FATAL);
    assert_eq!(
        run.events,
        ["CrtAbort CrtSynthetic may_recover=false native_code=0x40000015 signo=6 fault_seq=1"]
    );

    // Primary only: begin, then unwind, then commit; the flush last.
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

    // A host invalid-parameter handler that returned: begin and unwind before the
    // host ran, then a retract that gives each sink its own ticket. No commit and
    // no flush.
    let run = run_child("recovered_iph");
    assert_eq!(run.code, Some(SURVIVED));
    assert_eq!(
        run.log,
        [
            "P:begin",
            "S:begin",
            "P:unwind(ticket)",
            "host",
            "P:retract(ticket)",
            "S:retract(77)",
        ]
    );
    assert_eq!(
        run.events,
        ["InvalidParameter CrtSynthetic may_recover=true native_code=0xc000000d signo=6 fault_seq=1"]
    );
    // A host handler that sits on top of the SDK's and chains to it: it is already
    // running above the SDK's, nothing behind ours is left to call, so the SDK
    // reports nothing (it could not tell when the handler above is done, and the
    // marker would be a false crash if the process carries on).
    let run = run_child("iph_host_on_top_stops");
    assert_eq!(run.code, Some(SURVIVED));
    assert_eq!(run.log, ["host"]);
    assert!(run.events.is_empty(), "{:?}", run.events);
    assert!(run.marker.is_empty(), "{:?}", run.marker);

    let run = run_child("recovered_iph_primary_only");
    assert_eq!(run.code, Some(SURVIVED));
    assert_eq!(
        run.log,
        ["P:begin", "P:unwind(ticket)", "host", "P:retract(ticket)"]
    );

    // A host `SIGABRT` function that returned: the event stays undecided, so there
    // is neither a commit, nor a retract, nor a flush.
    let run = run_child("undecided_abort");
    assert_eq!(run.code, Some(SURVIVED));
    assert_eq!(run.log, ["P:begin", "S:begin", "P:unwind(ticket)", "host"]);
    assert_eq!(
        run.events,
        ["CrtAbort CrtSynthetic may_recover=true native_code=0x40000015 signo=6 fault_seq=1"]
    );
}

#[test]
fn windows_crash_path_does_not_allocate() {
    // `begin`, `unwind` and `retract` of the real writer, through a real hooked
    // event, allocate nothing. The counting secondary shows the event really went
    // through the set.
    let run = run_child("recovered_iph_no_alloc");
    assert_eq!(run.code, Some(SURVIVED), "{}", run.stdout);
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
fn windows_fatal_path_does_not_allocate() {
    // The whole fatal sequence up to the flush (`begin`, `fatal_decided`, the frame
    // walk, `commit`) allocates nothing.
    let run = run_child("fatal_no_alloc");
    assert_eq!(
        run.code.map(|c| c as u32),
        Some(0xC000_0005),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.lines().any(|l| l == "ALLOCS 0"),
        "{}",
        run.stdout
    );
    // The real writer did write: the header, so the measured path was the real one.
    assert!(run.marker.contains("signal=11"), "{:?}", run.marker);
}
