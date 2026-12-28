//
//  sink_lifecycle_windows.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Sinks and observers configured with `BackendConfig::with_sink` and
//! `with_observer`, and what happens to them over the life of the hooks, on Windows.
//!
//! Each case runs in a child process that re-enters the same test function:
//!
//! * an observer is told of a committed event after the sinks and before the flush,
//!   and of a retracted one;
//! * a relaunch (the hooks are uninstalled, then installed again) while a fatal
//!   event's secondary `commit` is blocked does not close the old sink's handle (a
//!   handle opened meanwhile gets another value, and the late `commit` reaches its
//!   own file);
//! * `launch`/`stop` cycles with a sink that owns a handle, with and without an
//!   event the host recovered from, leave the handle count where it was;
//! * more sinks than a set holds are refused and leave the running hooks as they were.

#![cfg(windows)]

use bugsee_native_api::{BackendConfig, CrashEvent, CrashObserver, EvidenceSink, Outcome, Ticket};
use std::io::Write;
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;

const KIND_ENV: &str = "BUGSEE_LIFECYCLE_KIND";
const DIR_ENV: &str = "BUGSEE_LIFECYCLE_DIR";
const SURVIVED: i32 = 7;
/// The ticket the recording secondary hands out.
const TICKET: u64 = 77;

type InvalidParameterHandler = unsafe extern "C" fn(*const u16, *const u16, *const u16, u32, usize);

unsafe extern "C" {
    fn _set_invalid_parameter_handler(
        new: Option<InvalidParameterHandler>,
    ) -> Option<InvalidParameterHandler>;
}

unsafe extern "C-unwind" {
    /// Fails (returns -1) through the invalid-parameter handler: no such descriptor.
    fn _close(fd: i32) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut core::ffi::c_void;
    fn GetProcessHandleCount(process: *mut core::ffi::c_void, count: *mut u32) -> i32;
    fn GetCurrentThreadId() -> u32;
}

/// A host invalid-parameter handler that returns: the process goes on.
unsafe extern "C" fn host_invalid_parameter(
    _: *const u16,
    _: *const u16,
    _: *const u16,
    _: u32,
    _: usize,
) {
}

/// Set once the first host handler is running; it then waits for [`GATE`].
static HOST_ENTERED: AtomicBool = AtomicBool::new(false);
static FIRST_HOST_TAKEN: AtomicBool = AtomicBool::new(false);

/// A host invalid-parameter handler whose first call stays inside until the gate
/// opens, so a second event can be reported while it runs; every other call returns.
unsafe extern "C" fn blocking_host_invalid_parameter(
    _: *const u16,
    _: *const u16,
    _: *const u16,
    _: u32,
    _: usize,
) {
    if !FIRST_HOST_TAKEN.swap(true, Ordering::SeqCst) {
        HOST_ENTERED.store(true, Ordering::SeqCst);
        let start = std::time::Instant::now();
        while !GATE.load(Ordering::SeqCst) && start.elapsed().as_secs() < 20 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
}

fn dir() -> PathBuf {
    PathBuf::from(std::env::var(DIR_ENV).expect("dir"))
}

fn marker() -> PathBuf {
    dir().join("crash_info.bgsfile")
}

fn log_line(line: &str) {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir().join("calls.log"))
        .expect("open log");
    writeln!(f, "{line}").expect("write log");
}

fn handle_count() -> u32 {
    let mut n = 0u32;
    // SAFETY: queries this process's own handle count into a live integer.
    let ok = unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut n) };
    assert_ne!(ok, 0);
    n
}

/// The faulting thread `begin` was given. `retract` must be handed the same one.
static BEGIN_TID: AtomicU32 = AtomicU32::new(0);
/// What the last `retract` was told, and the thread it ran on.
static RETRACT_TID: AtomicU32 = AtomicU32::new(0);
static RETRACT_THREAD: AtomicU32 = AtomicU32::new(0);

/// A secondary that logs the calls that matter here.
struct Recorder;

// SAFETY: test sink; allocation and file I/O are fine for the plain events these
// tests provoke.
unsafe impl EvidenceSink for Recorder {
    fn begin(&self, ev: &CrashEvent) -> Ticket {
        BEGIN_TID.store(ev.tid, Ordering::SeqCst);
        log_line("S:begin");
        Ticket::from_raw(TICKET)
    }
    fn commit(&self, _: &CrashEvent, t: Ticket) -> Outcome {
        log_line(&format!("S:commit({})", t.raw()));
        Outcome::Done
    }
    fn retract(&self, tid: u32, t: Ticket) {
        // The thread `retract` names is the faulting thread `begin` was given (and
        // `commit` would get), not whichever thread runs the retract.
        if tid == 0 || tid != BEGIN_TID.load(Ordering::SeqCst) {
            log_line(&format!(
                "BAD_TID retract={tid} begin={}",
                BEGIN_TID.load(Ordering::SeqCst)
            ));
        }
        RETRACT_TID.store(tid, Ordering::SeqCst);
        // SAFETY: plain Win32 call.
        RETRACT_THREAD.store(unsafe { GetCurrentThreadId() }, Ordering::SeqCst);
        log_line(&format!("S:retract({})", t.raw()));
    }
}

/// Logs what it is told.
struct Watcher;

// SAFETY: test observer.
unsafe impl CrashObserver for Watcher {
    fn on_commit(&self, ev: &CrashEvent) {
        log_line(&format!("O:on_commit(signo={})", ev.signo));
    }
    fn on_retract(&self) {
        log_line("O:on_retract");
    }
}

fn flush_tap() {
    log_line("flush");
}

static DROPS: AtomicUsize = AtomicUsize::new(0);
static GATE: AtomicBool = AtomicBool::new(false);
static IN_COMMIT: AtomicBool = AtomicBool::new(false);

/// A sink that owns a handle, as an out-of-process sender does. Dropping it closes
/// the handle.
struct FileSink {
    file: std::fs::File,
    /// Block `commit` until the gate opens, then write to the file.
    block_commit: bool,
}

impl FileSink {
    fn new(path: &std::path::Path, block_commit: bool) -> Arc<Self> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .expect("open sink file");
        Arc::new(Self { file, block_commit })
    }
}

// SAFETY: test sink; a file write on the crash path of a test.
unsafe impl EvidenceSink for FileSink {
    fn commit(&self, _: &CrashEvent, _: Ticket) -> Outcome {
        if !self.block_commit {
            return Outcome::Done;
        }
        IN_COMMIT.store(true, Ordering::SeqCst);
        let start = std::time::Instant::now();
        while !GATE.load(Ordering::SeqCst) && start.elapsed().as_secs() < 20 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let wrote = (&self.file).write(b"committed\n").map_or(-1, |n| n as i64);
        log_line(&format!("S:commit wrote={wrote}"));
        Outcome::Done
    }
}

impl Drop for FileSink {
    fn drop(&mut self) {
        DROPS.fetch_add(1, Ordering::SeqCst);
    }
}

fn install(config: BackendConfig) -> std::io::Result<bugsee_native::NativeHandler> {
    bugsee_native::install_with(&bugsee_native::InProcessBackend, config)
}

fn fault_on_null() {
    // SAFETY: deliberate null write; nobody handles it.
    unsafe { std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1) };
}

fn run_as_child_if_requested() {
    let Ok(kind) = std::env::var(KIND_ENV) else {
        return;
    };
    match kind.as_str() {
        "observer_fatal" => {
            bugsee_native::tap_flush_for_test(flush_tap);
            let config = BackendConfig::new(marker())
                .with_sink(Arc::new(Recorder))
                .with_observer(Arc::new(Watcher));
            let _handler = install(config).expect("install");
            fault_on_null();
        }
        "observer_recovered" => {
            // SAFETY: registers a handler with the documented signature.
            unsafe { _set_invalid_parameter_handler(Some(host_invalid_parameter)) };
            bugsee_native::tap_flush_for_test(flush_tap);
            let config = BackendConfig::new(marker())
                .with_sink(Arc::new(Recorder))
                .with_observer(Arc::new(Watcher));
            let _handler = install(config).expect("install");
            // SAFETY: deliberately invalid argument; the host handler returns.
            unsafe { _close(-1) };
            std::process::exit(SURVIVED);
        }
        "recovered_on_other_thread" => {
            // Thread A's event is admitted and its host handler stays inside. The
            // main thread's event is admitted next and its host handler returns. A's
            // host handler then returns last, so the settle point runs on A, for the
            // event of the main thread.
            // SAFETY: registers a handler with the documented signature.
            unsafe { _set_invalid_parameter_handler(Some(blocking_host_invalid_parameter)) };
            let config = BackendConfig::new(marker())
                .with_sink(Arc::new(Recorder))
                .with_observer(Arc::new(Watcher));
            let _handler = install(config).expect("install");
            let a = std::thread::spawn(|| {
                // SAFETY: deliberately invalid argument; the host handler returns.
                unsafe { _close(-1) };
                // SAFETY: plain Win32 call.
                unsafe { GetCurrentThreadId() }
            });
            let start = std::time::Instant::now();
            while !HOST_ENTERED.load(Ordering::SeqCst) && start.elapsed().as_secs() < 20 {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            // SAFETY: as above.
            unsafe { _close(-1) };
            // SAFETY: plain Win32 call.
            let main_tid = unsafe { GetCurrentThreadId() };
            GATE.store(true, Ordering::SeqCst);
            let a_tid = a.join().expect("thread A");
            log_line(&format!(
                "CROSS names_faulting_thread={} settled_on_other_thread={}",
                RETRACT_TID.load(Ordering::SeqCst) == main_tid,
                RETRACT_THREAD.load(Ordering::SeqCst) == a_tid
            ));
            std::process::exit(SURVIVED);
        }
        "relaunch_blocked_commit" => {
            let sink = FileSink::new(&dir().join("sink.txt"), true);
            let sink_handle = sink.file.as_raw_handle() as usize;
            let first = install(BackendConfig::new(marker()).with_sink(sink)).expect("install");
            let relauncher = std::thread::spawn(move || {
                let start = std::time::Instant::now();
                while !IN_COMMIT.load(Ordering::SeqCst) && start.elapsed().as_secs() < 20 {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                // The SDK stops and launches again.
                drop(first);
                let second = install(BackendConfig::new(marker())).expect("install");
                let decoy = std::fs::File::create(dir().join("decoy.txt")).expect("decoy");
                log_line(&format!(
                    "RELAUNCHED drops={} decoy_reused_handle={}",
                    DROPS.load(Ordering::SeqCst),
                    decoy.as_raw_handle() as usize == sink_handle
                ));
                GATE.store(true, Ordering::SeqCst);
                // The faulting thread finishes its report and the process dies.
                std::thread::sleep(std::time::Duration::from_secs(30));
                drop(second);
                drop(decoy);
            });
            fault_on_null();
            relauncher.join().unwrap();
        }
        "cycles" => {
            let nul = std::path::Path::new("NUL");
            // One cycle first, so lazily opened handles are not counted.
            drop(install(BackendConfig::new(marker())).expect("install"));
            let before = handle_count();
            for _ in 0..200 {
                let config = BackendConfig::new(marker()).with_sink(FileSink::new(nul, false));
                drop(install(config).expect("install"));
            }
            println!(
                "STOP_CYCLES drops={} handles={}",
                DROPS.load(Ordering::SeqCst),
                handle_count() as i64 - before as i64
            );
            // The same with an event the host recovered from in each: the set the
            // event began with is kept until its settle point, then let go.
            // SAFETY: registers a handler with the documented signature.
            unsafe { _set_invalid_parameter_handler(Some(host_invalid_parameter)) };
            for _ in 0..5 {
                let config = BackendConfig::new(marker()).with_sink(FileSink::new(nul, false));
                let handler = install(config).expect("install");
                // SAFETY: deliberately invalid argument; the host handler returns.
                unsafe { _close(-1) };
                drop(handler);
            }
            println!(
                "EVENT_CYCLES drops={} handles={}",
                DROPS.load(Ordering::SeqCst),
                handle_count() as i64 - before as i64
            );
            std::process::exit(0);
        }
        "refuse_extra" => {
            bugsee_native::tap_flush_for_test(flush_tap);
            let _first = install(BackendConfig::new(marker()).with_sink(Arc::new(Recorder)))
                .expect("install");
            let too_many = BackendConfig::new(marker())
                .with_sink(Arc::new(Recorder))
                .with_sink(Arc::new(Recorder))
                .with_sink(Arc::new(Recorder));
            match install(too_many) {
                Err(e) => println!("REFUSED {:?}", e.kind()),
                Ok(_) => println!("NOT REFUSED"),
            }
            let too_many = BackendConfig::new(marker())
                .with_observer(Arc::new(Watcher))
                .with_observer(Arc::new(Watcher))
                .with_observer(Arc::new(Watcher));
            match install(too_many) {
                Err(e) => println!("REFUSED {:?}", e.kind()),
                Ok(_) => println!("NOT REFUSED"),
            }
            // The running hooks still have their sink.
            fault_on_null();
        }
        other => panic!("unknown kind {other}"),
    }
    std::process::exit(0);
}

struct Run {
    code: Option<i32>,
    log: Vec<String>,
    stdout: String,
    marker: String,
    sink: String,
    decoy: String,
}

fn run_child(kind: &str) -> Run {
    let dir = std::env::temp_dir().join(format!("bugsee-lifecycle-{}-{kind}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["windows_sink_lifecycle", "--exact", "--nocapture"])
        .env(KIND_ENV, kind)
        .env(DIR_ENV, &dir)
        .output()
        .expect("spawn child");
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap_or_default();
    let run = Run {
        code: output.status.code(),
        log: read("calls.log").lines().map(str::to_owned).collect(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        marker: read("crash_info.bgsfile"),
        sink: read("sink.txt"),
        decoy: read("decoy.txt"),
    };
    let _ = std::fs::remove_dir_all(&dir);
    run
}

impl Run {
    fn has_line(&self, line: &str) -> bool {
        self.stdout.lines().any(|l| l.trim_end() == line)
    }
}

/// `STATUS_ACCESS_VIOLATION`.
const ACCESS_VIOLATION: u32 = 0xC000_0005;

#[test]
fn windows_sink_lifecycle() {
    run_as_child_if_requested();

    // An observer is told after the last sink and before the flush.
    let run = run_child("observer_fatal");
    assert_eq!(run.code.map(|c| c as u32), Some(ACCESS_VIOLATION));
    let signo = run
        .marker
        .lines()
        .find_map(|l| l.strip_prefix("signal="))
        .unwrap_or_else(|| panic!("no signal in the marker: {:?}", run.marker))
        .to_owned();
    assert_eq!(
        run.log,
        [
            "S:begin".to_string(),
            "S:commit(77)".to_string(),
            format!("O:on_commit(signo={signo})"),
            "flush".to_string()
        ]
    );

    // ... and of a retracted one; nothing is committed or flushed.
    let run = run_child("observer_recovered");
    assert_eq!(run.code, Some(SURVIVED), "{}", run.stdout);
    assert_eq!(run.log, ["S:begin", "S:retract(77)", "O:on_retract"]);
    assert_eq!(run.marker, "");

    // A recovered event settled by another thread: `retract` names the thread
    // that faulted, not the one running it.
    let run = run_child("recovered_on_other_thread");
    assert_eq!(run.code, Some(SURVIVED), "{}", run.stdout);
    assert_eq!(
        run.log,
        [
            "S:begin",
            "S:begin",
            "S:retract(77)",
            "O:on_retract",
            "CROSS names_faulting_thread=true settled_on_other_thread=true"
        ]
    );
    assert_eq!(run.marker, "");

    // A relaunch while a fatal event's secondary is still committing: the old
    // sink stays open, a handle opened meanwhile gets another value, and the late
    // commit reaches the old sink's own file.
    let run = run_child("relaunch_blocked_commit");
    assert_eq!(
        run.code.map(|c| c as u32),
        Some(ACCESS_VIOLATION),
        "{}",
        run.stdout
    );
    assert_eq!(
        run.log,
        [
            "RELAUNCHED drops=0 decoy_reused_handle=false",
            "S:commit wrote=10"
        ]
    );
    assert_eq!(run.sink, "committed\n");
    assert_eq!(run.decoy, "");
    assert!(run.marker.contains("signal="), "{:?}", run.marker);

    // Cycles of a sink that owns a handle do not accumulate handles.
    let run = run_child("cycles");
    assert_eq!(run.code, Some(0), "{}", run.stdout);
    assert!(
        run.has_line("STOP_CYCLES drops=200 handles=0"),
        "{}",
        run.stdout
    );
    assert!(
        run.has_line("EVENT_CYCLES drops=205 handles=0"),
        "{}",
        run.stdout
    );

    // More sinks (or observers) than a set holds are refused; the running hooks
    // keep their own.
    let run = run_child("refuse_extra");
    assert_eq!(
        run.code.map(|c| c as u32),
        Some(ACCESS_VIOLATION),
        "{}",
        run.stdout
    );
    assert_eq!(
        run.stdout
            .lines()
            .filter(|l| l.trim_end() == "REFUSED InvalidInput")
            .count(),
        2,
        "{}",
        run.stdout
    );
    assert_eq!(run.log, ["S:begin", "S:commit(77)", "flush"]);
}
