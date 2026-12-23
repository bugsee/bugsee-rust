//
//  crash_flush_e2e.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The crash-time flush handshake against a real capture pipeline (issue #13).
//! The crash handler's side is exactly `flush_in_flight`; the subprocess crash
//! tests in the `bugsee` crate prove it from a real fault.
//!
//! The registration is process-global, so these tests run one at a time.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod common;

use bugsee_core::capture::record::RecordIter;
use bugsee_core::crash_flush::{flush_in_flight, CrashFlush};
use bugsee_core::model::entry::{CaptureEntry, EventEntry};
use bugsee_core::runtime::TelemetrySampler;
use bugsee_core::{MockTransport, Recorder, RecorderConfig};
use serde_json::{Map, Value};

static SERIAL: Mutex<()> = Mutex::new(());

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "bugsee-cflush-{}",
            bugsee_core::util::random_hex(8)
        ));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn event(i: usize) -> CaptureEntry {
    let mut params = Map::new();
    params.insert("pad".into(), Value::String("x".repeat(300)));
    CaptureEntry::UserEvent(EventEntry {
        timestamp: 1_000 + i as i64,
        name: Some(format!("e{i}")),
        params,
        custom: Map::new(),
    })
}

/// Count the records the part files hold RIGHT NOW (no flush of ours involved).
fn records_on_disk(data: &Path) -> usize {
    let mut n = 0;
    let mut stack = vec![bugsee_core::layout::generations_dir(data)];
    while let Some(dir) = stack.pop() {
        let Ok(read) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in read.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.to_string_lossy().ends_with("events.user.bgsfile") {
                n += RecordIter::new(&std::fs::read(&p).unwrap()).count();
            }
        }
    }
    n
}

#[test]
fn everything_queued_before_the_request_is_on_disk_when_it_confirms() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new();
    let recorder = Recorder::launch(
        RecorderConfig::new(&dir.0, "TOKEN"),
        Arc::new(MockTransport::default()),
    )
    .unwrap();

    const N: usize = 1500;
    for i in 0..N {
        recorder.capture(event(i));
    }
    // The producer only queued; the worker is still behind.
    let behind = records_on_disk(&dir.0);

    assert!(
        flush_in_flight(Duration::from_secs(5)),
        "a healthy worker confirms"
    );
    assert_eq!(records_on_disk(&dir.0), N, "all {N} are durable on confirm");
    eprintln!("on disk before the request: {behind}/{N}");
    drop(recorder);
}

/// Blocks the worker inside `sample` until released, and says when it got there.
struct Blocker {
    release: Arc<AtomicBool>,
    entered: Arc<AtomicBool>,
}
impl TelemetrySampler for Blocker {
    fn sample(&mut self) -> Vec<(String, Value)> {
        self.entered.store(true, Ordering::SeqCst);
        while !self.release.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        Vec::new()
    }
}

#[test]
fn a_stuck_worker_costs_only_the_budget() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new();
    let release = Arc::new(AtomicBool::new(false));
    let entered = Arc::new(AtomicBool::new(false));
    let mut cfg = RecorderConfig::new(&dir.0, "TOKEN");
    cfg.rotate_interval = Duration::from_millis(20);
    cfg.sampler = Some(Box::new(Blocker {
        release: Arc::clone(&release),
        entered: Arc::clone(&entered),
    }));
    let recorder = Recorder::launch(cfg, Arc::new(MockTransport::default())).unwrap();
    // Wait (observably, not by sleeping) until the worker is wedged in the sampler.
    let deadline = Instant::now() + Duration::from_secs(60);
    while !entered.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "the worker never reached a tick");
        std::thread::sleep(Duration::from_millis(5));
    }
    for i in 0..100 {
        recorder.capture(event(i));
    }

    let t = Instant::now();
    assert!(!flush_in_flight(Duration::from_millis(50)));
    let took = t.elapsed();
    assert!(took < Duration::from_secs(5), "bounded, took {took:?}");

    // Un-wedge: the same request now succeeds (the helper is not poisoned). The
    // budget is generous: this proves the handshake recovers, not how fast a
    // loaded CI machine drains.
    release.store(true, Ordering::SeqCst);
    assert!(flush_in_flight(Duration::from_secs(60)));
    assert_eq!(records_on_disk(&dir.0), 100);
    drop(recorder);
}

/// Plays the worker faulting: once `go` is raised it runs the crash handler's
/// flush from the worker thread itself, then stays wedged (a dead thread answers
/// nothing) until released.
struct FaultingWorker {
    entered: Arc<AtomicBool>,
    go: Arc<AtomicBool>,
    handled: Arc<AtomicBool>,
    confirmed: Arc<AtomicBool>,
    release: Arc<AtomicBool>,
}
impl TelemetrySampler for FaultingWorker {
    fn sample(&mut self) -> Vec<(String, Value)> {
        if !self.handled.load(Ordering::SeqCst) {
            self.entered.store(true, Ordering::SeqCst);
            while !self.go.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            let ok = bugsee_core::crash_flush::flush_for_crash(Duration::from_secs(30));
            self.confirmed.store(ok, Ordering::SeqCst);
            self.handled.store(true, Ordering::SeqCst);
        }
        while self.handled.load(Ordering::SeqCst) && !self.release.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        Vec::new()
    }
}

/// A fault ON the capture worker: it cannot flush, so the crash handler has the
/// helper write out what the worker left in the tail. Everything queued
/// before the fault must be on disk when the handler confirms, with the worker
/// still stuck (it never ran again).
#[test]
fn a_fault_on_the_worker_still_saves_what_was_queued() {
    fault_on_the_worker(false);
}

/// The same, with a normal flush already waiting on the (about to be dead)
/// worker: the helper must give that wait up and serve the salvage in time,
/// well inside the helper's own 10 s ack timeout.
#[test]
fn a_fault_on_the_worker_during_a_normal_flush_still_salvages() {
    fault_on_the_worker(true);
}

fn fault_on_the_worker(flush_already_waiting: bool) {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    bugsee_core::crash_flush::reset_dying_for_test();
    let dir = TempDir::new();
    let (entered, go, handled, confirmed, release) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let mut cfg = RecorderConfig::new(&dir.0, "TOKEN");
    cfg.rotate_interval = Duration::from_millis(20);
    cfg.sampler = Some(Box::new(FaultingWorker {
        entered: Arc::clone(&entered),
        go: Arc::clone(&go),
        handled: Arc::clone(&handled),
        confirmed: Arc::clone(&confirmed),
        release: Arc::clone(&release),
    }));
    let recorder = Recorder::launch(cfg, Arc::new(MockTransport::default())).unwrap();
    // Park the worker in its first tick so the entries below stay queued: it is
    // released into the "fault" only after they are all in the channel.
    let deadline = Instant::now() + Duration::from_secs(60);
    while !entered.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "the worker never reached a tick");
        std::thread::sleep(Duration::from_millis(5));
    }
    const N: usize = 300;
    for i in 0..N {
        recorder.capture(event(i));
    }
    let pending = flush_already_waiting
        .then(|| std::thread::spawn(|| flush_in_flight(Duration::from_secs(60))));
    if pending.is_some() {
        // Let the helper pick the request up and block on the parked worker.
        std::thread::sleep(Duration::from_millis(300));
    }
    go.store(true, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(60);
    while !handled.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "the crash handler never ran");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        confirmed.load(Ordering::SeqCst),
        "salvage confirmed within the budget"
    );
    // The worker is still stuck in its handler: only the helper wrote these.
    assert_eq!(records_on_disk(&dir.0), N, "all {N} salvaged");
    release.store(true, Ordering::SeqCst);
    if let Some(p) = pending {
        // The earlier request is covered by the salvage's ack.
        assert!(p.join().unwrap(), "the waiting flush was confirmed too");
    }
    bugsee_core::crash_flush::reset_dying_for_test();
    drop(recorder);
}

/// A fatal fault on some OTHER pipeline thread (a worker of a retired or
/// memory-mode recorder: alive, not this target's) is not a salvage: it must not
/// drain a live recorder's tail, and it costs nothing.
#[test]
fn a_fault_on_a_foreign_pipeline_thread_is_skipped() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    bugsee_core::crash_flush::reset_dying_for_test();
    let dir = TempDir::new();
    let recorder = Recorder::launch(
        RecorderConfig::new(&dir.0, "TOKEN"),
        Arc::new(MockTransport::default()),
    )
    .unwrap();
    let t = Instant::now();
    let r = std::thread::spawn(|| {
        let _p = bugsee_core::crash_flush::register_pipeline_thread();
        bugsee_core::crash_flush::flush_for_crash(Duration::from_secs(30))
    })
    .join()
    .unwrap();
    assert!(!r);
    assert!(t.elapsed() < Duration::from_secs(5), "no wait");
    assert!(
        !bugsee_core::crash_flush::worker_faulted(),
        "the target's worker did not fault"
    );
    bugsee_core::crash_flush::reset_dying_for_test();
    drop(recorder);
}

/// A flush target that only counts its calls.
fn counter() -> (Arc<AtomicUsize>, impl Fn() -> bool + Send + Sync + 'static) {
    let n = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&n);
    (n, move || {
        c.fetch_add(1, Ordering::SeqCst);
        true
    })
}

#[test]
fn dropping_the_recorder_stops_flushing_into_it() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new();
    let (calls, f) = counter();
    let _sentinel = CrashFlush::install(f).unwrap();
    let recorder = Recorder::launch(
        RecorderConfig::new(&dir.0, "TOKEN"),
        Arc::new(MockTransport::default()),
    )
    .unwrap();
    assert!(flush_in_flight(Duration::from_secs(30)));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "the recorder is the target"
    );
    drop(recorder);
    // Nothing is registered now, so a request is answered at once rather than
    // waited out, and the replaced sentinel is not called.
    let t = Instant::now();
    assert!(flush_in_flight(Duration::from_secs(30)));
    assert!(t.elapsed() < Duration::from_secs(10), "no wait at all");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn memory_mode_does_not_take_over_the_target() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new();
    let (calls, f) = counter();
    let _sentinel = CrashFlush::install(f).unwrap();
    let mut cfg = RecorderConfig::new(&dir.0, "TOKEN");
    cfg.memory_only = Some("test".into());
    let recorder = Recorder::launch(cfg, Arc::new(MockTransport::default())).unwrap();
    assert!(flush_in_flight(Duration::from_secs(30)));
    assert_eq!(calls.load(Ordering::SeqCst), 1, "still the sentinel");
    drop(recorder);
}

// The handshake itself, against stand-in flushers (no pipeline).

#[test]
fn a_responsive_flusher_is_confirmed_promptly() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (calls, f) = counter();
    let cf = CrashFlush::install(f).unwrap();
    let t = Instant::now();
    assert!(flush_in_flight(Duration::from_secs(30)));
    assert!(t.elapsed() < Duration::from_secs(5));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    drop(cf);
    assert!(flush_in_flight(Duration::from_secs(30)));
    assert_eq!(calls.load(Ordering::SeqCst), 1, "deregistered: not called");
}

#[test]
fn the_last_registered_target_wins() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (a_calls, a) = counter();
    let (b_calls, b) = counter();
    let a = CrashFlush::install(a).unwrap();
    let b = CrashFlush::install(b).unwrap();
    assert!(flush_in_flight(Duration::from_secs(30)));
    assert_eq!(
        (
            a_calls.load(Ordering::SeqCst),
            b_calls.load(Ordering::SeqCst)
        ),
        (0, 1)
    );
    // Dropping the one that is not current must not deregister the current one.
    drop(a);
    assert!(flush_in_flight(Duration::from_secs(30)));
    assert_eq!(b_calls.load(Ordering::SeqCst), 2);
    drop(b);
}

#[test]
fn a_stuck_flusher_costs_the_budget_and_no_more() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let release = Arc::new(AtomicBool::new(false));
    let r = Arc::clone(&release);
    let cf = CrashFlush::install(move || {
        while !r.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        true
    })
    .unwrap();
    let t = Instant::now();
    assert!(!flush_in_flight(Duration::from_millis(50)));
    let took = t.elapsed();
    assert!(took >= Duration::from_millis(45), "{took:?}");
    assert!(took < Duration::from_secs(5), "{took:?}");
    release.store(true, Ordering::SeqCst);
    drop(cf);
}

#[test]
fn a_panicking_flusher_does_not_kill_the_helper() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let n = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&n);
    let cf = CrashFlush::install(move || {
        if c.fetch_add(1, Ordering::SeqCst) == 0 {
            panic!("boom");
        }
        true
    })
    .unwrap();
    assert!(!flush_in_flight(Duration::from_millis(50)));
    // Let the helper finish the first request: two wakeups that land before it
    // reads are served by ONE flush call (which here panics).
    while n.load(Ordering::SeqCst) == 0 {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(flush_in_flight(Duration::from_secs(30)));
    drop(cf);
}

#[test]
fn a_pipeline_thread_does_not_wait_for_itself() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (calls, f) = counter();
    let cf = CrashFlush::install(f).unwrap();
    let t = Instant::now();
    let r = std::thread::spawn(|| {
        let _p = bugsee_core::crash_flush::register_pipeline_thread();
        flush_in_flight(Duration::from_secs(30))
    })
    .join()
    .unwrap();
    assert!(!r, "skipped");
    assert!(t.elapsed() < Duration::from_secs(10));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    drop(cf);
}

#[test]
fn a_crash_flush_raises_the_dying_flag_and_blocks_new_claims() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new();
    let claim = dir.0.join("x.claim");
    bugsee_core::crash_flush::reset_dying_for_test();
    assert!(bugsee_core::claim::try_claim(&claim).is_some());
    let (_calls, f) = counter();
    let cf = CrashFlush::install(f).unwrap();
    // The plain flush (a panic hook's) does not declare the process dying.
    flush_in_flight(Duration::from_millis(100));
    assert!(!bugsee_core::crash_flush::is_dying());
    bugsee_core::crash_flush::flush_for_crash(Duration::from_millis(100));
    assert!(bugsee_core::crash_flush::is_dying());
    assert!(
        bugsee_core::claim::try_claim(&claim).is_none(),
        "a dying process starts no claim a kill would leave half-made"
    );
    assert!(bugsee_core::claim::try_claim_lenient(&claim).is_none());
    bugsee_core::crash_flush::reset_dying_for_test();
    assert!(bugsee_core::claim::try_claim(&claim).is_some());
    drop(cf);
}

/// A crash while the launch pass / worker recovery runs: a dying process must
/// recover nothing (a kill would strand the claim), and the session stays pending
/// for the next launch.
#[test]
fn a_dying_process_recovers_nothing_and_leaves_the_session_pending() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new();
    common::seed_marker(&dir.0, 1, "0");
    let part = common::part_dir(&dir.0, 1, 0);
    std::fs::create_dir_all(&part).unwrap();
    let payload = br#"{"timestamp":100,"level":1,"source":2,"message":"x"}"#;
    let mut bytes = Vec::new();
    bugsee_core::capture::record::frame(100, payload, &mut bytes);
    std::fs::write(part.join("log.bgsfile"), &bytes).unwrap();

    bugsee_core::crash_flush::flush_for_crash(Duration::from_millis(10));
    assert!(bugsee_core::crash_flush::is_dying());
    let transport = Arc::new(MockTransport::default());
    let r1 = Recorder::launch(RecorderConfig::new(&dir.0, "TOKEN"), transport.clone()).unwrap();
    r1.recover_on_launch_path();
    assert!(r1.flush(Duration::from_secs(5)));
    assert!(transport.uploaded_bundles.lock().unwrap().is_empty());
    assert!(common::marker(&dir.0, 1).exists(), "still pending");
    drop(r1);

    // The worker reached its loop at once (no scan/GC ahead of it), so a flush
    // request is answered promptly and what was queued is on disk.
    let r1 = Recorder::launch(RecorderConfig::new(&dir.0, "TOKEN"), transport.clone()).unwrap();
    for i in 0..200 {
        r1.capture(event(i));
    }
    let t = Instant::now();
    assert!(flush_in_flight(Duration::from_secs(30)));
    assert!(t.elapsed() < Duration::from_secs(30));
    assert_eq!(records_on_disk(&dir.0), 200);
    drop(r1);

    bugsee_core::crash_flush::reset_dying_for_test();
    let r2 = Recorder::launch(RecorderConfig::new(&dir.0, "TOKEN"), transport.clone()).unwrap();
    r2.recover_on_launch_path();
    assert!(r2.flush(Duration::from_secs(5)));
    assert_eq!(transport.uploaded_bundles.lock().unwrap().len(), 1);
    drop(r2);
}

/// A `fork()` child has none of the parent's threads: it must not wait on the
/// parent's helper, and must get its own once it registers.
#[cfg(unix)]
#[test]
fn a_fork_child_gets_its_own_helper() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (_calls, f) = counter();
    let cf = CrashFlush::install(f).unwrap();
    assert!(flush_in_flight(Duration::from_secs(30)));
    // SAFETY: the child only calls the code under test and `_exit`s.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        let before = flush_in_flight(Duration::from_secs(30));
        let (_c, g) = counter();
        let mine = CrashFlush::install(g).unwrap();
        let after = flush_in_flight(Duration::from_secs(30));
        std::mem::forget(mine);
        let code = if !before && after { 0 } else { 1 };
        // SAFETY: leaving a forked child.
        unsafe { libc::_exit(code) };
    }
    let mut status = 0;
    // SAFETY: waiting for our own child.
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "child status {status}"
    );
    assert!(
        flush_in_flight(Duration::from_secs(30)),
        "parent unaffected"
    );
    drop(cf);
}
