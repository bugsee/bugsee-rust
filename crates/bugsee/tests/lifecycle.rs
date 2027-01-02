//
//  lifecycle.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The lifecycle states of the facade (`Bugsee::state`) and every transition
//! between them, with one thread and with two and three: what a launch, an early
//! start, a stop and a shutdown each do from each state, including the states other
//! threads make visible (`Launching`, `Stopping`), which the test hooks hold open.
//!
//! The SDK is process-global, so the tests are serialised.

#![cfg(feature = "native")]

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use bugsee::__lifecycle_testing as hooks;
use bugsee::core::MockTransport;
use bugsee::{
    Bugsee, CrashBackend, CrashSignals, EarlyGuard, LaunchGuard, LaunchOptions, LifecycleError,
    LifecycleState as S,
};

static SERIAL: Mutex<()> = Mutex::new(());

/// Serialises the tests, starts each from `STOPPED` and puts everything back.
struct Fixture {
    _serial: MutexGuard<'static, ()>,
    dir: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Fixture {
        // A hard limit on the wait for the other tests, so a test that holds the
        // lock (or takes a second fixture) fails instead of hanging the suite.
        let until = Instant::now() + Duration::from_secs(300);
        let serial = loop {
            match SERIAL.try_lock() {
                Ok(guard) => break guard,
                Err(std::sync::TryLockError::Poisoned(e)) => break e.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => {
                    assert!(Instant::now() < until, "the fixture lock was never freed");
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        };
        Bugsee::stop();
        assert_eq!(Bugsee::state(), S::Stopped);
        let dir = std::env::temp_dir().join(format!(
            "bugsee-life-{tag}-{}-{}",
            std::process::id(),
            bugsee::core::util::random_hex(6)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Fixture {
            _serial: serial,
            dir,
        }
    }

    fn sub(&self, name: &str) -> PathBuf {
        let dir = self.dir.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        hooks::set_wait_bound(None);
        Bugsee::stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn options(dir: &Path) -> LaunchOptions {
    LaunchOptions::new("APP_TOKEN")
        .data_dir(dir)
        .app_version("1.2.3-life")
        .app_package_id("com.example.life")
        .crash_signals(CrashSignals::DEFAULT)
        .system_telemetry(false)
        .with_transport(Arc::new(MockTransport::default()))
}

fn refusal<T>(result: &io::Result<T>) -> Option<LifecycleError> {
    result.as_ref().err().and_then(LifecycleError::of)
}

fn generations(dir: &Path) -> usize {
    std::fs::read_dir(dir.join("capture").join("generations"))
        .map(|d| d.count())
        .unwrap_or(0)
}

/// Whether a native handler is armed (in any state).
fn armed() -> bool {
    Bugsee::crash_backend().is_some_and(|b| b.backend != CrashBackend::NotInstalled)
}

const HELD: Duration = Duration::from_secs(10);

fn spawn<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> JoinHandle<T> {
    std::thread::spawn(f)
}

/// Whether `handle` is waiting for another thread: the SDK has counted `n` waits
/// since `base` (a hook inside the wait, not elapsed time), and the thread has not
/// finished.
fn waiting<T>(handle: &JoinHandle<T>, base: u64, n: u64) -> bool {
    let until = Instant::now() + HELD;
    while hooks::waiters() < base + n && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(1));
    }
    hooks::waiters() >= base + n && !handle.is_finished()
}

fn join<T>(handle: JoinHandle<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !handle.is_finished() {
        assert!(Instant::now() < deadline, "a thread did not finish");
        std::thread::sleep(Duration::from_millis(2));
    }
    handle.join().expect("thread panicked")
}

/// A stray liveness marker (a session that was lost instead of ended) shows up as an
/// abnormal-exit report at the next launch.
fn reports_left_behind(dir: &Path) -> usize {
    let mock = Arc::new(MockTransport::default());
    let guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(dir)
            .crash_signals(CrashSignals::NONE)
            .system_telemetry(false)
            .with_transport(mock.clone()),
    )
    .expect("launch to look");
    std::thread::sleep(Duration::from_millis(800));
    Bugsee::flush(Duration::from_secs(10));
    let n = mock.uploaded_bundles.lock().unwrap().len();
    Bugsee::stop();
    drop(guard);
    n
}

// ---- one thread ---------------------------------------------------------

#[test]
fn every_call_from_every_state_on_one_thread() {
    let fx = Fixture::new("single");
    let o = || options(&fx.dir);
    assert_eq!(Bugsee::state(), S::Stopped);
    assert!(Bugsee::crash_backend().is_none());

    // STOPPED: stop and shutdown change nothing; flush says "not launched".
    Bugsee::stop();
    assert!(!Bugsee::shutdown(Duration::from_millis(50)));
    assert!(!Bugsee::flush(Duration::from_millis(50)));
    assert_eq!(Bugsee::state(), S::Stopped);

    // STOPPED -> EARLY; a second early start is a no-op that owns nothing.
    let early = Bugsee::start_early(&o()).expect("early start");
    assert!(early.owns_early_start());
    assert_eq!(Bugsee::state(), S::Early);
    assert!(armed());
    let again = Bugsee::start_early(&o()).expect("noop");
    assert!(!again.owns_early_start());
    assert_eq!(Bugsee::state(), S::Early);
    assert_eq!(generations(&fx.dir), 1);
    drop(again);
    assert_eq!(Bugsee::state(), S::Early, "a no-op guard disarms nothing");

    // EARLY -> LAUNCHED, adopting the early session.
    let guard = Bugsee::launch_with(o()).expect("launch from early");
    assert_eq!(Bugsee::state(), S::Launched);
    assert_eq!(
        generations(&fx.dir),
        1,
        "the launch took the early session over"
    );
    assert!(armed());
    drop(early);
    assert_eq!(Bugsee::state(), S::Launched, "the early guard is spent");

    // LAUNCHED: another launch is refused and changes nothing (its options are not
    // applied); an early start is a no-op.
    let other = fx.sub("other");
    let refused = Bugsee::launch_with(options(&other));
    assert_eq!(refusal(&refused), Some(LifecycleError::AlreadyLaunched));
    assert_eq!(
        refused.as_ref().err().unwrap().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(Bugsee::state(), S::Launched);
    let status = Bugsee::storage_status().expect("launched");
    assert_eq!(
        status.data_dir.as_deref().and_then(Path::file_name),
        fx.dir.file_name(),
        "the first launch's options stay"
    );
    assert_eq!(generations(&other), 0, "the refused launch touched nothing");
    assert!(!Bugsee::start_early(&o()).unwrap().owns_early_start());
    assert!(Bugsee::is_launched());
    Bugsee::pause();
    assert!(!Bugsee::is_active());
    Bugsee::resume();
    assert!(Bugsee::is_active());

    // LAUNCHED -> ENDED: the session ended, capture stays armed, nothing runs.
    assert!(Bugsee::shutdown(Duration::from_secs(5)));
    assert_eq!(Bugsee::state(), S::Ended);
    assert!(armed(), "shutdown leaves the crash handler armed");
    assert!(!Bugsee::is_launched());
    assert!(!Bugsee::flush(Duration::from_millis(50)), "not launched");

    // ENDED: shutdown and an early start change nothing.
    assert!(!Bugsee::shutdown(Duration::from_millis(50)));
    assert_eq!(Bugsee::state(), S::Ended);
    let noop = Bugsee::start_early(&o()).expect("noop from ended");
    assert!(!noop.owns_early_start());
    assert_eq!(Bugsee::state(), S::Ended);
    assert!(armed());

    // ENDED -> LAUNCHED: a new session, ordinary.
    let second = Bugsee::launch_with(o()).expect("launch from ended");
    assert_eq!(Bugsee::state(), S::Launched);
    assert!(armed());

    // LAUNCHED -> STOPPED, the call that disarms; and again.
    Bugsee::stop();
    assert_eq!(Bugsee::state(), S::Stopped);
    assert!(!armed());
    Bugsee::stop();
    assert_eq!(Bugsee::state(), S::Stopped);

    // STOPPED -> LAUNCHED directly, then ENDED -> STOPPED by stop.
    let third = Bugsee::launch_with(o()).expect("launch from stopped");
    assert!(Bugsee::shutdown(Duration::from_secs(5)));
    assert_eq!(Bugsee::state(), S::Ended);
    Bugsee::stop();
    assert_eq!(Bugsee::state(), S::Stopped);
    assert!(!armed(), "stop disarms what shutdown left");

    // EARLY -> ENDED by shutdown; EARLY -> STOPPED by stop.
    let early = Bugsee::start_early(&o()).unwrap();
    assert!(early.owns_early_start());
    assert!(
        Bugsee::shutdown(Duration::from_millis(50)),
        "an early start ends cleanly"
    );
    assert_eq!(Bugsee::state(), S::Ended);
    assert!(armed());
    drop(early);
    assert_eq!(
        Bugsee::state(),
        S::Ended,
        "a spent guard leaves an ended session be"
    );
    Bugsee::stop();
    let early = Bugsee::start_early(&o()).unwrap();
    Bugsee::stop();
    assert_eq!(Bugsee::state(), S::Stopped);
    assert!(!armed());
    drop(early);

    // The early guard ends its own early start.
    let early = Bugsee::start_early(&o()).unwrap();
    drop(early);
    assert_eq!(Bugsee::state(), S::Stopped);

    // The launch guard still stops on drop.
    let fourth = Bugsee::launch_with(o()).unwrap();
    assert_eq!(Bugsee::state(), S::Launched);
    drop(fourth);
    assert_eq!(Bugsee::state(), S::Stopped);
    drop((guard, second, third));
}

#[test]
fn a_launch_into_another_directory_retires_the_early_session_after_the_new_one_is_in() {
    let fx = Fixture::new("other-dir");
    let a = fx.sub("a");
    let b = fx.sub("b");
    let early = Bugsee::start_early(&options(&a)).unwrap();
    assert_eq!(generations(&a), 1);
    let guard = Bugsee::launch_with(options(&b)).expect("launch elsewhere");
    assert_eq!(Bugsee::state(), S::Launched);
    assert_eq!(generations(&a), 0, "the early session is gone");
    assert_eq!(generations(&b), 1);
    assert!(armed(), "capture is armed for the new session");
    drop(early);
    drop(guard);
    assert_eq!(reports_left_behind(&a), 0);
}

#[test]
fn a_launch_from_ended_in_another_directory_is_ordinary() {
    let fx = Fixture::new("ended-other");
    let a = fx.sub("a");
    let b = fx.sub("b");
    let g = Bugsee::launch_with(options(&a)).unwrap();
    assert!(Bugsee::shutdown(Duration::from_secs(5)));
    let h = Bugsee::launch_with(options(&b)).expect("launch from ended");
    assert_eq!(Bugsee::state(), S::Launched);
    assert_eq!(
        Bugsee::storage_status()
            .unwrap()
            .data_dir
            .as_deref()
            .and_then(Path::file_name),
        b.file_name()
    );
    drop((g, h));
    assert_eq!(Bugsee::state(), S::Stopped);
}

// ---- failed launches ----------------------------------------------------

fn failing_launch(o: LaunchOptions) -> io::Result<LaunchGuard> {
    bugsee::core::runtime::fail_next_launch_on_this_thread();
    Bugsee::launch_with(o)
}

#[test]
fn a_launch_that_fails_leaves_the_state_it_found() {
    let fx = Fixture::new("failed");
    // From STOPPED.
    let r = failing_launch(options(&fx.dir));
    assert!(r.is_err());
    assert_eq!(refusal(&r), None, "a failure, not a refusal");
    assert_eq!(Bugsee::state(), S::Stopped);
    assert!(!armed());

    // From ENDED: the ended session stays ended, its capture armed.
    let g = Bugsee::launch_with(options(&fx.dir)).unwrap();
    assert!(Bugsee::shutdown(Duration::from_secs(5)));
    assert!(failing_launch(options(&fx.dir)).is_err());
    assert_eq!(Bugsee::state(), S::Ended);
    assert!(armed());
    Bugsee::stop();
    drop(g);

    // From EARLY, same directory: the early start is as it was, its owner too.
    let early = Bugsee::start_early(&options(&fx.dir)).unwrap();
    let before: Vec<_> = std::fs::read_dir(fx.dir.join("capture/generations"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(failing_launch(options(&fx.dir)).is_err());
    assert_eq!(Bugsee::state(), S::Early);
    assert!(armed(), "its handlers stay installed");
    let after: Vec<_> = std::fs::read_dir(fx.dir.join("capture/generations"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(before, after, "the same session");
    // It still ends cleanly through its own guard, and a launch then works.
    let guard = Bugsee::launch_with(options(&fx.dir)).expect("launch after the failure");
    assert_eq!(Bugsee::state(), S::Launched);
    drop(early);
    assert_eq!(Bugsee::state(), S::Launched);
    drop(guard);
    assert_eq!(
        reports_left_behind(&fx.dir),
        0,
        "no abnormal exit was left behind"
    );

    // From EARLY, another directory: the early start stays too.
    let a = fx.sub("a");
    let b = fx.sub("b");
    let early = Bugsee::start_early(&options(&a)).unwrap();
    assert!(failing_launch(options(&b)).is_err());
    assert_eq!(Bugsee::state(), S::Early);
    assert!(armed());
    assert_eq!(generations(&a), 1, "the early session is still there");
    drop(early);
    assert_eq!(Bugsee::state(), S::Stopped);
    assert_eq!(reports_left_behind(&a), 0);
}

// ---- two and three threads: the states other threads see ------------------

#[test]
fn a_launch_waits_for_one_in_progress_and_is_told_it_is_launched() {
    let fx = Fixture::new("wait-launched");
    let hold = hooks::hold(hooks::Where::Launching);
    let (a, b) = (options(&fx.dir), options(&fx.dir));
    let first = spawn(move || Bugsee::launch_with(a).map(std::mem::forget));
    assert!(hold.wait_held(1, HELD));
    assert_eq!(Bugsee::state(), S::Launching);
    let base_second = hooks::waiters();
    let second = spawn(move || Bugsee::launch_with(b).map(std::mem::forget));
    assert!(waiting(&second, base_second, 1));
    hold.release();
    assert!(join(first).is_ok());
    assert_eq!(
        refusal(&join(second)),
        Some(LifecycleError::AlreadyLaunched)
    );
    assert_eq!(Bugsee::state(), S::Launched);
}

#[test]
fn a_launch_behind_one_that_fails_is_refused_and_may_try_again() {
    let fx = Fixture::new("wait-failed");
    let hold = hooks::hold(hooks::Where::Launching);
    let (a, b) = (options(&fx.dir), options(&fx.dir));
    let first = spawn(move || failing_launch(a).map(std::mem::forget));
    assert!(hold.wait_held(1, HELD));
    let base_second = hooks::waiters();
    let second = spawn(move || Bugsee::launch_with(b).map(std::mem::forget));
    assert!(waiting(&second, base_second, 1));
    hold.release();
    let failed = join(first);
    assert!(failed.is_err() && refusal(&failed).is_none());
    assert_eq!(refusal(&join(second)), Some(LifecycleError::InvalidState));
    assert_eq!(Bugsee::state(), S::Stopped);
    drop(hold);
    assert!(
        Bugsee::launch_with(options(&fx.dir)).is_ok(),
        "the caller may launch again"
    );
}

#[test]
fn a_launch_behind_an_early_start_goes_on_as_a_launch_from_early() {
    let fx = Fixture::new("wait-early");
    let hold = hooks::hold(hooks::Where::Launching);
    let (a, b) = (options(&fx.dir), options(&fx.dir));
    let first = spawn(move || Bugsee::start_early(&a));
    assert!(hold.wait_held(1, HELD));
    let base_second = hooks::waiters();
    let second = spawn(move || Bugsee::launch_with(b));
    assert!(waiting(&second, base_second, 1));
    hold.release();
    let early: EarlyGuard = join(first).expect("early start");
    assert!(early.owns_early_start());
    let guard = join(second).expect("launch from the early start");
    assert_eq!(Bugsee::state(), S::Launched);
    assert_eq!(generations(&fx.dir), 1, "it adopted the early session");
    drop((early, guard));
}

#[test]
fn an_early_start_waits_for_a_launch_and_is_a_noop_after_it() {
    let fx = Fixture::new("early-wait");
    let hold = hooks::hold(hooks::Where::Launching);
    let (a, b) = (options(&fx.dir), options(&fx.dir));
    let first = spawn(move || Bugsee::launch_with(a));
    assert!(hold.wait_held(1, HELD));
    let base_second = hooks::waiters();
    let second = spawn(move || Bugsee::start_early(&b));
    assert!(waiting(&second, base_second, 1));
    hold.release();
    let guard = join(first).expect("launch");
    let early = join(second).expect("noop");
    assert!(!early.owns_early_start());
    assert_eq!(Bugsee::state(), S::Launched);
    drop((guard, early));
}

#[test]
fn an_early_start_behind_a_launch_that_failed_arms_as_from_stopped() {
    let fx = Fixture::new("early-after-failed");
    let hold = hooks::hold(hooks::Where::Launching);
    let (a, b) = (options(&fx.dir), options(&fx.dir));
    let first = spawn(move || failing_launch(a).map(std::mem::forget));
    assert!(hold.wait_held(1, HELD));
    let base_second = hooks::waiters();
    let second = spawn(move || Bugsee::start_early(&b));
    assert!(waiting(&second, base_second, 1));
    hold.release();
    assert!(join(first).is_err());
    drop(hold);
    let early = join(second).expect("arms as from stopped");
    assert!(early.owns_early_start());
    assert_eq!(Bugsee::state(), S::Early);
    drop(early);
}

#[test]
fn a_stop_during_a_launch_is_noted_and_acted_on_by_the_launch() {
    let fx = Fixture::new("stop-noted");
    let hold = hooks::hold(hooks::Where::Launching);
    let a = options(&fx.dir);
    let launch = spawn(move || Bugsee::launch_with(a).map(std::mem::forget));
    assert!(hold.wait_held(1, HELD));
    // The stop returns at once and the launch is still in progress.
    let t = Instant::now();
    Bugsee::stop();
    assert!(t.elapsed() < Duration::from_secs(2));
    assert_eq!(Bugsee::state(), S::Launching);
    hold.release();
    let r = join(launch);
    assert_eq!(refusal(&r), Some(LifecycleError::InvalidState));
    assert_eq!(
        Bugsee::state(),
        S::Stopped,
        "a stop that returned is honoured"
    );
    assert!(!armed());
    assert!(Bugsee::storage_status().is_none());
    drop(hold);
    assert_eq!(reports_left_behind(&fx.dir), 0);
}

#[test]
fn a_stop_during_a_launch_from_an_early_start_disarms_it() {
    let fx = Fixture::new("stop-noted-early");
    let early = Bugsee::start_early(&options(&fx.dir)).unwrap();
    let hold = hooks::hold(hooks::Where::Launching);
    let a = options(&fx.dir);
    let launch = spawn(move || Bugsee::launch_with(a).map(std::mem::forget));
    assert!(hold.wait_held(1, HELD));
    Bugsee::stop();
    hold.release();
    assert_eq!(refusal(&join(launch)), Some(LifecycleError::InvalidState));
    assert_eq!(Bugsee::state(), S::Stopped);
    assert!(!armed());
    drop(early);
    drop(hold);
    assert_eq!(reports_left_behind(&fx.dir), 0);
}

#[test]
fn a_stop_noted_during_a_launch_that_fails_still_wins() {
    let fx = Fixture::new("stop-noted-failed");
    let early = Bugsee::start_early(&options(&fx.dir)).unwrap();
    let hold = hooks::hold(hooks::Where::Launching);
    let a = options(&fx.dir);
    let launch = spawn(move || failing_launch(a).map(std::mem::forget));
    assert!(hold.wait_held(1, HELD));
    Bugsee::stop();
    hold.release();
    let r = join(launch);
    assert_eq!(
        refusal(&r),
        Some(LifecycleError::InvalidState),
        "the stop's answer, not the failure"
    );
    assert_eq!(
        Bugsee::state(),
        S::Stopped,
        "the early start it found is ended"
    );
    assert!(!armed());
    drop(early);
}

#[test]
fn a_stop_during_an_early_start_is_acted_on_at_its_end() {
    let fx = Fixture::new("stop-noted-early-start");
    let hold = hooks::hold(hooks::Where::Launching);
    let a = options(&fx.dir);
    let start = spawn(move || Bugsee::start_early(&a));
    assert!(hold.wait_held(1, HELD));
    Bugsee::stop();
    hold.release();
    let r = join(start);
    assert_eq!(refusal(&r), Some(LifecycleError::InvalidState), "never OK");
    assert_eq!(Bugsee::state(), S::Stopped);
    assert!(!armed(), "what it armed is taken out");
    drop(hold);
    assert_eq!(reports_left_behind(&fx.dir), 0);
}

#[test]
fn a_shutdown_waits_for_a_launch_and_ends_what_it_launched() {
    let fx = Fixture::new("shutdown-waits");
    let hold = hooks::hold(hooks::Where::Launching);
    let a = options(&fx.dir);
    let launch = spawn(move || Bugsee::launch_with(a));
    assert!(hold.wait_held(1, HELD));
    let base_end = hooks::waiters();
    let end = spawn(|| Bugsee::shutdown(Duration::from_secs(5)));
    assert!(waiting(&end, base_end, 1));
    hold.release();
    let guard = join(launch).expect("launch");
    assert!(join(end), "ended what the launch left");
    assert_eq!(Bugsee::state(), S::Ended);
    assert!(armed());
    drop(guard);
}

#[test]
fn a_shutdown_whose_wait_runs_out_changes_nothing() {
    let fx = Fixture::new("shutdown-bound");
    hooks::set_wait_bound(Some(Duration::from_millis(200)));
    let hold = hooks::hold(hooks::Where::Launching);
    let a = options(&fx.dir);
    let launch = spawn(move || Bugsee::launch_with(a));
    assert!(hold.wait_held(1, HELD));
    assert!(!Bugsee::shutdown(Duration::from_millis(50)));
    assert_eq!(Bugsee::state(), S::Launching);
    hold.release();
    drop(join(launch).expect("launch"));
}

#[test]
fn a_launch_whose_wait_runs_out_is_refused_having_changed_nothing() {
    let fx = Fixture::new("launch-bound");
    hooks::set_wait_bound(Some(Duration::from_millis(250)));
    let hold = hooks::hold(hooks::Where::Launching);
    let a = options(&fx.dir);
    let first = spawn(move || Bugsee::launch_with(a));
    assert!(hold.wait_held(1, HELD));
    let t = Instant::now();
    let second = Bugsee::launch_with(options(&fx.dir));
    assert!(t.elapsed() >= Duration::from_millis(200), "it waited");
    assert!(t.elapsed() < Duration::from_secs(8));
    assert_eq!(
        refusal(&second),
        Some(LifecycleError::InvalidState),
        "never ALREADY_LAUNCHED at the bound"
    );
    let early = Bugsee::start_early(&options(&fx.dir));
    assert_eq!(refusal(&early), Some(LifecycleError::InvalidState));
    assert_eq!(Bugsee::state(), S::Launching);
    hold.release();
    drop(join(first).expect("the first launch is unharmed"));
}

#[test]
fn a_launch_and_an_early_start_during_a_stop_are_refused() {
    let fx = Fixture::new("during-stop");
    let guard = Bugsee::launch_with(options(&fx.dir)).unwrap();
    let hold = hooks::hold(hooks::Where::Stopping);
    let stop = spawn(Bugsee::stop);
    assert!(hold.wait_held(1, HELD));
    assert_eq!(Bugsee::state(), S::Stopping);
    assert_eq!(
        refusal(&Bugsee::launch_with(options(&fx.dir))),
        Some(LifecycleError::InvalidState)
    );
    assert_eq!(
        refusal(&Bugsee::start_early(&options(&fx.dir))),
        Some(LifecycleError::InvalidState)
    );
    assert_eq!(Bugsee::state(), S::Stopping, "changed nothing");
    hold.release();
    join(stop);
    assert_eq!(Bugsee::state(), S::Stopped);
    drop(hold);
    drop(guard);
}

#[test]
fn a_second_stop_waits_for_the_first_and_a_shutdown_during_a_stop_does_nothing() {
    let fx = Fixture::new("stop-stop");
    let guard = Bugsee::launch_with(options(&fx.dir)).unwrap();
    let hold = hooks::hold(hooks::Where::Stopping);
    let first = spawn(Bugsee::stop);
    assert!(hold.wait_held(1, HELD));
    let base_second = hooks::waiters();
    let second = spawn(Bugsee::stop);
    let end = spawn(|| Bugsee::shutdown(Duration::from_millis(100)));
    assert!(waiting(&second, base_second, 1));
    // A shutdown that finds a stop in progress waits for it and is "not launched".
    assert!(waiting(&end, base_second, 2));
    hold.release();
    join(first);
    join(second);
    assert!(!join(end));
    assert_eq!(
        Bugsee::state(),
        S::Stopped,
        "a shutdown never downgrades a stop"
    );
    assert!(!armed());
    drop(hold);
    drop(guard);
}

#[test]
fn a_stop_turns_a_shutdown_in_progress_into_a_stop() {
    let fx = Fixture::new("stop-over-shutdown");
    let guard = Bugsee::launch_with(options(&fx.dir)).unwrap();
    let hold = hooks::hold(hooks::Where::Stopping);
    let end = spawn(|| Bugsee::shutdown(Duration::from_secs(5)));
    assert!(hold.wait_held(1, HELD));
    assert_eq!(Bugsee::state(), S::Stopping);
    let base_stop = hooks::waiters();
    let stop = spawn(Bugsee::stop);
    assert!(waiting(&stop, base_stop, 1), "waits for the transition");
    hold.release();
    join(end);
    join(stop);
    assert_eq!(Bugsee::state(), S::Stopped);
    assert!(!armed(), "the call that disarms always disarms");
    drop(hold);
    drop(guard);
    assert_eq!(reports_left_behind(&fx.dir), 0);
}

#[test]
fn a_stop_after_a_shutdown_has_settled_disarms_what_it_left() {
    let fx = Fixture::new("stop-after-shutdown");
    let guard = Bugsee::launch_with(options(&fx.dir)).unwrap();
    let hold = hooks::hold(hooks::Where::Stopping);
    let end = spawn(|| Bugsee::shutdown(Duration::from_secs(5)));
    assert!(hold.wait_held(1, HELD));
    hold.release();
    assert!(join(end));
    drop(hold);
    assert_eq!(Bugsee::state(), S::Ended);
    Bugsee::stop();
    assert_eq!(Bugsee::state(), S::Stopped);
    assert!(!armed());
    drop(guard);
}

// ---- three threads --------------------------------------------------------

#[test]
fn of_three_concurrent_launches_one_launches_and_the_others_are_told() {
    let fx = Fixture::new("three");
    for round in 0..12 {
        let ok = Arc::new(AtomicUsize::new(0));
        let already = Arc::new(AtomicUsize::new(0));
        let hold = (round % 2 == 0).then(|| hooks::hold(hooks::Where::Launching));
        let mut threads = Vec::new();
        for _ in 0..3 {
            let (o, ok, already) = (options(&fx.dir), ok.clone(), already.clone());
            threads.push(spawn(move || match Bugsee::launch_with(o) {
                Ok(guard) => {
                    ok.fetch_add(1, Ordering::SeqCst);
                    std::mem::forget(guard);
                }
                Err(e) => {
                    assert_eq!(
                        LifecycleError::of(&e),
                        Some(LifecycleError::AlreadyLaunched)
                    );
                    already.fetch_add(1, Ordering::SeqCst);
                }
            }));
        }
        if let Some(hold) = &hold {
            assert!(hold.wait_held(1, HELD));
            std::thread::sleep(Duration::from_millis(50));
            hold.release();
        }
        threads.into_iter().for_each(join);
        drop(hold);
        assert_eq!(ok.load(Ordering::SeqCst), 1, "round {round}");
        assert_eq!(already.load(Ordering::SeqCst), 2, "round {round}");
        assert_eq!(Bugsee::state(), S::Launched);
        Bugsee::stop();
    }
}

#[test]
fn a_launch_a_shutdown_and_a_stop_at_once_end_in_a_state_that_agrees() {
    let fx = Fixture::new("mixed");
    for round in 0..15 {
        let hold = hooks::hold(hooks::Where::Launching);
        let o = options(&fx.dir);
        let launch = spawn(move || Bugsee::launch_with(o).map(std::mem::forget));
        assert!(hold.wait_held(1, HELD));
        let end = spawn(|| Bugsee::shutdown(Duration::from_secs(2)));
        let stop = spawn(Bugsee::stop);
        std::thread::sleep(Duration::from_millis(30));
        hold.release();
        let launched = join(launch);
        join(end);
        join(stop);
        drop(hold);
        // The stop was noted by the launch or came after it: either way the SDK
        // ends stopped, because a stop that returned is honoured.
        let state = Bugsee::state();
        assert_eq!(state, S::Stopped, "round {round}");
        match launched {
            Ok(()) => {}
            Err(e) => assert_eq!(
                LifecycleError::of(&e),
                Some(LifecycleError::InvalidState),
                "round {round}"
            ),
        }
        Bugsee::stop();
        assert_eq!(Bugsee::state(), S::Stopped);
    }
    assert_eq!(reports_left_behind(&fx.dir), 0);
}

// ---- stress ---------------------------------------------------------------

#[test]
fn a_stress_of_launches_against_stops_and_shutdowns_never_leaves_a_session_behind() {
    let fx = Fixture::new("stress");
    let running = Arc::new(AtomicBool::new(true));
    let launches_ok = Arc::new(AtomicUsize::new(0));
    let early_ok = Arc::new(AtomicUsize::new(0));
    // While set, nothing is stopped, so that a launch can get through.
    let calm = Arc::new(AtomicBool::new(false));
    let mut threads = Vec::new();
    for kind in 0..4 {
        let (running, launches_ok, early_ok, calm) = (
            running.clone(),
            launches_ok.clone(),
            early_ok.clone(),
            calm.clone(),
        );
        let dir = fx.dir.clone();
        threads.push(spawn(move || {
            let mut i = 0u32;
            while running.load(Ordering::SeqCst) {
                i += 1;
                if kind >= 2 && calm.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }
                match (kind, i % 5) {
                    (0 | 1, _) => match Bugsee::launch_with(options(&dir)) {
                        Ok(guard) => {
                            launches_ok.fetch_add(1, Ordering::SeqCst);
                            std::mem::forget(guard);
                        }
                        Err(e) => assert!(LifecycleError::of(&e).is_some(), "{e}"),
                    },
                    (2, 0) => {
                        std::thread::sleep(Duration::from_millis(u64::from(i % 7)));
                        Bugsee::shutdown(Duration::from_millis(200));
                    }
                    (2, _) => {
                        std::thread::sleep(Duration::from_millis(u64::from(i % 11)));
                        Bugsee::stop()
                    }
                    (_, 0) => match Bugsee::start_early(&options(&dir)) {
                        Ok(guard) => {
                            if guard.owns_early_start() {
                                early_ok.fetch_add(1, Ordering::SeqCst);
                            }
                            std::mem::forget(guard);
                        }
                        Err(e) => assert!(LifecycleError::of(&e).is_some(), "{e}"),
                    },
                    (_, _) => {
                        let _ = Bugsee::state();
                        std::thread::sleep(Duration::from_millis(u64::from(i % 13)));
                        Bugsee::stop();
                    }
                }
            }
        }));
    }
    std::thread::sleep(Duration::from_secs(2));
    // A launch that a stop overlaps fails, as documented. Where a launch takes longer
    // than the gaps between the stops, every one may be overlapped: hold the stops back
    // until one launch is through, and go on with sessions that did start.
    calm.store(true, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(30);
    while launches_ok.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    calm.store(false, Ordering::SeqCst);
    std::thread::sleep(Duration::from_secs(2));
    running.store(false, Ordering::SeqCst);
    threads.into_iter().for_each(join);
    assert!(
        launches_ok.load(Ordering::SeqCst) > 0,
        "the loop launched something"
    );
    // Whatever order it went in: it can be stopped, and nothing is left running or
    // armed, and no session was lost.
    Bugsee::stop();
    assert_eq!(Bugsee::state(), S::Stopped);
    assert!(!armed());
    assert_eq!(reports_left_behind(&fx.dir), 0, "no session was lost");
}

#[cfg(unix)]
mod handlers {
    use super::*;

    const SIGNALS: [libc::c_int; 6] = [
        libc::SIGSEGV,
        libc::SIGBUS,
        libc::SIGILL,
        libc::SIGFPE,
        libc::SIGABRT,
        libc::SIGTRAP,
    ];

    fn dispositions() -> Vec<usize> {
        SIGNALS
            .iter()
            .map(|&sig| unsafe {
                let mut cur: libc::sigaction = std::mem::zeroed();
                assert_eq!(libc::sigaction(sig, std::ptr::null(), &mut cur), 0);
                cur.sa_sigaction
            })
            .collect()
    }

    #[test]
    fn shutdown_leaves_the_signal_handlers_in_and_stop_puts_them_back() {
        let fx = Fixture::new("sigs");
        let before = dispositions();
        let guard = Bugsee::launch_with(options(&fx.dir)).unwrap();
        let armed_set = dispositions();
        assert_ne!(armed_set, before);
        assert!(Bugsee::shutdown(Duration::from_secs(5)));
        assert_eq!(dispositions(), armed_set, "ended: still armed");
        // An early start's own end through the guard puts them back too.
        Bugsee::stop();
        assert_eq!(dispositions(), before, "stop restores them");
        drop(guard);

        let early = Bugsee::start_early(&options(&fx.dir)).unwrap();
        assert_ne!(dispositions(), before);
        assert!(Bugsee::shutdown(Duration::from_millis(50)));
        assert_ne!(dispositions(), before, "an ended early start stays armed");
        drop(early);
        assert_ne!(dispositions(), before, "a spent guard leaves it be");
        Bugsee::stop();
        assert_eq!(dispositions(), before);
    }
}

// ---- what a process does after the session ended ----------------------------

const CHILD_ENV: &str = "BUGSEE_LIFE_CHILD";
const DIR_ENV: &str = "BUGSEE_LIFE_DIR";

fn fault() -> ! {
    unsafe {
        let p: *mut u8 = std::hint::black_box(std::ptr::null_mut());
        std::ptr::write_volatile(p, 1);
    }
    std::process::exit(0);
}

fn run_as_child_if_requested() {
    let Ok(scenario) = std::env::var(CHILD_ENV) else {
        return;
    };
    let dir = PathBuf::from(std::env::var(DIR_ENV).expect("data dir"));
    let guard = Bugsee::launch_with(options(&dir)).expect("launch");
    match scenario.as_str() {
        "fault_after_shutdown" => {
            Bugsee::shutdown(Duration::from_secs(5));
            std::mem::forget(guard);
            fault();
        }
        "fault_after_stop" => {
            Bugsee::stop();
            std::mem::forget(guard);
            fault();
        }
        "exit_after_shutdown" => {
            Bugsee::shutdown(Duration::from_secs(5));
            std::mem::forget(guard);
            std::process::exit(0);
        }
        other => panic!("unknown scenario {other}"),
    }
}

fn run_child(scenario: &str, dir: &Path) -> std::process::Output {
    std::process::Command::new(std::env::current_exe().expect("test exe"))
        .arg("--exact")
        .arg(format!("{scenario}_child_entry"))
        .env(CHILD_ENV, scenario)
        .env(DIR_ENV, dir)
        .output()
        .expect("spawn child")
}

#[test]
fn fault_after_shutdown_child_entry() {
    run_as_child_if_requested();
}
#[test]
fn fault_after_stop_child_entry() {
    run_as_child_if_requested();
}
#[test]
fn exit_after_shutdown_child_entry() {
    run_as_child_if_requested();
}

#[test]
fn a_process_that_exits_after_shutdown_leaves_nothing_to_report() {
    let fx = Fixture::new("child-exit");
    let out = run_child("exit_after_shutdown", &fx.dir);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(reports_left_behind(&fx.dir), 0);
}

#[test]
fn a_fault_after_stop_is_not_the_sdks() {
    let fx = Fixture::new("child-stop");
    let out = run_child("fault_after_stop", &fx.dir);
    assert!(!out.status.success(), "the child dies of the fault");
    assert_eq!(
        reports_left_behind(&fx.dir),
        0,
        "nothing was armed to see it"
    );
}

#[test]
fn a_fault_after_shutdown_still_ends_the_process_as_it_would() {
    let fx = Fixture::new("child-fault");
    let out = run_child("fault_after_shutdown", &fx.dir);
    assert!(
        !out.status.success(),
        "the child dies of the fault: {out:?}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        // The armed handler passes the fault on: the process ends by the signal,
        // not by the handler returning into the faulting instruction.
        assert_eq!(out.status.signal(), Some(libc::SIGSEGV), "{out:?}");
    }
    // The handler of an ended session passes the fault on and does not report it as
    // a crash of that session; the next launch finds nothing to recover.
    assert_eq!(
        reports_left_behind(&fx.dir),
        0,
        "not reported as a crash of the ended session"
    );
}

#[test]
fn an_early_guard_dropped_during_a_launch_that_fails_ends_the_early_start() {
    let fx = Fixture::new("guard-during-launch");
    let early = Bugsee::start_early(&options(&fx.dir)).unwrap();
    let hold = hooks::hold(hooks::Where::Launching);
    let a = options(&fx.dir);
    let launch = spawn(move || failing_launch(a).map(std::mem::forget));
    assert!(hold.wait_held(1, HELD));
    drop(early);
    hold.release();
    assert!(join(launch).is_err());
    assert_eq!(Bugsee::state(), S::Stopped, "nobody owns it any more");
    assert!(!armed());
    drop(hold);
    assert_eq!(reports_left_behind(&fx.dir), 0);
}

#[cfg(unix)]
#[test]
fn a_fork_child_is_launched_if_its_parent_was_and_stopped_otherwise() {
    let fx = Fixture::new("fork");
    let child_state = |expected: S| {
        // SAFETY: the child only reads the state and leaves with `_exit`.
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0);
            if pid == 0 {
                let code = if Bugsee::state() == expected { 0 } else { 1 };
                libc::_exit(code);
            }
            let mut status = 0;
            assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
            assert!(libc::WIFEXITED(status));
            libc::WEXITSTATUS(status)
        }
    };
    let guard = Bugsee::launch_with(options(&fx.dir)).unwrap();
    assert_eq!(child_state(S::Launched), 0, "child of a launched parent");
    assert!(Bugsee::shutdown(Duration::from_secs(5)));
    assert_eq!(child_state(S::Stopped), 0, "child of an ended parent");
    Bugsee::stop();
    let early = Bugsee::start_early(&options(&fx.dir));
    assert!(early.is_ok());
    assert_eq!(Bugsee::state(), S::Early);
    assert_eq!(child_state(S::Stopped), 0, "child of an early start");
    drop((guard, early));
}

#[cfg(unix)]
#[test]
fn a_launch_guard_in_a_fork_child_still_stops_the_revived_recorder() {
    let fx = Fixture::new("fork-guard");
    let guard = Bugsee::launch_with(options(&fx.dir)).unwrap();
    // SAFETY: the child only calls the SDK and leaves with `_exit`.
    unsafe {
        let pid = libc::fork();
        assert!(pid >= 0);
        if pid == 0 {
            let revived = Bugsee::is_launched() && Bugsee::state() == S::Launched;
            drop(guard);
            let code = if revived && Bugsee::state() == S::Stopped {
                0
            } else {
                1
            };
            libc::_exit(code);
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
    }
    drop(guard);
}

#[test]
fn a_guard_of_an_earlier_session_does_not_end_a_later_one() {
    let fx = Fixture::new("guards");
    let first = Bugsee::launch_with(options(&fx.dir)).unwrap();
    assert!(Bugsee::shutdown(Duration::from_secs(5)));
    let second = Bugsee::launch_with(options(&fx.dir)).unwrap();
    drop(first);
    assert_eq!(
        Bugsee::state(),
        S::Launched,
        "not the first guard's session"
    );
    drop(second);
    assert_eq!(Bugsee::state(), S::Stopped);
    // A guard whose session ended by `shutdown` still disarms it.
    let third = Bugsee::launch_with(options(&fx.dir)).unwrap();
    assert!(Bugsee::shutdown(Duration::from_secs(5)));
    drop(third);
    assert_eq!(Bugsee::state(), S::Stopped);
    assert!(!armed());
}

#[test]
fn an_old_guard_dropped_during_a_new_launch_leaves_it_be() {
    let fx = Fixture::new("old-guard-new-launch");
    let old = Bugsee::launch_with(options(&fx.dir)).unwrap();
    assert!(Bugsee::shutdown(Duration::from_secs(5)));
    Bugsee::stop();
    let hold = hooks::hold(hooks::Where::Launching);
    let a = options(&fx.dir);
    let launch = spawn(move || Bugsee::launch_with(a).map(std::mem::forget));
    assert!(hold.wait_held(1, HELD));
    drop(old);
    hold.release();
    assert!(
        join(launch).is_ok(),
        "the old guard did not stop the new launch"
    );
    drop(hold);
    assert_eq!(Bugsee::state(), S::Launched);
}

#[test]
fn a_launch_behind_a_failed_early_start_goes_on() {
    let fx = Fixture::new("launch-after-early-failed");
    // An early start cannot use a path under a regular file; a launch runs in memory.
    let file = fx.dir.join("a-file");
    std::fs::write(&file, b"x").unwrap();
    let bad = file.join("sub");
    let hold = hooks::hold(hooks::Where::Launching);
    let a = options(&bad);
    let early = spawn(move || Bugsee::start_early(&a));
    assert!(hold.wait_held(1, HELD));
    let b = options(&bad);
    let base_launch = hooks::waiters();
    let launch = spawn(move || Bugsee::launch_with(b).map(std::mem::forget));
    assert!(waiting(&launch, base_launch, 1));
    hold.release();
    assert!(join(early).is_err());
    drop(hold);
    assert!(
        join(launch).is_ok(),
        "the launch is not refused for the early start's failure"
    );
    assert_eq!(Bugsee::state(), S::Launched);
}

#[test]
fn a_guard_dropped_during_a_failing_launch_from_ended_still_stops() {
    let fx = Fixture::new("guard-during-failing-relaunch");
    let guard = Bugsee::launch_with(options(&fx.dir)).unwrap();
    assert!(Bugsee::shutdown(Duration::from_secs(5)));
    assert_eq!(Bugsee::state(), S::Ended);
    let hold = hooks::hold(hooks::Where::Launching);
    let a = options(&fx.dir);
    let launch = spawn(move || failing_launch(a).map(std::mem::forget));
    assert!(hold.wait_held(1, HELD));
    drop(guard);
    hold.release();
    let failed = join(launch);
    assert!(failed.is_err());
    assert_eq!(
        refusal(&failed),
        None,
        "the launch's own error, not a refusal"
    );
    drop(hold);
    assert_eq!(
        Bugsee::state(),
        S::Stopped,
        "the stop that returned is not lost"
    );
    assert!(!armed());
}

#[test]
fn a_panic_after_the_handler_swap_does_not_leave_the_wrong_handler_for_the_early_start() {
    let fx = Fixture::new("swap-panic");
    let (first, second) = (fx.sub("a"), fx.sub("b"));
    let early = Bugsee::start_early(&options(&first)).unwrap();
    assert_eq!(Bugsee::state(), S::Early);
    hooks::panic_after_handler_swap_on_this_thread();
    let b = options(&second);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        Bugsee::launch_with(b).map(std::mem::forget)
    }));
    assert!(r.is_err(), "the launch panicked");
    assert_eq!(Bugsee::state(), S::Stopped);
    assert!(!armed(), "no handler is left that names a dead launch");
    drop(early);
    assert_eq!(Bugsee::state(), S::Stopped);
    assert!(
        Bugsee::launch_with(options(&second)).is_ok(),
        "usable again"
    );
}

#[test]
fn a_failed_launch_from_early_leaves_no_live_health_record() {
    let fx = Fixture::new("failed-health");
    let early = Bugsee::start_early(&options(&fx.dir)).unwrap();
    let r = failing_launch(options(&fx.dir).release_health(true));
    assert!(r.is_err());
    assert_eq!(Bugsee::state(), S::Early);
    // The tracker did start (its directory exists), and nothing of it is left.
    let live = std::fs::read_dir(fx.dir.join("health"))
        .expect("the health tracker started")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".live"))
        .count();
    assert_eq!(
        live, 0,
        "nothing of the failed launch is left to be counted"
    );
    drop(early);
}

#[test]
fn a_panic_after_the_handler_swap_in_a_launch_from_ended_leaves_nothing_armed() {
    let fx = Fixture::new("swap-panic-ended");
    let guard = Bugsee::launch_with(options(&fx.sub("a"))).unwrap();
    assert!(Bugsee::shutdown(Duration::from_secs(5)));
    assert_eq!(Bugsee::state(), S::Ended);
    hooks::panic_after_handler_swap_on_this_thread();
    let b = options(&fx.sub("b"));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        Bugsee::launch_with(b).map(std::mem::forget)
    }));
    assert!(r.is_err(), "the launch panicked");
    assert_eq!(Bugsee::state(), S::Stopped);
    assert!(
        !armed(),
        "no handler names the ended session or the dead launch"
    );
    drop(guard);
    assert_eq!(Bugsee::state(), S::Stopped);
}
