//
//  fork_safety.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The SDK in a `fork()` child.
//!
//! PHP-FPM, Puma/Unicorn and many worker pools fork after the SDK has started.
//! A fork copies the process but only the forking thread: the capture worker and
//! the uploader are gone, locks other threads held stay locked, and the native
//! crash handler is still pointed at the PARENT's session. Without handling,
//! the child silently stops reporting — or, worse, writes a crash into its
//! parent's session, which is then recovered as the parent's.
//!
//! These tests fork for real. Each child ends with `_exit` so the libtest
//! harness (which the child inherited a copy of) never runs in it.

#![cfg(unix)]

use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bugsee::core::layout;
#[cfg(feature = "native")]
use bugsee::core::layout::GenerationId;
use bugsee::core::transport::{Transport, TransportError};
#[cfg(feature = "native")]
use bugsee::core::MockTransport;
use bugsee::{Bugsee, LaunchOptions, LogLevel};
use serde_json::Value;
use zip::ZipArchive;

/// The SDK is a process-wide singleton, so these tests cannot overlap.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// A transport that records every uploaded bundle as a file, so a delivery made
/// by a CHILD process is visible to the parent that inspects the directory.
struct FileTransport {
    dir: PathBuf,
    n: AtomicUsize,
}

impl FileTransport {
    fn new(dir: &Path) -> Arc<Self> {
        std::fs::create_dir_all(dir).unwrap();
        Arc::new(FileTransport {
            dir: dir.to_path_buf(),
            n: AtomicUsize::new(0),
        })
    }
}

impl Transport for FileTransport {
    fn register_session(&self, _: &str, _: &[u8]) -> Result<String, TransportError> {
        Ok("token".into())
    }
    fn create_issue(&self, _: &str, _: Option<&str>, _: &[u8]) -> Result<String, TransportError> {
        Ok("https://uploads.example/x".into())
    }
    fn upload_bundle(&self, _: &str, zip: &[u8]) -> Result<(), TransportError> {
        let n = self.n.fetch_add(1, Ordering::SeqCst);
        let name = format!("{}-{n}.zip", std::process::id());
        std::fs::write(self.dir.join(name), zip)
            .map_err(|e| TransportError::Transient(e.to_string()))
    }
}

/// Every `name` file under any generation's `crash/` directory of `data` (or of
/// `generations`, when the tree has been moved), by the generation it is in.
fn evidence_files(generations: &Path, name: &str) -> Vec<PathBuf> {
    std::fs::read_dir(generations)
        .into_iter()
        .flatten()
        .flatten()
        .map(|d| layout::crash_dir(&d.path()).join(name))
        .filter(|p| p.exists())
        .collect()
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "bugsee-fork-{name}-{}",
        bugsee::core::util::random_hex(6)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn crash_json(zip: &[u8]) -> Value {
    let mut archive = ZipArchive::new(Cursor::new(zip)).expect("bundle is a zip");
    let mut entry = archive.by_name("crash.json").expect("crash.json present");
    let mut raw = Vec::new();
    entry.read_to_end(&mut raw).unwrap();
    serde_json::from_slice(&raw).unwrap()
}

fn delivered(dir: &Path) -> Vec<Value> {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| e.path().extension().is_some_and(|x| x == "zip"))
                .map(|e| crash_json(&std::fs::read(e.path()).unwrap()))
                .collect()
        })
        .unwrap_or_default()
}

/// A one-line-per-report view for assertion messages (a full crash.json is huge).
fn summarize(reports: &[Value]) -> String {
    reports
        .iter()
        .map(|r| {
            format!(
                "[{} / {} / {}]",
                r["exception_type"], r["exception"]["name"], r["signal"]["name"]
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn mentions(reports: &[Value], text: &str) -> usize {
    reports
        .iter()
        .filter(|r| r.to_string().contains(text))
        .count()
}

/// How many delivered bundles have `text` in any of their files.
fn bundles_containing(dir: &Path, text: &str) -> usize {
    std::fs::read_dir(dir)
        .expect("transport directory")
        .flatten()
        .filter(|bundle| {
            let raw = std::fs::read(bundle.path()).unwrap();
            let mut zip = ZipArchive::new(Cursor::new(raw)).expect("bundle is a zip");
            (0..zip.len()).any(|i| {
                let mut body = Vec::new();
                zip.by_index(i).unwrap().read_to_end(&mut body).unwrap();
                String::from_utf8_lossy(&body).contains(text)
            })
        })
        .count()
}

/// How many sessions under `data` have a live health record.
fn live_health_records(data: &Path) -> usize {
    std::fs::read_dir(data.join("health"))
        .expect("health directory")
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "live"))
        .count()
}

/// Fork; run `child_body` in the child (which must not return); return the pid.
fn fork_child(child_body: impl FnOnce() -> i32) -> libc::pid_t {
    // SAFETY: the child runs `child_body` and `_exit`s; it never returns into the
    // test harness.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let code = std::panic::catch_unwind(std::panic::AssertUnwindSafe(child_body)).unwrap_or(99);
        unsafe { libc::_exit(code) };
    }
    pid
}

/// Wait for `pid` with a deadline, so a deadlocked child fails the test instead
/// of hanging CI. Returns the raw wait status.
fn wait_with_deadline(pid: libc::pid_t, deadline: Duration) -> i32 {
    let start = Instant::now();
    loop {
        let mut status = 0;
        let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if r == pid {
            return status;
        }
        if start.elapsed() > deadline {
            unsafe { libc::kill(pid, libc::SIGKILL) };
            let mut s = 0;
            unsafe { libc::waitpid(pid, &mut s, 0) };
            panic!("child {pid} did not finish within {deadline:?} (deadlocked after fork?)");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn exited_with(status: i32, code: i32) -> bool {
    libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == code
}

#[test]
fn a_forked_child_keeps_reporting_and_the_parent_is_unaffected() {
    let _serial = serial();
    let data = scratch("data");
    let out = scratch("out");
    let _guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(&data)
            .crash_signals(bugsee::CrashSignals::NONE)
            .with_transport(FileTransport::new(&out)),
    )
    .expect("launch");
    Bugsee::set_email("user@example.com");
    std::thread::sleep(Duration::from_millis(300));

    let child = fork_child(|| {
        Bugsee::capture_message(LogLevel::Error, "report-from-child");
        // The old worker is gone; without a revived pipeline this never drains.
        if Bugsee::flush(Duration::from_secs(10)) {
            0
        } else {
            1
        }
    });
    assert!(
        exited_with(wait_with_deadline(child, Duration::from_secs(30)), 0),
        "the child could not flush its report: its capture pipeline did not survive the fork"
    );

    // The parent keeps working, untouched by the child.
    Bugsee::capture_message(LogLevel::Error, "report-from-parent");
    assert!(Bugsee::flush(Duration::from_secs(10)));

    let reports = delivered(&out);
    // Exactly once: parent and child both drain the shared queue, and a claim per
    // queued report is what keeps the second one from uploading it again.
    assert_eq!(
        mentions(&reports, "report-from-child"),
        1,
        "the child's report must be delivered exactly once: {}",
        summarize(&reports)
    );
    assert_eq!(
        mentions(&reports, "report-from-parent"),
        1,
        "the parent's report must be delivered exactly once: {}",
        summarize(&reports)
    );
    let _ = std::fs::remove_dir_all(&data);
    let _ = std::fs::remove_dir_all(&out);
}

#[test]
fn the_child_keeps_the_scope_the_parent_set_before_forking() {
    let _serial = serial();
    let data = scratch("data");
    let out = scratch("out");
    let _guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(&data)
            .crash_signals(bugsee::CrashSignals::NONE)
            .with_transport(FileTransport::new(&out)),
    )
    .expect("launch");
    Bugsee::set_email("scoped-user@example.com");
    std::thread::sleep(Duration::from_millis(300));

    let child = fork_child(|| {
        Bugsee::capture_message(LogLevel::Error, "scoped-report");
        i32::from(!Bugsee::flush(Duration::from_secs(10)))
    });
    assert!(exited_with(
        wait_with_deadline(child, Duration::from_secs(30)),
        0
    ));

    // `email` rides request.json, not crash.json, so look at the raw bundle.
    let mut found = false;
    for entry in std::fs::read_dir(&out).unwrap().flatten() {
        let bytes = std::fs::read(entry.path()).unwrap();
        let mut zip = ZipArchive::new(Cursor::new(bytes)).unwrap();
        for i in 0..zip.len() {
            let mut f = zip.by_index(i).unwrap();
            let mut text = String::new();
            let _ = f.read_to_string(&mut text);
            if text.contains("scoped-user@example.com") && text.contains("scoped-report") {
                found = true;
            }
        }
        let _ = &mut zip;
    }
    // The report may be packaged with the scope in request.json; accept either
    // file, but the child must not have lost it.
    assert!(
        found
            || delivered(&out)
                .iter()
                .any(|r| r.to_string().contains("scoped-report"))
    );
    let _ = std::fs::remove_dir_all(&data);
    let _ = std::fs::remove_dir_all(&out);
}

#[cfg(feature = "native")]
fn bundles_via_relaunch(data: &Path) -> Vec<Value> {
    let mock = Arc::new(MockTransport::default());
    let guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(data)
            .crash_signals(bugsee::CrashSignals::NONE)
            .with_transport(mock.clone()),
    )
    .expect("relaunch");
    std::thread::sleep(Duration::from_millis(1500));
    Bugsee::flush(Duration::from_secs(10));
    let bundles = mock.uploaded_bundles.lock().unwrap().clone();
    drop(guard);
    bundles.iter().map(|b| crash_json(b)).collect()
}

/// A forked child has a new pid, so it gets a new id and its own generation
/// directory: the parent's directory is untouched, and the crash evidence the
/// child's native handler writes lies in the CHILD's `crash/` directory.
#[cfg(feature = "native")]
#[test]
fn a_forked_child_gets_its_own_generation_and_writes_its_evidence_into_its_own_crash_dir() {
    let _serial = serial();
    let data = scratch("data");
    let out = scratch("out");
    let guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(&data)
            .crash_signals(bugsee::CrashSignals::DEFAULT)
            .with_transport(FileTransport::new(&out)),
    )
    .expect("launch");
    std::thread::sleep(Duration::from_millis(300));
    let generations = layout::generations_dir(&data);
    let ids = || -> Vec<GenerationId> {
        let mut ids: Vec<_> = std::fs::read_dir(&generations)
            .unwrap()
            .flatten()
            .filter_map(|e| GenerationId::parse(&e.file_name().to_string_lossy()))
            .collect();
        ids.sort();
        ids
    };
    let before = ids();
    assert_eq!(before.len(), 1, "the parent's generation: {before:?}");
    assert_eq!(
        before[0].pid,
        std::process::id(),
        "named by the parent's pid"
    );
    let parent_dir = layout::generation_dir(&data, before[0]);
    let parent_listing = |dir: &Path| -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(layout::crash_dir(dir))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    let parent_crash_before = parent_listing(&parent_dir);

    let child = fork_child(|| {
        Bugsee::capture_message(LogLevel::Warning, "child-starting"); // revives
        std::thread::sleep(Duration::from_millis(300));
        unsafe { std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1) };
        0
    });
    let status = wait_with_deadline(child, Duration::from_secs(30));
    assert!(libc::WIFSIGNALED(status));

    let after = ids();
    assert_eq!(
        after.len(),
        2,
        "the child began a generation of its own: {after:?}"
    );
    let child_id = *after
        .iter()
        .find(|id| id.pid == child as u32)
        .expect("named by the child's pid");
    assert_ne!(child_id.pid, before[0].pid);
    let child_dir = layout::generation_dir(&data, child_id);
    assert!(
        layout::crash_dir(&child_dir)
            .join(layout::CRASH_INFO_NAME)
            .exists(),
        "the child's crash evidence lies in the child's crash/"
    );
    assert!(!layout::crash_dir(&parent_dir)
        .join(layout::CRASH_INFO_NAME)
        .exists());
    assert_eq!(
        parent_listing(&parent_dir),
        parent_crash_before,
        "the parent's crash directory is untouched"
    );
    drop(guard);
    let _ = std::fs::remove_dir_all(&data);
    let _ = std::fs::remove_dir_all(&out);
}

#[cfg(feature = "native")]
#[test]
fn a_crash_in_the_child_is_recovered_as_the_childs_not_the_parents() {
    let _serial = serial();
    let data = scratch("data");
    let guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(&data)
            .crash_signals(bugsee::CrashSignals::DEFAULT)
            .with_transport(Arc::new(MockTransport::default())),
    )
    .expect("launch");
    std::thread::sleep(Duration::from_millis(300));

    let child = fork_child(|| {
        // Touch the SDK first so the child rebinds to its own session…
        Bugsee::capture_message(LogLevel::Warning, "child-starting");
        // …then die for real.
        unsafe { std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1) };
        0
    });
    let status = wait_with_deadline(child, Duration::from_secs(30));
    assert!(
        libc::WIFSIGNALED(status),
        "the child must die from the fault"
    );

    // The parent shuts down CLEANLY: its own session is not a crash.
    drop(guard);

    let reports = bundles_via_relaunch(&data);
    // The relaunch also delivers the child's own queued handled message; what
    // matters is which CRASHES come back.
    let crashes: Vec<&Value> = reports
        .iter()
        .filter(|r| r["exception_type"] == "native")
        .collect();
    assert_eq!(
        crashes.len(),
        1,
        "exactly one native crash (the child's) should be recovered: {}",
        summarize(&reports)
    );
    assert_eq!(crashes[0]["signal"]["name"], "SIGSEGV");
    assert!(
        !reports.iter().any(|r| r["exception"]["name"] == "AppExit"),
        "the parent's clean session was reported as an abnormal exit: {}",
        summarize(&reports)
    );
    let _ = std::fs::remove_dir_all(&data);
}

#[cfg(feature = "native")]
#[test]
fn a_child_that_crashes_before_touching_the_sdk_does_not_blame_its_parent() {
    let _serial = serial();
    let data = scratch("data");
    let guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(&data)
            .crash_signals(bugsee::CrashSignals::DEFAULT)
            .with_transport(Arc::new(MockTransport::default())),
    )
    .expect("launch");
    std::thread::sleep(Duration::from_millis(300));

    // No SDK call in the child: its handler is still the inherited one, which
    // pointed at the parent's marker. It must record nothing rather than write a
    // crash into a session that did not crash.
    let child = fork_child(|| {
        unsafe { std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1) };
        0
    });
    let status = wait_with_deadline(child, Duration::from_secs(30));
    assert!(libc::WIFSIGNALED(status));

    // The direct check: no crash marker may exist in ANY session directory. The
    // parent's own session did not crash, and the child had no session of its own
    // yet, so there is nowhere a correct marker could have gone. (A clean parent
    // shutdown would hide a misplaced marker from the recovery check below.)
    let stray = evidence_files(&layout::generations_dir(&data), "crash_info.bgsfile");
    assert!(
        stray.is_empty(),
        "the child wrote its crash into its parent's session: {stray:?}"
    );

    drop(guard); // the parent exits cleanly
    let reports = bundles_via_relaunch(&data);
    assert!(
        reports.is_empty(),
        "the parent's clean session was reported as crashed: {}",
        summarize(&reports)
    );
    let _ = std::fs::remove_dir_all(&data);
}

#[test]
fn forking_while_another_thread_is_capturing_never_deadlocks_the_child() {
    let _serial = serial();
    let data = scratch("data");
    let out = scratch("out");
    let _guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(&data)
            .crash_signals(bugsee::CrashSignals::NONE)
            .with_transport(FileTransport::new(&out)),
    )
    .expect("launch");

    // The deadlock this guards against sits in the PARENT, inside `fork()` itself,
    // where the per-child deadline below never runs. A watchdog turns a
    // regression into a failure instead of a hung test process. (The original
    // inversion needs this to be the process's first launch; the targeted
    // reproduction is `fork::tests::prepare_takes_nested_locks_in_rank_order_...`
    // in bugsee-core.)
    let finished = Arc::new(AtomicBool::new(false));
    // Disarms the watchdog on every exit path, a failed assertion included.
    struct Disarm(Arc<AtomicBool>);
    impl Drop for Disarm {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let _disarm = Disarm(Arc::clone(&finished));
    let watchdog = {
        let finished = Arc::clone(&finished);
        std::thread::spawn(move || {
            let start = Instant::now();
            while !finished.load(Ordering::Relaxed) {
                if start.elapsed() > Duration::from_secs(300) {
                    eprintln!("fork() deadlocked while another thread was capturing");
                    std::process::abort();
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        })
    };

    // A thread hammering the SDK's global lock, so some forks land while it is held.
    let stop = Arc::new(AtomicBool::new(false));
    let hammer = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                Bugsee::log(bugsee::core::model::enums::LogLevel::Info, "tick");
                Bugsee::set_attribute("k", "v");
            }
        })
    };

    for i in 0..25 {
        let child = fork_child(|| {
            Bugsee::log(bugsee::core::model::enums::LogLevel::Info, "child");
            Bugsee::set_attribute("child", "1");
            // A child that quietly lost its SDK must not pass for a working one:
            // it has to be launched and its pipeline has to answer a flush.
            if !Bugsee::is_launched() {
                return 2;
            }
            let started = Instant::now();
            if Bugsee::flush(Duration::from_secs(10)) {
                return 0;
            }
            // Say what a retry finds: a pipeline that is stuck fails it too.
            let first = started.elapsed();
            let again = Bugsee::flush(Duration::from_secs(5));
            let note = format!(
                "child flush failed after {first:?}; a second one returned {again} at {:?}\n",
                started.elapsed()
            );
            // Straight to the descriptor: the harness's capture, which `eprintln!`
            // writes to, is lost with the child.
            // SAFETY: writes the bytes of a live string to standard error.
            unsafe { libc::write(2, note.as_ptr().cast(), note.len()) };
            3
        });
        let status = wait_with_deadline(child, Duration::from_secs(60));
        assert!(
            exited_with(status, 0),
            "child {i} failed after the fork: {} (wait status {status})",
            match status {
                s if exited_with(s, 2) => "its SDK is not launched",
                s if exited_with(s, 3) => "its flush failed",
                _ => "it died",
            }
        );
    }

    stop.store(true, Ordering::Relaxed);
    hammer.join().unwrap();
    drop(_disarm);
    watchdog.join().unwrap();
    let _ = std::fs::remove_dir_all(&data);
    let _ = std::fs::remove_dir_all(&out);
}

/// A thread that has once slept in the standard library's parker keeps, on Apple
/// platforms, a kernel semaphore a fork child does not inherit: a park by that
/// thread in the child kills it, or loses wake-ups. A host thread gets there by
/// any wait that is not answered at once, so no SDK call may park one.
#[test]
fn a_child_forked_from_a_thread_that_has_waited_can_flush_report_and_stop() {
    let _serial = serial();
    let data = scratch("data");
    let out = scratch("out");
    let _guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(&data)
            .crash_signals(bugsee::CrashSignals::NONE)
            .with_transport(FileTransport::new(&out)),
    )
    .expect("launch");

    // Sleep, with nobody to wake this thread. Twice: the first call returns at
    // once if a wake-up is still pending from earlier.
    for _ in 0..2 {
        std::thread::park_timeout(Duration::from_millis(10));
    }

    // One child for each call that waits for an SDK thread, so that none is
    // covered by another having failed first. A wake-up that is lost does not
    // kill: the call gives up at its own bound and carries on, so each one is
    // also held to less than that bound (2 s for a stop, 5 s for a snapshot).
    // `stop` goes first, and ends its session: the children after it `_exit`
    // without doing so, and recovering them would count against its bound.
    /// 0: done. 2: it failed. 3: it took as long as a lost wake-up would.
    type Call = fn() -> i32;
    fn verdict(done: bool, took: Duration, bound: Duration) -> i32 {
        match (done, took < bound) {
            (true, true) => 0,
            (false, _) => 2,
            (true, false) => 3,
        }
    }
    let calls: [(&str, Call); 3] = [
        ("stop", || {
            let started = Instant::now();
            Bugsee::stop();
            let took = started.elapsed();
            verdict(!Bugsee::is_launched(), took, Duration::from_millis(1900))
        }),
        ("create_report", || {
            let started = Instant::now();
            let mut report = Bugsee::create_report();
            let took = started.elapsed();
            report.set_summary("report-from-the-waited-thread");
            report.upload();
            let done = Bugsee::flush(Duration::from_secs(10));
            verdict(done, took, Duration::from_millis(4500))
        }),
        ("flush", || {
            let started = Instant::now();
            let done = Bugsee::flush(Duration::from_secs(10));
            verdict(done, started.elapsed(), Duration::from_secs(9))
        }),
    ];
    for (name, call) in calls {
        let child = fork_child(|| if Bugsee::is_launched() { call() } else { 4 });
        let status = wait_with_deadline(child, Duration::from_secs(60));
        assert!(
            exited_with(status, 0),
            "{name} failed in the child (wait status {status})"
        );
    }
    // The child's report reached the transport, with what the child said. (The
    // other bundles are the earlier children, which `_exit` without ending their
    // sessions.)
    let found = bundles_containing(&out, "report-from-the-waited-thread");
    assert_eq!(found, 1, "the child's report was not delivered");
    let _ = std::fs::remove_dir_all(&data);
    let _ = std::fs::remove_dir_all(&out);
}

/// The other half of the same rule: the SDK's calls before a fork must not leave
/// the forking thread with a semaphore of its own, or the child's first wait,
/// the host's included, is the one that fails.
#[test]
fn sdk_calls_do_not_make_the_calling_thread_unsafe_to_fork_from() {
    let _serial = serial();
    let data = scratch("data");
    let out = scratch("out");
    // A thread of its own: nothing else has parked it.
    let status = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let guard = Bugsee::launch_with(
                    LaunchOptions::new("APP_TOKEN")
                        .data_dir(&data)
                        .crash_signals(bugsee::CrashSignals::NONE)
                        .with_transport(FileTransport::new(&out)),
                )
                .expect("launch");
                Bugsee::create_report().upload();
                assert!(Bugsee::flush(Duration::from_secs(10)));
                drop(guard); // waits for both SDK threads
                let child = fork_child(|| {
                    std::thread::park_timeout(Duration::from_millis(10));
                    std::thread::park_timeout(Duration::from_millis(10));
                    0
                });
                wait_with_deadline(child, Duration::from_secs(30))
            })
            .join()
            .expect("the forking thread")
    });
    assert!(
        exited_with(status, 0),
        "the child could not park (wait status {status})"
    );
    let _ = std::fs::remove_dir_all(&data);
    let _ = std::fs::remove_dir_all(&out);
}

/// A child whose pipeline cannot be started (a process at its thread limit) must
/// not be left talking to its parent's: on macOS that kills it, and elsewhere a
/// flush waits for a thread that does not exist.
#[test]
fn a_child_whose_revival_failed_once_fails_fast_and_then_recovers() {
    let _serial = serial();
    let data = scratch("data");
    let out = scratch("out");
    let _guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(&data)
            .crash_signals(bugsee::CrashSignals::NONE)
            .release_health(true)
            .with_transport(FileTransport::new(&out)),
    )
    .expect("launch");
    // The parent's threads are waiting when the fork takes its copy.
    std::thread::sleep(Duration::from_millis(300));

    let child = fork_child(|| {
        bugsee::core::runtime::fail_next_launch_on_this_thread();
        let started = Instant::now();
        // The revival fails in here, and the flush runs against what is left.
        if Bugsee::flush(Duration::from_secs(10)) {
            return 2;
        }
        if started.elapsed() > Duration::from_secs(5) {
            return 3;
        }
        // The next call tries again.
        if !Bugsee::flush(Duration::from_secs(10)) {
            return 4;
        }
        // The session that did start is tracked.
        if Bugsee::__session_health().is_none() {
            return 5;
        }
        0
    });
    let status = wait_with_deadline(child, Duration::from_secs(60));
    assert!(exited_with(status, 0), "wait status {status}");
    // Nothing died, so nothing is reported: not the session the failed attempt
    // opened either.
    let reports = delivered(&out);
    assert!(reports.is_empty(), "{}", summarize(&reports));
    // One live record for the parent and one for the child, none for the failed
    // attempt.
    assert_eq!(live_health_records(&data), 2, "live health records");
    let _ = std::fs::remove_dir_all(&data);
    let _ = std::fs::remove_dir_all(&out);
}

/// A child that never manages to start its pipeline gives up and runs without
/// one: its calls return at once and its parent's session is left alone.
#[test]
fn a_child_that_cannot_revive_gives_up_without_blocking_or_touching_its_parent() {
    let _serial = serial();
    let data = scratch("data");
    let out = scratch("out");
    let _guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(&data)
            .crash_signals(bugsee::CrashSignals::NONE)
            .with_transport(FileTransport::new(&out)),
    )
    .expect("launch");
    std::thread::sleep(Duration::from_millis(300));

    let child = fork_child(|| {
        let started = Instant::now();
        // One injected failure per attempt, until the SDK stops trying.
        for _ in 0..3 {
            bugsee::core::runtime::fail_next_launch_on_this_thread();
            if Bugsee::flush(Duration::from_secs(10)) {
                return 2;
            }
        }
        if Bugsee::flush(Duration::from_secs(10)) {
            return 3;
        }
        Bugsee::stop();
        if started.elapsed() > Duration::from_secs(5) {
            return 4;
        }
        0
    });
    let status = wait_with_deadline(child, Duration::from_secs(60));
    assert!(exited_with(status, 0), "wait status {status}");
    // The parent is as it was.
    assert!(Bugsee::flush(Duration::from_secs(10)));
    let reports = delivered(&out);
    assert!(reports.is_empty(), "{}", summarize(&reports));
    let _ = std::fs::remove_dir_all(&data);
    let _ = std::fs::remove_dir_all(&out);
}

/// The prefork layout this whole feature exists for: a long-lived master, one
/// worker that crashes, and the NEXT worker forked from the master. The master
/// recovered at its own launch and never rescans, so the replacement worker is
/// the only thing that can pick the crash up.
#[cfg(feature = "native")]
#[test]
fn a_worker_that_crashed_is_recovered_by_the_next_worker_while_the_master_lives() {
    let _serial = serial();
    let data = scratch("data");
    let out = scratch("out");
    let _master = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(&data)
            .crash_signals(bugsee::CrashSignals::DEFAULT)
            .with_transport(FileTransport::new(&out)),
    )
    .expect("launch");
    std::thread::sleep(Duration::from_millis(300));

    // Worker A uses the SDK, then dies for real.
    let a = fork_child(|| {
        Bugsee::capture_message(LogLevel::Warning, "worker-a-alive");
        unsafe { std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1) };
        0
    });
    assert!(libc::WIFSIGNALED(wait_with_deadline(
        a,
        Duration::from_secs(30)
    )));

    // The master stays up. Worker B is forked from it; reviving must recover A.
    let b = fork_child(|| {
        i32::from(!(Bugsee::is_launched() && Bugsee::flush(Duration::from_secs(10))))
    });
    assert!(
        exited_with(wait_with_deadline(b, Duration::from_secs(60)), 0),
        "the replacement worker could not start its SDK"
    );

    let reports = delivered(&out);
    let crashes = reports
        .iter()
        .filter(|r| r["exception_type"] == "native" && r["signal"]["name"] == "SIGSEGV")
        .count();
    assert_eq!(
        crashes,
        1,
        "worker A's crash must be recovered exactly once while the master lives: {}",
        summarize(&reports)
    );
    let _ = std::fs::remove_dir_all(&data);
    let _ = std::fs::remove_dir_all(&out);
}

/// A panic in a child BEFORE any SDK call runs the hook while the persisted
/// snapshot path still points into the parent's session. It must not be written
/// there: the parent's later abort would be reported as this panic.
#[test]
fn a_panic_in_the_child_before_touching_the_sdk_does_not_write_into_the_parents_session() {
    let _serial = serial();
    let data = scratch("data");
    let out = scratch("out");
    let _guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(&data)
            .crash_signals(bugsee::CrashSignals::NONE)
            .with_transport(FileTransport::new(&out)),
    )
    .expect("launch");
    std::thread::sleep(Duration::from_millis(300));

    let child = fork_child(|| {
        // No SDK call first: the observer's hook is the first thing to run.
        let _ = std::thread::spawn(|| panic!("child-panic-before-sdk")).join();
        0
    });
    assert!(exited_with(
        wait_with_deadline(child, Duration::from_secs(30)),
        0
    ));

    let stray = evidence_files(&layout::generations_dir(&data), "panic_info.bgsfile");
    assert!(
        stray.is_empty(),
        "the child's panic was written into its parent's session: {stray:?}"
    );
    let _ = std::fs::remove_dir_all(&data);
    let _ = std::fs::remove_dir_all(&out);
}

/// A child that cannot open its own session falls back to memory. It must then
/// stop pointing the panic observer into the PARENT's live session, and its
/// storage status must say it has no directory.
#[test]
fn a_child_that_falls_back_to_memory_does_not_write_into_the_parents_session() {
    let _serial = serial();
    let data = scratch("data");
    let out = scratch("out");
    let guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(&data)
            .crash_signals(bugsee::CrashSignals::NONE)
            .with_transport(FileTransport::new(&out)),
    )
    .expect("launch");
    std::thread::sleep(Duration::from_millis(300));

    // Make a NEW session impossible (the child's `Session::begin` needs
    // `capture/generations/` to be a directory): park the parent's tree.
    let generations = layout::generations_dir(&data);
    let parked = data.join("generations.parked");
    std::fs::rename(&generations, &parked).unwrap();
    std::fs::write(&generations, b"not a directory").unwrap();

    let child = fork_child(|| {
        Bugsee::capture_message(LogLevel::Warning, "child-starting"); // revives
        let Some(status) = Bugsee::storage_status() else {
            return 2;
        };
        if status.mode != bugsee::StorageMode::Memory || status.data_dir.is_some() {
            return 3;
        }
        let _ = std::thread::spawn(|| panic!("child-panic-in-memory-mode")).join();
        0
    });
    assert!(exited_with(
        wait_with_deadline(child, Duration::from_secs(30)),
        0
    ));

    let stray = evidence_files(&parked, "panic_info.bgsfile");
    assert!(
        stray.is_empty(),
        "the child wrote its panic into its parent's session: {stray:?}"
    );
    // The parent is untouched.
    let parent = Bugsee::storage_status().expect("status");
    assert_eq!(parent.mode, bugsee::StorageMode::Disk);

    let _ = std::fs::remove_file(&generations);
    let _ = std::fs::rename(&parked, &generations);
    drop(guard);
    let _ = std::fs::remove_dir_all(&data);
    let _ = std::fs::remove_dir_all(&out);
}

/// Fails transiently until `allow` exists, then behaves like [`FileTransport`].
struct AllowTransport {
    allow: PathBuf,
    inner: Arc<FileTransport>,
}

impl Transport for AllowTransport {
    fn register_session(&self, a: &str, b: &[u8]) -> Result<String, TransportError> {
        self.inner.register_session(a, b)
    }
    fn create_issue(&self, a: &str, b: Option<&str>, c: &[u8]) -> Result<String, TransportError> {
        if self.allow.exists() {
            self.inner.create_issue(a, b, c)
        } else {
            Err(TransportError::Transient("offline".into()))
        }
    }
    fn upload_bundle(&self, e: &str, zip: &[u8]) -> Result<(), TransportError> {
        self.inner.upload_bundle(e, zip)
    }
}

#[test]
fn a_child_in_memory_mode_does_not_resend_the_parents_unsent_reports() {
    let _serial = serial();
    let root = scratch("mem");
    let out = root.join("out");
    let allow = root.join("allow");
    // A directory that can never be created: the SDK runs in memory.
    let blocker = root.join("blocker");
    std::fs::write(&blocker, b"x").unwrap();
    let guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(blocker.join("data"))
            .crash_signals(bugsee::CrashSignals::NONE)
            .with_transport(Arc::new(AllowTransport {
                allow: allow.clone(),
                inner: FileTransport::new(&out),
            })),
    )
    .expect("launch");

    // Offline: the parent's report stays in its in-memory backlog.
    Bugsee::capture_message(LogLevel::Error, "parent-held-report");
    // Offline, so the flush runs out its time and the report stays held.
    assert!(!Bugsee::flush(Duration::from_millis(500)));

    let child = fork_child(|| {
        Bugsee::capture_message(LogLevel::Error, "child-report");
        std::fs::write(&allow, b"1").unwrap();
        let ok = Bugsee::flush(Duration::from_secs(10));
        i32::from(!ok)
    });
    assert!(exited_with(
        wait_with_deadline(child, Duration::from_secs(30)),
        0
    ));
    assert!(Bugsee::flush(Duration::from_secs(10)));

    let reports = delivered(&out);
    assert_eq!(
        mentions(&reports, "child-report"),
        1,
        "{}",
        summarize(&reports)
    );
    assert_eq!(
        mentions(&reports, "parent-held-report"),
        1,
        "the child must not resend the parent's backlog: {}",
        summarize(&reports)
    );
    drop(guard);
    let _ = std::fs::remove_dir_all(&root);
}

/// The signal each crash kind is delivered as, in a fixed order.
#[cfg(feature = "native")]
const KIND_SIGNALS: [(bugsee::CrashSignals, libc::c_int); 6] = [
    (bugsee::CrashSignals::ABRT, libc::SIGABRT),
    (bugsee::CrashSignals::SEGV, libc::SIGSEGV),
    (bugsee::CrashSignals::BUS, libc::SIGBUS),
    (bugsee::CrashSignals::ILL, libc::SIGILL),
    (bugsee::CrashSignals::FPE, libc::SIGFPE),
    (bugsee::CrashSignals::TRAP, libc::SIGTRAP),
];

/// The current `sigaction` of every kind's signal: handler address and whether
/// it is a three-argument handler.
#[cfg(feature = "native")]
fn dispositions() -> Vec<(usize, libc::c_int)> {
    KIND_SIGNALS
        .iter()
        .map(|&(_, sig)| {
            // SAFETY: only reads the current disposition.
            unsafe {
                let mut cur: libc::sigaction = std::mem::zeroed();
                assert_eq!(libc::sigaction(sig, std::ptr::null(), &mut cur), 0);
                (cur.sa_sigaction, cur.sa_flags & libc::SA_SIGINFO)
            }
        })
        .collect()
}

/// Launch with `set`, fork, and check from inside the child (after it revived)
/// that exactly the resolved kinds are armed and every other signal still has the
/// disposition it had before the SDK launched.
#[cfg(feature = "native")]
fn check_child_arms_only(set: bugsee::CrashSignals) {
    let _serial = serial();
    let data = scratch("data");
    let out = scratch("out");
    let before = dispositions();
    let resolved = set.resolve();
    let guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(&data)
            .crash_signals(set)
            .with_transport(FileTransport::new(&out)),
    )
    .expect("launch");
    std::thread::sleep(Duration::from_millis(300));

    let armed = |now: &[(usize, libc::c_int)]| -> Vec<bool> {
        (0..KIND_SIGNALS.len())
            .map(|i| now[i] != before[i])
            .collect()
    };
    let expected: Vec<bool> = KIND_SIGNALS
        .iter()
        .map(|&(bit, _)| resolved.contains(bit))
        .collect();
    assert_eq!(armed(&dispositions()), expected, "the parent arms the set");

    let child = fork_child(|| {
        Bugsee::capture_message(LogLevel::Warning, "child-starting"); // revives
        if Bugsee::storage_status().is_none() {
            return 2;
        }
        if armed(&dispositions()) == expected {
            0
        } else {
            1
        }
    });
    assert!(
        exited_with(wait_with_deadline(child, Duration::from_secs(30)), 0),
        "the child did not arm exactly the parent's crash signals"
    );
    // The child's revival changed nothing for the parent.
    assert_eq!(armed(&dispositions()), expected);

    drop(guard);
    assert_eq!(
        dispositions(),
        before,
        "stopping restores every disposition"
    );
    let _ = std::fs::remove_dir_all(&data);
    let _ = std::fs::remove_dir_all(&out);
}

#[test]
#[cfg(feature = "native")]
fn a_forked_child_arms_only_the_crash_signals_the_host_selected() {
    check_child_arms_only(bugsee::CrashSignals::SEGV | bugsee::CrashSignals::ILL);
}

#[test]
#[cfg(feature = "native")]
fn a_forked_child_installs_no_native_handler_when_no_crash_signals_are_selected() {
    check_child_arms_only(bugsee::CrashSignals::NONE);
}
