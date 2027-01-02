//
//  panic_from_hook.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! `report_panics_from_hook`: a main-thread panic reported by the run that died
//! of it is not reported again by the next launch, and is still reported when
//! that run did not get the report into its queue.
//!
//! Each case kills a child process for real, then relaunches over its data
//! directory. The child is offline, so everything it stored and everything
//! recovery adds is delivered, and counted, by the relaunch.
//!
//! `harness = false` (see `Cargo.toml`): the child must panic on the real main
//! thread. `panic = "abort"` is emulated by a chained hook that aborts, since
//! the panic strategy is a per-build setting.

#![cfg(all(feature = "native", feature = "panic", any(unix, windows)))]

use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bugsee::core::health::SessionStatus;
use bugsee::core::MockTransport;
use bugsee::{Bugsee, LaunchOptions, Transport, TransportError};
use serde_json::Value;

const KIND_ENV: &str = "BUGSEE_PANIC_HOOK_KIND";
const DIR_ENV: &str = "BUGSEE_PANIC_HOOK_DIR";

struct Offline;
impl Transport for Offline {
    fn register_session(&self, _: &str, _: &[u8]) -> Result<String, TransportError> {
        Err(TransportError::Transient("offline".into()))
    }
    fn create_issue(&self, _: &str, _: Option<&str>, _: &[u8]) -> Result<String, TransportError> {
        Err(TransportError::Transient("offline".into()))
    }
    fn upload_bundle(&self, _: &str, _: &[u8]) -> Result<(), TransportError> {
        Err(TransportError::Transient("offline".into()))
    }
}

/// Long enough for the capture worker to have stored the hook's report.
fn settle() {
    std::thread::sleep(Duration::from_secs(2));
}

struct PanicOnDrop;
impl Drop for PanicOnDrop {
    fn drop(&mut self) {
        panic!("second-panic");
    }
}

fn run_child(kind: &str, dir: &str) -> ! {
    // What runs after the SDK's hook: it gives the worker time to store the
    // report, and for the abort kinds does what `panic = "abort"` does next.
    let aborts = matches!(kind, "abort" | "worker_abort");
    if aborts || kind == "nested" {
        std::panic::set_hook(Box::new(move |_| {
            settle();
            if aborts {
                std::process::abort();
            }
        }));
    }
    let mut options = LaunchOptions::new("APP_TOKEN")
        .data_dir(dir)
        .release_health(true)
        .report_panics_from_hook(true)
        .with_transport(Arc::new(Offline));
    if kind == "dies_before_stored" {
        // `before_send` runs before the report is assembled and queued.
        options = options.before_send(|_| std::process::abort());
    }
    let guard = Bugsee::launch_with(options).expect("launch");
    std::thread::sleep(Duration::from_millis(300));
    if kind == "queue_refused" {
        // A file where the queue directory goes: the report can only be held in
        // memory, which dies with the process.
        let queue = Path::new(dir).join("queue");
        let _ = std::fs::remove_dir_all(&queue);
        std::fs::write(&queue, b"not a directory").expect("block the queue");
    }
    match kind {
        "unwind" | "queue_refused" | "abort" => panic!("first-panic"),
        "dies_before_stored" => {
            let _ = std::panic::catch_unwind(|| panic!("first-panic"));
            settle();
        }
        "nested" => {
            let _second = PanicOnDrop;
            panic!("first-panic");
        }
        "worker_abort" => {
            let _ = std::thread::spawn(|| panic!("first-panic")).join();
        }
        // The app went on for longer than a dying process does. The abort
        // comes well inside the time recovery still ties a `SIGABRT` to it.
        "caught_then_abort_later" => {
            let _ = std::panic::catch_unwind(|| panic!("first-panic"));
            std::thread::sleep(Duration::from_secs(6));
            Bugsee::event("still running");
            std::thread::sleep(Duration::from_millis(500));
            std::process::abort();
        }
        "caught_then_fault" => {
            let _ = std::panic::catch_unwind(|| panic!("first-panic"));
            settle();
            // SAFETY: deliberately faulting.
            unsafe { std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1) }
        }
        other => panic!("unknown kind {other}"),
    }
    drop(guard);
    std::process::exit(0);
}

/// `(handled, name, reason)` of each delivered report, and the health of the
/// sessions that ended.
fn relaunch(dir: &Path) -> (Vec<(bool, String, String)>, Vec<SessionStatus>) {
    let mock = Arc::new(MockTransport::default());
    let guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(dir)
            .release_health(true)
            .crash_signals(bugsee::CrashSignals::NONE)
            .with_transport(mock.clone()),
    )
    .expect("relaunch");
    // Recovery runs on the launch path and the worker; flush drains the queue.
    std::thread::sleep(Duration::from_millis(1500));
    assert!(Bugsee::flush(Duration::from_secs(20)), "queue not drained");
    let health = Bugsee::__finished_sessions()
        .into_iter()
        .map(|r| r.status)
        .collect();
    let reports = mock
        .uploaded_bundles
        .lock()
        .unwrap()
        .iter()
        .map(|bundle| {
            let mut zip = zip::ZipArchive::new(Cursor::new(bundle)).expect("a zip");
            let mut raw = String::new();
            zip.by_name("crash.json")
                .expect("crash.json")
                .read_to_string(&mut raw)
                .expect("readable");
            let crash: Value = serde_json::from_str(&raw).expect("json");
            (
                crash["handled"].as_bool().unwrap_or_default(),
                // A native crash has no managed exception.
                crash["exception"]["name"]
                    .as_str()
                    .unwrap_or("native")
                    .to_string(),
                crash["exception"]["reason"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
            )
        })
        .collect();
    drop(guard);
    (reports, health)
}

/// What the relaunch must deliver: `(handled, name, text in the reason)`.
type Expected = &'static [(bool, &'static str, &'static str)];

const FIRST: (bool, &str, &str) = (false, "panic", "first-panic");

/// Recovery reports a caught panic and a later abort as it always has: on Unix
/// as the panic whose snapshot is left, on Windows, where no handler sees the
/// fast fail of `abort()`, as an abnormal exit.
#[cfg(unix)]
const LATER_ABORT: Expected = &[FIRST, FIRST];
#[cfg(windows)]
const LATER_ABORT: Expected = &[FIRST, (true, "AppExit", "")];

fn cases() -> Vec<(&'static str, Expected)> {
    vec![
        ("unwind", &[FIRST]),
        ("abort", &[FIRST]),
        // Two panics, each once.
        ("nested", &[FIRST, (false, "panic", "second-panic")]),
        // Not stored by the dying run: recovery's is the only copy.
        ("queue_refused", &[FIRST]),
        ("dies_before_stored", &[FIRST]),
        // A later fault is its own crash.
        ("caught_then_fault", &[FIRST, (false, "native", "")]),
        // A later abort of a process that went on is still reported.
        ("caught_then_abort_later", LATER_ABORT),
        // Pinned, not this option's doing: a worker's panic is reported as an
        // error as it happens, and the death it causes under abort as a crash.
        ("worker_abort", &[(true, "panic", "first-panic"), FIRST]),
    ]
}

fn check(
    expected: Expected,
    mut reports: Vec<(bool, String, String)>,
    health: &[SessionStatus],
) -> Result<(), String> {
    let got = format!("{reports:?}");
    if reports.len() != expected.len() {
        return Err(format!("want {} reports, got {got}", expected.len()));
    }
    for (handled, name, text) in expected {
        let at = reports
            .iter()
            .position(|(h, n, r)| h == handled && n == name && r.contains(text))
            .ok_or_else(|| format!("no {name}/{text} (handled={handled}) in {got}"))?;
        reports.remove(at);
    }
    let want = if expected.iter().any(|(_, name, _)| *name == "AppExit") {
        SessionStatus::Abnormal
    } else {
        SessionStatus::Crashed
    };
    if !health.contains(&want) {
        return Err(format!(
            "the session is not counted as {want:?}: {health:?}"
        ));
    }
    Ok(())
}

fn main() {
    if let (Ok(kind), Ok(dir)) = (std::env::var(KIND_ENV), std::env::var(DIR_ENV)) {
        run_child(&kind, &dir);
    }
    let filter: Option<String> = std::env::args().skip(1).find(|a| !a.starts_with('-'));
    let exe = std::env::current_exe().expect("own path");
    let mut failures = 0;
    for (kind, expected) in cases() {
        if filter.as_deref().is_some_and(|f| !kind.contains(f)) {
            continue;
        }
        let dir = std::env::temp_dir().join(format!(
            "bugsee-panic-hook-{kind}-{}",
            bugsee::core::util::random_hex(6)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let output = std::process::Command::new(&exe)
            .env(KIND_ENV, kind)
            .env(DIR_ENV, &dir)
            .output()
            .expect("spawn the child");
        let result = if output.status.success() {
            Err("the child did not die".to_string())
        } else {
            if kind == "queue_refused" {
                std::fs::remove_file(dir.join("queue")).expect("unblock the queue");
            }
            let (reports, health) = relaunch(&dir);
            check(expected, reports, &health)
        };
        match result {
            Ok(()) => println!("test {kind} ... ok"),
            Err(why) => {
                failures += 1;
                println!(
                    "test {kind} ... FAILED: {why}\n{}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    assert_eq!(failures, 0, "{failures} case(s) failed");
}
