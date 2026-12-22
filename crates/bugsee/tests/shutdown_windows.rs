//
//  shutdown_windows.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The Windows end of the shutdown contract (`shutdown.rs` is unix-only).
//!
//! `std::process::exit` calls `ExitProcess` directly, so no CRT `atexit` handler
//! runs and a plain `exit` stays an abnormal exit; the queued report is
//! recovered on the next launch. With `LaunchOptions::flush_at_exit` the exit is
//! deliberate: through the CRT (`exit()`, return from `main`) the handler does a
//! full bounded flush; through `ExitProcess` the other threads are already
//! gone, and the session is ended without waiting for any of them.

#![cfg(windows)]

use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bugsee::core::transport::{Transport, TransportError};
use bugsee::core::MockTransport;
use bugsee::{Bugsee, LaunchOptions, LogLevel};
use serde_json::Value;
use zip::ZipArchive;

const KIND_ENV: &str = "BUGSEE_SHUTDOWN_WIN_KIND";
const DIR_ENV: &str = "BUGSEE_SHUTDOWN_WIN_DIR";
const PENDING: &str = "pending-report-marker";
const INFLIGHT: &str = "report-in-flight-marker";
const TAIL_PREFIX: &str = "tail-entry-";
const ABNORMAL: &str = "terminated abnormally";

/// The relaunch launches the process-global SDK, so cases must not overlap.
static SERIAL: Mutex<()> = Mutex::new(());

/// An unreachable backend: every report stays queued on disk.
struct Unreachable;

impl Transport for Unreachable {
    fn register_session(&self, _: &str, _: &[u8]) -> Result<String, TransportError> {
        Ok("token".into())
    }
    fn create_issue(&self, _: &str, _: Option<&str>, _: &[u8]) -> Result<String, TransportError> {
        Err(TransportError::Transient("backend unreachable".into()))
    }
    fn upload_bundle(&self, _: &str, _: &[u8]) -> Result<(), TransportError> {
        Err(TransportError::Transient("backend unreachable".into()))
    }
}

/// Not a test by itself: the body of the child. A plain run does nothing.
#[test]
fn child_entry() {
    let Ok(kind) = std::env::var(KIND_ENV) else {
        return;
    };
    let dir = PathBuf::from(std::env::var(DIR_ENV).unwrap());
    let mut options = LaunchOptions::new("APP_TOKEN")
        .data_dir(dir.join("data"))
        .crash_signals(bugsee::CrashSignals::NONE)
        .with_transport(Arc::new(Unreachable));
    if kind.contains("flush") {
        options = options.flush_at_exit(Duration::from_secs(2));
    }
    let guard = Bugsee::launch_with(options).expect("launch");
    Bugsee::capture_message(LogLevel::Error, PENDING);
    // Busy host threads, killed mid-allocation by `ExitProcess`: the end of
    // the session must not wait for or trip over them.
    if kind.contains("busy") {
        for _ in 0..4 {
            std::thread::spawn(|| loop {
                std::hint::black_box(vec![0u8; 256]);
                Bugsee::capture_message(LogLevel::Info, "busy");
                std::thread::sleep(Duration::from_millis(1));
            });
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // Durably queued before the process ends, as in the unix suite; the
    // `noflush` kinds leave it to the exit hook.
    // A fault the native handler recorded before a host handler ends the
    // process: the marker must survive the exit hook so recovery reports it.
    if kind.contains("evidence") {
        let marker = find_marker(&dir.join("data")).expect("marker");
        std::fs::write(marker.with_file_name("crash_info.bgsfile"), b"x").unwrap();
    }
    // A burst the capture worker cannot have written when the process ends: the
    // last entry is what the exit hook has to rescue.
    if kind.contains("tail") || kind.contains("report") {
        for i in 0..3000 {
            Bugsee::log(LogLevel::Info, format!("{TAIL_PREFIX}{i}"));
        }
    }
    if kind.contains("report") {
        Bugsee::capture_message(LogLevel::Error, INFLIGHT);
    }
    if !kind.contains("noflush") && !kind.contains("tail") && !kind.contains("report") {
        Bugsee::flush(Duration::from_secs(1));
    }
    match kind.as_str() {
        "exit_plain"
        | "exit_flush"
        | "exit_flush_busy"
        | "exit_flush_evidence"
        | "exit_flush_tail"
        | "exit_flush_report" => std::process::exit(0),
        // The CRT's own `exit`, as a C host (or the C API library) ends.
        "crt_exit_flush"
        | "crt_exit_flush_noflush"
        | "crt_exit_flush_evidence"
        | "crt_exit_flush_tail" => {
            extern "C" {
                fn exit(code: i32) -> !;
            }
            // SAFETY: the C runtime's `exit`.
            unsafe { exit(0) }
        }
        // Return from `main` with the guard leaked: only the hook can stop it.
        "leaked_guard_flush" | "leaked_guard_flush_noflush" => std::mem::forget(guard),
        "return" => {
            drop(guard);
            std::process::exit(0);
        }
        other => panic!("unknown kind {other}"),
    }
}

fn find_marker(dir: &Path) -> Option<PathBuf> {
    for e in std::fs::read_dir(dir).ok()?.flatten() {
        let p = e.path();
        if p.file_name().is_some_and(|n| n == "alive.bgsmeta") {
            return Some(p);
        }
        if p.is_dir() {
            if let Some(found) = find_marker(&p) {
                return Some(found);
            }
        }
    }
    None
}

fn crash_json(zip: &[u8]) -> Value {
    let mut archive = ZipArchive::new(Cursor::new(zip)).expect("bundle is a zip");
    let mut entry = archive.by_name("crash.json").expect("crash.json present");
    let mut raw = Vec::new();
    entry.read_to_end(&mut raw).unwrap();
    serde_json::from_slice(&raw).unwrap()
}

/// Launch over the child's data directory and collect what recovery delivers.
fn relaunch(dir: &Path) -> Vec<Value> {
    let mock = Arc::new(MockTransport::default());
    let guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(dir.join("data"))
            .crash_signals(bugsee::CrashSignals::NONE)
            .with_transport(mock.clone()),
    )
    .expect("relaunch");
    assert!(Bugsee::flush(Duration::from_secs(10)), "queue drains");
    let out = mock
        .uploaded_bundles
        .lock()
        .unwrap()
        .iter()
        .map(|b| crash_json(b))
        .collect();
    drop(guard);
    out
}

fn count(reports: &[Value], needle: &str) -> usize {
    reports
        .iter()
        .filter(|r| r.to_string().contains(needle))
        .count()
}

/// Run the child to its end and return `(exit code, pending, abnormal)` over
/// what the following launch recovers.
fn run_case(kind: &str) -> (Option<i32>, usize, usize) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (dir, status) = run_child(kind);
    let recovered = relaunch(&dir);
    let again = relaunch(&dir);
    assert!(
        again.is_empty(),
        "[{kind}] reported again on the following launch: {again:?}"
    );
    let counts = (
        status.code(),
        count(&recovered, PENDING),
        count(&recovered, ABNORMAL),
    );
    let _ = std::fs::remove_dir_all(&dir);
    counts
}

/// Whether the child left a liveness marker behind.
fn marker_left(dir: &Path) -> bool {
    find_marker(dir).is_some()
}

/// Run the child (a fresh data directory) to its end; the caller holds `SERIAL`.
fn run_child(kind: &str) -> (PathBuf, std::process::ExitStatus) {
    let dir = std::env::temp_dir().join(format!(
        "bugsee-shutdown-win-{kind}-{}",
        bugsee::core::util::random_hex(6)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["child_entry", "--exact", "--nocapture", "--test-threads=1"])
        .env(KIND_ENV, kind)
        .env(DIR_ENV, &dir)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if start.elapsed() > Duration::from_secs(60) {
            let _ = child.kill();
            panic!("[{kind}] child did not end");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut stderr = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut stderr);
    }
    assert!(
        matches!(status.code(), Some(0)),
        "[{kind}] child failed: {status:?} {stderr}"
    );
    (dir, status)
}

#[test]
fn returning_from_main_is_a_clean_stop() {
    let (code, pending, abnormal) = run_case("return");
    assert_eq!(code, Some(0));
    assert_eq!(pending, 1, "the queued report is recovered once");
    assert_eq!(abnormal, 0, "a deliberate stop is not a crash");
}

#[test]
fn exit_without_the_option_stays_an_abnormal_exit() {
    let (code, pending, abnormal) = run_case("exit_plain");
    assert_eq!(code, Some(0));
    assert_eq!(pending, 1, "the queued report is still not lost");
    assert_eq!(abnormal, 1);
}

#[test]
fn flush_at_exit_makes_process_exit_a_clean_stop() {
    // `ExitProcess`: the worker is dead before our hook runs.
    let (code, pending, abnormal) = run_case("exit_flush");
    assert_eq!(code, Some(0));
    assert_eq!(pending, 1);
    assert_eq!(abnormal, 0, "a deliberate exit is not a crash");
}

#[test]
fn flush_at_exit_with_busy_threads_neither_hangs_nor_loses_the_report() {
    // Host threads reporting in a tight loop are killed mid-call by
    // `ExitProcess`. One may have died holding the SDK's lock, and then the
    // session is deliberately left as an abnormal exit, so only the exit and
    // the report are asserted.
    let (code, pending, abnormal) = run_case("exit_flush_busy");
    assert_eq!(code, Some(0));
    assert_eq!(pending, 1);
    assert!(abnormal <= 1);
}

#[test]
fn flush_at_exit_through_the_crt_flushes_what_was_not_yet_persisted() {
    // Returning from `main` with the guard leaked is the same path: the
    // harness's `main` returns and the C runtime calls `exit`.
    // The CRT runs the handler with every thread alive: the message captured
    // just before `exit` is flushed to the queue, not lost.
    for kind in [
        "crt_exit_flush",
        "crt_exit_flush_noflush",
        "leaked_guard_flush",
        "leaked_guard_flush_noflush",
    ] {
        let (code, pending, abnormal) = run_case(kind);
        assert_eq!(code, Some(0), "[{kind}]");
        assert_eq!(pending, 1, "[{kind}]");
        assert_eq!(abnormal, 0, "[{kind}]");
    }
}

#[test]
fn a_recorded_fault_stays_a_crash_when_the_host_then_exits() {
    // The native handler left evidence, then a host handler ended the process
    // with a plain exit: the exit hook must not remove the marker.
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for kind in ["exit_flush_evidence", "crt_exit_flush_evidence"] {
        let (dir, status) = run_child(kind);
        assert_eq!(status.code(), Some(0), "[{kind}]");
        assert!(marker_left(&dir), "[{kind}] the marker must survive");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Whether any capture file of the child's session holds `needle`.
fn capture_holds(dir: &Path, needle: &str) -> bool {
    fn walk(dir: &Path, needle: &str) -> bool {
        std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| {
                let p = e.path();
                if p.is_dir() {
                    return walk(&p, needle);
                }
                p.file_name().is_some_and(|n| n == "log.bgsfile")
                    && std::fs::read(&p).is_ok_and(|b| String::from_utf8_lossy(&b).contains(needle))
            })
    }
    walk(dir, needle)
}

#[test]
fn the_tail_in_flight_when_the_process_exits_is_written_to_disk() {
    // 3000 entries are handed over and the process ends at once. Through
    // `ExitProcess` the worker is dead and the exit hook writes what it had not;
    // through the CRT the shutdown flush does. Either way the last entry is on
    // disk, where the next launch's recovery or a queued report reads it.
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let last = format!("{TAIL_PREFIX}2999");
    for kind in ["exit_flush_tail", "crt_exit_flush_tail"] {
        let (dir, status) = run_child(kind);
        assert_eq!(status.code(), Some(0), "[{kind}]");
        assert!(
            capture_holds(&dir, &last),
            "[{kind}] the last entry is lost"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn a_report_in_flight_at_process_exit_is_not_lost() {
    // A burst, then a report, then `ExitProcess` with nothing flushed: the
    // worker is behind. The report either got built and queued (delivered as
    // itself) or the session was left as an abnormal exit for recovery to
    // report; it must not vanish with a clean end.
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (dir, status) = run_child("exit_flush_report");
    assert_eq!(status.code(), Some(0));
    let recovered = relaunch(&dir);
    let delivered = count(&recovered, INFLIGHT);
    let abnormal = count(&recovered, ABNORMAL);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(delivered + abnormal >= 1, "the report was lost");
}
