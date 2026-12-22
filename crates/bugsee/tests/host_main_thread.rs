//
//  host_main_thread.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! A host that owns the process entry point (a C API embedder) has a main thread
//! Rust never named. An uncaught panic there must still be the process dying, so
//! it is reported as a crash, not as a non-fatal worker-thread error; a panic on
//! another host thread stays non-fatal.
//!
//! `#![no_main]` with a C `main` is exactly such a host: Rust's runtime never
//! runs, so the main thread is unnamed, as under the C API. The binary is its own
//! child: the parent re-executes itself to die for real, then relaunches over the
//! same data directory to read what recovery would deliver.

#![cfg(all(feature = "native", feature = "panic", any(unix, windows)))]
#![no_main]

use std::ffi::{c_char, c_int};
use std::io::{Cursor, Read};
use std::sync::Arc;
use std::time::Duration;

use bugsee::core::MockTransport;
use bugsee::{Bugsee, LaunchOptions};
use serde_json::Value;
use zip::ZipArchive;

const KIND_ENV: &str = "BUGSEE_HOST_MAIN_KIND";
const DIR_ENV: &str = "BUGSEE_HOST_MAIN_DIR";
const PANIC_TEXT: &str = "bugsee-host-main-deliberate-panic";

fn run_child(kind: &str, dir: &str) -> ! {
    // The hook below stands in for `panic = "abort"`: the process dies after the
    // SDK's hook has run, as a panic out of a C host's `main` does.
    let _guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(dir)
            .crash_signals(bugsee::CrashSignals::DEFAULT)
            .with_transport(Arc::new(MockTransport::default())),
    )
    .expect("launch");
    std::thread::sleep(Duration::from_millis(300));

    // The thread under test must be unnamed on the host's main thread.
    if std::thread::current().name().is_some() {
        eprintln!("the host main thread unexpectedly has a Rust name");
        std::process::exit(2);
    }
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        previous(info);
        std::process::abort();
    }));
    match kind {
        "main_panic" => panic!("{PANIC_TEXT}"),
        "thread_panic" => {
            let _ = std::thread::spawn(|| panic!("{PANIC_TEXT}")).join();
        }
        other => panic!("unknown kind {other}"),
    }
    std::process::exit(0);
}

fn crash_json_from(bundle: &[u8]) -> Value {
    let mut zip = ZipArchive::new(Cursor::new(bundle)).expect("bundle is a zip");
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).expect("zip entry");
        if entry.name().is_ok_and(|n| n == "crash.json") {
            let mut raw = Vec::new();
            entry.read_to_end(&mut raw).expect("read crash.json");
            return serde_json::from_slice(&raw).expect("crash.json parses");
        }
    }
    panic!("no crash.json in the delivered bundle");
}

fn relaunch_and_collect(dir: &std::path::Path) -> Vec<Value> {
    let mock = Arc::new(MockTransport::default());
    let guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(dir)
            .crash_signals(bugsee::CrashSignals::NONE)
            .with_transport(mock.clone()),
    )
    .expect("relaunch");
    std::thread::sleep(Duration::from_millis(1500));
    Bugsee::flush(Duration::from_secs(10));
    let bundles = mock.uploaded_bundles.lock().unwrap().clone();
    drop(guard);
    bundles.iter().map(|b| crash_json_from(b)).collect()
}

fn reports_for(kind: &str) -> Result<Vec<Value>, String> {
    let dir = std::env::temp_dir().join(format!(
        "bugsee-host-main-{kind}-{}",
        bugsee::core::util::random_hex(6)
    ));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .env(KIND_ENV, kind)
        .env(DIR_ENV, &dir)
        .output()
        .map_err(|e| format!("spawn: {e}"))?;
    let result = if output.status.success() {
        Err(format!(
            "child should have died; stderr={}",
            String::from_utf8_lossy(&output.stderr)
        ))
    } else {
        Ok(relaunch_and_collect(&dir))
    };
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn check_main_panic() -> Result<(), String> {
    let reports = reports_for("main_panic")?;
    if reports.len() != 1 {
        return Err(format!(
            "expected exactly one report (the crash), got {}: {reports:?}",
            reports.len()
        ));
    }
    let crash = &reports[0];
    if crash["handled"] == true {
        return Err(format!("main-thread panic reported as non-fatal: {crash}"));
    }
    let reason = crash["exception"]["reason"].as_str().unwrap_or_default();
    if !reason.contains(PANIC_TEXT) || reason.contains("uncaught on thread") {
        return Err(format!("not a plain main-thread panic: {reason:?}"));
    }
    Ok(())
}

fn check_thread_panic() -> Result<(), String> {
    let reports = reports_for("thread_panic")?;
    let non_fatal: Vec<_> = reports.iter().filter(|r| r["handled"] == true).collect();
    let marked = non_fatal.iter().any(|r| {
        r["exception"]["reason"]
            .as_str()
            .is_some_and(|s| s.contains(PANIC_TEXT) && s.contains("uncaught on thread"))
    });
    if !marked {
        return Err(format!(
            "a non-main host thread panic must stay a non-fatal error: {reports:?}"
        ));
    }
    Ok(())
}

#[no_mangle]
pub extern "C" fn main(_argc: c_int, _argv: *const *const c_char) -> c_int {
    if let Ok(kind) = std::env::var(KIND_ENV) {
        let dir = std::env::var(DIR_ENV).expect("data dir");
        run_child(&kind, &dir);
    }
    let mut failed = false;
    for (name, result) in [
        ("main_panic", check_main_panic()),
        ("thread_panic", check_thread_panic()),
    ] {
        match result {
            Ok(()) => println!("test host_main_thread::{name} ... ok"),
            Err(e) => {
                println!("test host_main_thread::{name} ... FAILED\n    {e}");
                failed = true;
            }
        }
    }
    failed as c_int
}
