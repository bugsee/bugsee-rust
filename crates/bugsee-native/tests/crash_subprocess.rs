//
//  crash_subprocess.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! A real fatal-crash test: a child process installs the native handler and
//! dereferences null; the parent asserts the crash-info marker was written and
//! the child died from the signal.
//!
//! Runs on unix AND Windows. The gate came off when the Windows marker path
//! landed, which was always the acceptance criterion for that work — and the
//! assertions below needed no changes to hold there, because the marker format
//! is shared and `EXCEPTION_ACCESS_VIOLATION` maps to `signal=11` exactly as
//! `EXC_BAD_ACCESS` does on Apple.

use std::path::PathBuf;
use std::process::Command;

mod common;

const CHILD_ENV: &str = "BUGSEE_CRASH_CHILD";
const PATH_ENV: &str = "BUGSEE_CRASH_MARKER";

/// The child half: install the handler, then crash. Runs only when re-invoked
/// with the child env var set.
fn run_as_child_if_requested() {
    if std::env::var(CHILD_ENV).is_err() {
        return;
    }
    let marker = std::env::var(PATH_ENV).expect("marker path");
    let _handler = bugsee_native::install(PathBuf::from(marker)).expect("install handler");

    // Deliberate null dereference → SIGSEGV / EXC_BAD_ACCESS.
    let p = std::hint::black_box(std::ptr::null_mut::<u8>());
    unsafe {
        std::ptr::write_volatile(p, 1);
    }
    // Should never get here.
    std::process::exit(0);
}

#[test]
fn native_handler_writes_marker_on_segfault() {
    run_as_child_if_requested();

    // Parent: prepare a marker path and re-invoke this test as the crashing child.
    let mut dir = std::env::temp_dir();
    dir.push(format!("bugsee-native-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("crash_info.bgsfile");

    let exe = std::env::current_exe().unwrap();
    let output = Command::new(exe)
        .args([
            "native_handler_writes_marker_on_segfault",
            "--exact",
            "--nocapture",
        ])
        .env(CHILD_ENV, "1")
        .env(PATH_ENV, &marker)
        .output()
        .expect("spawn child");

    // The child must have died from the crash, not exited cleanly.
    assert!(
        !output.status.success(),
        "child should have crashed; stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(marker.exists(), "crash-info marker written by the handler");
    let content = std::fs::read_to_string(&marker).unwrap();
    assert!(
        content.contains("signal=11"),
        "SIGSEGV recorded: {content:?}"
    );
    assert!(
        content.contains("address=0x"),
        "fault address recorded: {content:?}"
    );
    // The crashing thread's frames were captured (at least the faulting PC) for
    // the client-side native dedup signature.
    assert!(
        content.contains("frame=0x"),
        "crashing-thread frames captured: {content:?}"
    );

    // What the report will name: the fault's code and cause, and who crashed.
    let info = bugsee_evidence::parse::parse_crash_info(&content);
    #[cfg(windows)]
    assert_eq!(
        bugsee_evidence::signal::windows_exception_name(info.exception),
        Some("EXCEPTION_ACCESS_VIOLATION"),
        "{content:?}"
    );
    #[cfg(unix)]
    {
        // `code=` is `SEGV_MAPERR` or `SEGV_ACCERR` (macOS reports the latter).
        let name = bugsee_evidence::signal::signal_code_name(info.number, info.code);
        assert!(
            matches!(name, Some("SEGV_MAPERR" | "SEGV_ACCERR")),
            "{name:?} in {content:?}"
        );
    }
    assert!(info.tid != 0, "thread id recorded: {content:?}");

    // The module map was snapshotted at install time (base<TAB>name entries).
    let modules = dir.join("crash_modules.bgsfile");
    assert!(modules.exists(), "module map written at install");
    let mods = std::fs::read_to_string(&modules).unwrap();
    assert!(
        mods.lines().next().is_some_and(|l| l.contains('\t')),
        "module map has base\\tname rows: {mods:?}"
    );

    // Golden: the exact masked bytes of both files (see `common`).
    common::check_golden(
        "subprocess_segv.crash.info",
        &common::mask_crash_info(&content),
    );
    common::check_golden(
        "subprocess_segv.crash.modules",
        &common::mask_modules(&mods, &common::test_binary_stem()),
    );

    let _ = std::fs::remove_dir_all(&dir);
}
