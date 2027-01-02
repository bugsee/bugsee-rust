//
//  handled_line_tables.rs
//  bugsee
//
//  Copyright © 2027 Bugsee. All rights reserved.
//

//! A handled error leads with the application's own frame in a build with
//! `debug = "line-tables-only"`, through every entry point that captures a
//! stack. The frames of such a build print without a module path (`trace`,
//! `new`, `capture`), so no name check tells the capture library's and the
//! SDK's frames from the application's: they are cut by their source files.
//!
//! This builds a small application (`tests/fixtures/handled_app`) with line
//! tables only, unoptimized and optimized (where the SDK's functions are inlined
//! into their callers), runs it, and reads the frames of each report it prints.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The fixture application, copied into `dest` with its path dependencies made
/// absolute and the workspace's lockfile beside it.
fn copy_fixture(dest: &Path) -> Option<()> {
    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixture = crate_dir.join("tests/fixtures/handled_app");
    // A published crate carries the test but not the fixture.
    let manifest = std::fs::read_to_string(fixture.join("Cargo.toml")).ok()?;
    let crate_path = crate_dir.to_string_lossy().replace('\\', "/");
    let crates_path = crate_dir.parent()?.to_string_lossy().replace('\\', "/");
    std::fs::create_dir_all(dest.join("src")).expect("create fixture dir");
    std::fs::write(
        dest.join("Cargo.toml"),
        manifest
            .replace("path = \"../../..\"", &format!("path = \"{crate_path}\""))
            .replace("path = \"../../../../", &format!("path = \"{crates_path}/")),
    )
    .expect("write manifest");
    std::fs::copy(fixture.join("src/main.rs"), dest.join("src/main.rs")).expect("copy main.rs");
    let root_lock = crate_dir.join("../../Cargo.lock");
    if root_lock.exists() {
        std::fs::copy(root_lock, dest.join("Cargo.lock")).expect("copy lockfile");
    }
    Some(())
}

fn run_fixture(opt_level: &str) -> Option<String> {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("handled-{opt_level}"));
    let app = base.join("app");
    let data = base.join("data");
    let _ = std::fs::remove_dir_all(&app);
    let _ = std::fs::remove_dir_all(&data);
    copy_fixture(&app)?;
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.args(["run", "--quiet"]);
    if std::env::var("CARGO_NET_OFFLINE").is_ok_and(|v| v == "true" || v == "1") {
        cmd.arg("--offline");
    }
    cmd.arg("--manifest-path")
        .arg(app.join("Cargo.toml"))
        .arg("--")
        .arg(&data)
        .env("CARGO_PROFILE_DEV_DEBUG", "line-tables-only")
        .env("CARGO_PROFILE_DEV_OPT_LEVEL", opt_level)
        .env("CARGO_TARGET_DIR", base.join("target"));
    // The outer build's flags, wrapper and target do not belong to this one.
    for var in [
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_RUSTFLAGS",
        "CARGO_BUILD_TARGET",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTC_WRAPPER",
    ] {
        cmd.env_remove(var);
    }
    let out = cmd.output().expect("run cargo");
    assert!(
        out.status.success(),
        "fixture (opt-level {opt_level}) failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// `(function, source)` of the visible frames of one report, innermost first.
fn visible<'a>(output: &'a str, case: &str) -> Vec<(&'a str, String)> {
    let prefix = format!("FRAME {case} | ");
    let frames: Vec<_> = output
        .lines()
        .filter_map(|l| l.strip_prefix(&prefix)?.strip_prefix("visible | "))
        .filter_map(|l| l.split_once(" | "))
        .map(|(member, source)| (member, source.replace('\\', "/")))
        .collect();
    assert!(!frames.is_empty(), "no report for {case} in:\n{output}");
    frames
}

#[test]
fn a_handled_error_leads_with_the_applications_frame_with_line_tables_only() {
    for opt_level in ["0", "3"] {
        let Some(out) = run_fixture(opt_level) else {
            eprintln!("skipped: the fixture application is not in this package");
            return;
        };
        // The application called the SDK itself: its function leads.
        for (case, function) in [
            ("case-error", "checkout_error"),
            ("case-message", "note_problem"),
            ("case-result", "load_config"),
            // The application's own function called `trace` keeps its frame.
            ("case-trace", "trace"),
            ("case-capi", "from_c"),
            // SDK frames further down the stack do not move the cut.
            ("case-guard", "guarded_work"),
            // The library's call shims between the SDK and the caller.
            ("case-callback", "call_back"),
            ("case-boxed", "call_boxed"),
        ] {
            let (member, source) = visible(&out, case).remove(0);
            assert!(
                member == function && source.ends_with("/src/main.rs"),
                "opt-level {opt_level}, {case}: {member} ({source})\n{out}"
            );
        }
        // Through a library (an iterator, the `log` and `tracing` crates): its
        // frames stay, and none of the SDK's or the capture library's do.
        for (case, function) in [
            ("case-for-each", "report_all"),
            ("case-log", "log_problem"),
            ("case-tracing", "tracing_problem"),
        ] {
            let frames = visible(&out, case);
            let app = frames
                .iter()
                .position(|(_, source)| source.ends_with("/src/main.rs"))
                .unwrap_or_else(|| panic!("opt-level {opt_level}, {case}: no frame\n{out}"));
            // A closure of the `tracing` macro can stand for the function.
            assert!(
                frames.iter().any(|(member, _)| *member == function),
                "opt-level {opt_level}, {case}\n{out}"
            );
            for (member, source) in &frames[..=app] {
                assert!(
                    !source.contains("/crates/bugsee")
                        && !source.contains("/backtrace-")
                        && !source.is_empty(),
                    "opt-level {opt_level}, {case}: {member} ({source})\n{out}"
                );
            }
        }
    }
}
