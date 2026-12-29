//
//  line_tables_frames.rs
//  bugsee-panic
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! A panic report leads with the application's own frame whatever debuginfo the
//! application is built with. With `debug = "line-tables-only"` the frames of
//! crates built that way print without a module path (`trace`, `new`,
//! `capture_frames`), so no name check tells the capture library's frames from
//! the application's: the report has to be cut at the panic runtime's entry.
//!
//! This builds a small application (`tests/fixtures/line_tables_app`) twice,
//! with line tables only and with no debuginfo, runs it, and reads the first
//! visible frame of each report it prints.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The fixture application, copied into `dest` with its path dependency made
/// absolute and the workspace's lockfile beside it: the dependency versions are
/// the ones the workspace builds with, and the lockfile has no copy to drift.
fn copy_fixture(dest: &Path) -> Option<()> {
    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixture = crate_dir.join("tests/fixtures/line_tables_app");
    // A published crate carries the test but not the fixture.
    let manifest = std::fs::read_to_string(fixture.join("Cargo.toml")).ok()?;
    let crate_path = crate_dir.to_string_lossy().replace('\\', "/");
    std::fs::create_dir_all(dest.join("src")).expect("create fixture dir");
    std::fs::write(
        dest.join("Cargo.toml"),
        manifest.replace("path = \"../../..\"", &format!("path = \"{crate_path}\"")),
    )
    .expect("write manifest");
    std::fs::copy(fixture.join("src/main.rs"), dest.join("src/main.rs")).expect("copy main.rs");
    let root_lock = crate_dir.join("../../Cargo.lock");
    if root_lock.exists() {
        std::fs::copy(root_lock, dest.join("Cargo.lock")).expect("copy lockfile");
    }
    Some(())
}

fn run_fixture(debug: &str) -> Option<String> {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("line-tables-{debug}"));
    let app = base.join("app");
    let _ = std::fs::remove_dir_all(&app);
    copy_fixture(&app)?;
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.args(["run", "--quiet"]);
    // An offline outer build (`CARGO_NET_OFFLINE`) means an offline nested one:
    // the lockfile is the workspace's, so its crates are in the cache.
    if std::env::var("CARGO_NET_OFFLINE").is_ok_and(|v| v == "true" || v == "1") {
        cmd.arg("--offline");
    }
    cmd.arg("--manifest-path")
        .arg(app.join("Cargo.toml"))
        .env("CARGO_PROFILE_DEV_DEBUG", debug)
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
        "fixture ({debug}) failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The first visible frame printed for the report whose reason starts with `reason`.
fn first_visible<'a>(output: &'a str, reason: &str) -> &'a str {
    output
        .lines()
        .find_map(|l| {
            l.strip_prefix("FIRST-VISIBLE ")?
                .strip_prefix(reason)?
                .split_once(" => ")
                .map(|(_, frame)| frame)
        })
        .unwrap_or_else(|| panic!("no report for {reason:?} in:\n{output}"))
}

#[test]
fn the_first_visible_frame_is_the_applications_whatever_the_debuginfo() {
    // Line tables only is the case under test; no debuginfo at all is the control,
    // the build whose names come from the symbol table alone and so differ most
    // from it. Full debuginfo prints the same qualified names, which the unit tests
    // and the real-panic tests in `bugsee-core` already cover.
    for debug in ["line-tables-only", "false"] {
        let Some(out) = run_fixture(debug) else {
            eprintln!("skipped: the fixture application is not in this package");
            return;
        };
        let index = first_visible(&out, "index out of bounds");
        assert!(
            index.contains("checkout_total"),
            "debug={debug}: {index}\n{out}"
        );
        let parse = first_visible(&out, "called `Result::unwrap()`");
        assert!(
            parse.contains("parse_amount"),
            "debug={debug}: {parse}\n{out}"
        );
        // `panic_any`: no `rust_begin_unwind` in the stack, the other anchor.
        let any = first_visible(&out, "order-rejected");
        assert!(any.contains("reject_order"), "debug={debug}: {any}\n{out}");
        // The application's own function called `trace` keeps its frame.
        let own = first_visible(&out, "trace-fn panic");
        assert!(
            own == "trace" || own.ends_with("::trace"),
            "debug={debug}: {own}\n{out}"
        );
    }
}
