//
//  crash_static_crt_windows.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! A DLL that links its own copy of the C runtime (the `/MT` model) and ends the
//! process from it.
//!
//! The SDK's CRT hooks (`SIGABRT`, invalid-parameter, purecall) are registered in
//! the copy of the CRT the host process uses. A static-CRT DLL has a second copy,
//! with its own signal table and its own handlers, which none of our hooks are
//! registered in. Its default ending for `abort()`, an invalid-parameter call and
//! a pure virtual call is a fast-fail (`int 0x29`), which the kernel turns into
//! `STATUS_STACK_BUFFER_OVERRUN` without running any user-mode code of the
//! process: no vectored handler, no unhandled-exception filter, no hook. A bare
//! `raise(SIGABRT)` ends in the CRT's `_exit(3)`, an ordinary `ExitProcess`.
//! In-process capture sees neither; only an out-of-process observer can (the
//! static-CRT rows of the Windows termination table in `DESIGN.md`).
//!
//! This test pins that limit, so a change in it shows up here:
//!
//! * the fixture really is a second CRT: its `SIGABRT` disposition is the default,
//!   not our hook;
//! * each CRT ending in the DLL leaves the process dead (the fast-fail status, or
//!   the CRT's `_exit(3)` for a bare `raise(SIGABRT)`) with no marker (the limit);
//! * an exception the DLL raises is still captured (the control: the DLL's CRT
//!   does not matter to the unhandled-exception filter).
//!
//! The DLL is compiled here with `rustc`; each case runs in a child process that
//! re-enters the same test function.

#![cfg(all(windows, target_env = "msvc"))]

use std::path::{Path, PathBuf};
use std::process::Command;

const KIND_ENV: &str = "BUGSEE_STATIC_CRT_KIND";
const PATH_ENV: &str = "BUGSEE_STATIC_CRT_MARKER";
const DLL_ENV: &str = "BUGSEE_STATIC_CRT_DLL";
const STATUS_FAIL_FAST: u32 = 0xC000_0409;
const EXIT_3: u32 = 3;
const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> isize;
    fn GetProcAddress(module: isize, name: *const u8) -> *const std::ffi::c_void;
}

unsafe extern "C" {
    fn signal(sig: i32, handler: usize) -> usize;
}

fn export(module: isize, name: &str) -> *const std::ffi::c_void {
    let c = format!("{name}\0");
    // SAFETY: `c` is NUL-terminated.
    let p = unsafe { GetProcAddress(module, c.as_ptr()) };
    assert!(!p.is_null(), "the fixture DLL has no export {name}");
    p
}

fn call(module: isize, name: &str) {
    // SAFETY: every export of the fixture is `extern "C" fn()`.
    let f: extern "C" fn() = unsafe { std::mem::transmute(export(module, name)) };
    f();
}

fn run_as_child_if_requested() {
    let Ok(kind) = std::env::var(KIND_ENV) else {
        return;
    };
    let marker = std::env::var(PATH_ENV).expect("marker path");
    let dll = std::env::var(DLL_ENV).expect("dll path");
    let _handler = bugsee_native::install(PathBuf::from(marker)).expect("install handler");

    let wide: Vec<u16> = dll.encode_utf16().chain(Some(0)).collect();
    // SAFETY: NUL-terminated path.
    let module = unsafe { LoadLibraryW(wide.as_ptr()) };
    assert!(
        module != 0,
        "LoadLibrary failed for {dll} (is the fixture built for this test's target?)"
    );

    if kind == "second_crt" {
        // SAFETY: CRT calls; the host's disposition is put back.
        let host = unsafe {
            let prev = signal(22, 0);
            signal(22, prev);
            prev
        };
        // SAFETY: an `extern "C" fn() -> usize` export.
        let dll_disp: extern "C" fn() -> usize =
            unsafe { std::mem::transmute(export(module, "dll_sigabrt_disposition")) };
        println!(
            "SECOND_CRT host_disposition={host} dll_disposition={} end",
            dll_disp()
        );
        std::process::exit(0);
    }
    call(module, &kind);
    println!("SURVIVED");
    std::process::exit(0);
}

/// Compile the fixture DLL with its own static CRT into `dir`.
fn build_fixture(dir: &Path) -> PathBuf {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("static_crt_dll.rs");
    let dll = dir.join("static_crt_dll.dll");
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let out = Command::new(rustc)
        .args(["--edition", "2021", "--crate-type", "cdylib"])
        .args(["-C", "target-feature=+crt-static", "-C", "opt-level=1"])
        .arg("-o")
        .arg(&dll)
        .arg(&src)
        .output()
        .expect("run rustc");
    assert!(
        out.status.success(),
        "building the fixture DLL failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    dll
}

/// Run `cmd` to completion, killing it if it outlives `limit`, so a child stuck
/// behind an error-reporting dialog fails the test instead of stalling the job.
fn output_with_timeout(mut cmd: Command, limit: std::time::Duration) -> std::process::Output {
    use std::io::Read;
    use std::process::Stdio;
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn child");
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let t_out = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = out.read_to_end(&mut v);
        v
    });
    let t_err = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = err.read_to_end(&mut v);
        v
    });
    let started = std::time::Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().expect("try_wait") {
            break s;
        }
        if started.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            panic!("child did not exit within {limit:?}; killed");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    std::process::Output {
        status,
        stdout: t_out.join().unwrap_or_default(),
        stderr: t_err.join().unwrap_or_default(),
    }
}

/// Returns the child's exit status, its stdout and its marker.
fn spawn_child(dll: &Path, kind: &str) -> (std::process::ExitStatus, String, String) {
    let dir = std::env::temp_dir().join(format!("bugsee-static-crt-{}-{kind}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("crash_info.bgsfile");
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["static_crt_dll_ends_process", "--exact", "--nocapture"])
        .env(KIND_ENV, kind)
        .env(PATH_ENV, &marker)
        .env(DLL_ENV, dll);
    let child = output_with_timeout(cmd, std::time::Duration::from_secs(60));
    let written = std::fs::read_to_string(&marker).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    (
        child.status,
        String::from_utf8_lossy(&child.stdout).into_owned(),
        written,
    )
}

#[test]
fn static_crt_dll_ends_process() {
    run_as_child_if_requested();

    let dir = std::env::temp_dir().join(format!("bugsee-static-crt-dll-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let dll = build_fixture(&dir);

    // The fixture is a second CRT: its SIGABRT disposition is the default, while
    // the host's is our hook.
    let (status, out, _) = spawn_child(&dll, "second_crt");
    assert!(status.success(), "second_crt: {status:?}\n{out}");
    let line = out.lines().find(|l| l.starts_with("SECOND_CRT")).unwrap();
    assert!(
        line.contains("dll_disposition=0 end") && !line.contains("host_disposition=0 "),
        "the DLL must not share the host's SIGABRT table: {line}"
    );

    // Every CRT ending in the DLL goes round the SDK. `abort()`, a bad CRT argument
    // and a pure virtual call fast-fail (no user-mode code of the process runs);
    // a bare `raise(SIGABRT)`, and `abort()` once the CRT's fast-fail is switched
    // off, end in the CRT's `_exit(3)`, which the process does not report either.
    for (kind, expected) in [
        ("dll_abort", STATUS_FAIL_FAST),
        ("dll_invalid_parameter", STATUS_FAIL_FAST),
        ("dll_purecall", STATUS_FAIL_FAST),
        ("dll_raise_sigabrt", EXIT_3),
        ("dll_abort_without_fastfail", EXIT_3),
    ] {
        let (status, out, marker) = spawn_child(&dll, kind);
        assert_eq!(
            status.code().map(|c| c as u32),
            Some(expected),
            "[{kind}] {status:?}\n{out}"
        );
        assert!(
            marker.is_empty(),
            "[{kind}] the limit moved: an in-process hook saw it: {marker:?}"
        );
    }

    // The control: a real exception from the DLL reaches the unhandled filter.
    let (status, out, marker) = spawn_child(&dll, "dll_raise_access_violation");
    assert_eq!(
        status.code().map(|c| c as u32),
        Some(STATUS_ACCESS_VIOLATION),
        "{status:?}\n{out}"
    );
    assert!(
        marker.contains("signal=11"),
        "an exception raised in the DLL must be captured: {marker:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
