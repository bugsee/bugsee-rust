//
//  crash_windows.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Windows fatal-crash cases beyond the plain access violation covered by
//! `crash_subprocess.rs`: a real stack overflow (the handler runs with almost no
//! stack), a wedged handler (the watchdog must end the process), and the abort
//! paths: the CRT `abort()` (observable) versus Rust's fast-fail `abort()` (not). It
//! also pins the fault address of an access violation raised with fewer than two
//! parameters (recorded as 0, marked unknown) and the address of a page-in error.
//!
//! Each case runs in a child process that re-enters the same test function.

#![cfg(windows)]

use std::path::PathBuf;
use std::process::Command;

mod common;

const KIND_ENV: &str = "BUGSEE_CRASH_KIND";
const PATH_ENV: &str = "BUGSEE_CRASH_MARKER";

#[inline(never)]
#[allow(unconditional_recursion)]
fn recurse(n: u64) -> u64 {
    let pad = [n as u8; 256];
    std::hint::black_box(&pad);
    recurse(n + 1) + pad[0] as u64
}

#[inline(never)]
fn fault_null() {
    // SAFETY: deliberately faulting.
    unsafe { std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1) }
}

/// Raise an access violation carrying `params` as its `ExceptionInformation`.
#[inline(never)]
fn raise_av(params: &[usize]) {
    raise(0xC000_0005, params)
}

/// Raise exception `code` carrying `params` as its `ExceptionInformation`.
#[inline(never)]
fn raise(code: u32, params: &[usize]) {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn RaiseException(code: u32, flags: u32, nargs: u32, args: *const usize);
    }
    // SAFETY: deliberately raising; `params` outlives the call.
    unsafe { RaiseException(code, 0, params.len() as u32, params.as_ptr()) }
}

/// Raise an access violation with `n` parameters through `RtlRaiseException`, from a
/// record whose unused `ExceptionInformation` slots hold a stale value, as a
/// reused or hand-built record can. `RaiseException` normally leaves them zero, so it may not
/// show the difference.
#[inline(never)]
fn raise_av_record(n: u32) {
    #[repr(C)]
    struct Record {
        code: u32,
        flags: u32,
        chained: *mut Record,
        address: *mut core::ffi::c_void,
        number_parameters: u32,
        information: [usize; 15],
    }
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn RtlRaiseException(record: *mut Record);
    }
    let mut record = Record {
        code: 0xC000_0005,
        flags: 0,
        chained: std::ptr::null_mut(),
        address: std::ptr::null_mut(),
        number_parameters: n,
        information: [0xDEAD_BEEF; 15],
    };
    // SAFETY: deliberately raising; the record is fully initialised.
    unsafe { RtlRaiseException(&mut record) }
}

fn run_as_child_if_requested() {
    let Ok(kind) = std::env::var(KIND_ENV) else {
        return;
    };
    let marker = std::env::var(PATH_ENV).expect("marker path");
    let _handler = bugsee_native::install(PathBuf::from(marker)).expect("install handler");
    match kind.as_str() {
        "stack_overflow" => {
            recurse(0);
        }
        "stack_overflow_thread" => {
            std::thread::Builder::new()
                .name("matrix-worker".into())
                .spawn(|| {
                    recurse(0);
                })
                .unwrap()
                .join()
                .unwrap();
        }
        "crt_abort" => {
            // The CRT's `abort()` (C/C++ code, `std::terminate`): raises SIGABRT,
            // which the SDK's handler hooks.
            unsafe extern "C" {
                fn abort() -> !;
            }
            // SAFETY: deliberately aborting.
            unsafe { abort() }
        }
        "rust_abort" => {
            // Rust's `abort()` (and so an aborting panic) is a fast-fail
            // (`int 0x29`), which no in-process handler can see.
            std::process::abort()
        }
        "av_params_0" => raise_av(&[]),
        "av_params_1" => raise_av(&[1]),
        "av_params_2" => raise_av(&[1, 0x1234]),
        // A page-in error: [0] is the access type, [1] the address, [2] the status.
        "pf_params_3" => raise(0xC000_0006, &[0, 0x5678, 0xC000_009C]),
        "pf_params_0" => raise(0xC000_0006, &[]),
        "av_stale_0" => raise_av_record(0),
        "av_stale_1" => raise_av_record(1),
        "wedged_handler" => {
            bugsee_native::wedge_handler_for_test();
            fault_null();
        }
        other => panic!("unknown crash kind {other}"),
    }
    std::process::exit(0);
}

/// Run `cmd` to completion, killing it if it outlives `limit`, so a regression
/// that hangs the child fails fast instead of stalling the job.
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

/// Returns the child's output, its `crash_info.bgsfile` and its `crash_modules.bgsfile`.
fn spawn_child(kind: &str) -> (std::process::Output, String, String) {
    let dir = std::env::temp_dir().join(format!("bugsee-win-{}-{kind}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("crash_info.bgsfile");
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["windows_crashes", "--exact", "--nocapture"])
        .env(KIND_ENV, kind)
        .env(PATH_ENV, &marker);
    let output = output_with_timeout(cmd, std::time::Duration::from_secs(60));
    let written = std::fs::read_to_string(&marker).unwrap_or_default();
    let modules = std::fs::read_to_string(dir.join("crash_modules.bgsfile")).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    (output, written, modules)
}

/// Golden: the exact masked bytes of both evidence files (see `common`).
fn check_goldens(kind: &str, marker: &str, modules: &str) {
    common::check_golden(
        &format!("{kind}.crash.info"),
        &common::mask_crash_info(marker),
    );
    common::check_golden(
        &format!("{kind}.crash.modules"),
        &common::mask_modules(modules, &common::test_binary_stem()),
    );
}

#[test]
fn windows_crashes() {
    run_as_child_if_requested();

    for kind in ["stack_overflow", "stack_overflow_thread"] {
        let (output, marker, modules) = spawn_child(kind);
        assert!(!output.status.success(), "[{kind}] child must die");
        // A stack overflow is reported as a memory fault, like the other
        // platforms' SIGSEGV.
        assert!(
            marker.contains("signal=11"),
            "[{kind}] no marker survived a stack overflow: {marker:?}"
        );
        assert!(
            marker.contains("frame=0x"),
            "[{kind}] no frames recorded: {marker:?}"
        );
        // What the report will name: the exception, its cause and the thread.
        let info = bugsee_evidence::parse::parse_crash_info(&marker);
        assert_eq!(info.exception, 0xC000_00FD, "[{kind}] {marker:?}");
        assert_eq!(
            bugsee_evidence::signal::windows_exception_name(info.exception),
            Some("EXCEPTION_STACK_OVERFLOW")
        );
        assert!(info.tid != 0, "[{kind}] no thread id: {marker:?}");
        if kind == "stack_overflow_thread" {
            assert_eq!(
                info.thread_name.as_deref(),
                Some("matrix-worker"),
                "{marker:?}"
            );
        } else {
            assert!(
                info.thread_name.is_some(),
                "[{kind}] no thread name: {marker:?}"
            );
        }
        check_goldens(kind, &marker, &modules);
    }

    // An access violation raised with fewer than two parameters has no fault
    // address: it is recorded as 0, not as the unset slot's contents. With both
    // parameters the address is reported.
    // The marker then says so (`address=unknown`), so recovery does not call the
    // placeholder 0 a null pointer. A page-in error reports its address the same way.
    for (kind, address, unknown) in [
        ("av_params_0", "address=0x0\n", true),
        ("av_params_1", "address=0x0\n", true),
        ("av_params_2", "address=0x1234\n", false),
        ("pf_params_0", "address=0x0\n", true),
        ("pf_params_3", "address=0x5678\n", false),
    ] {
        let (output, marker, _) = spawn_child(kind);
        assert!(!output.status.success(), "[{kind}] child must die");
        assert!(
            marker.contains(address),
            "[{kind}] wrong address: {marker:?}"
        );
        assert_eq!(
            marker.contains("address=unknown\n"),
            unknown,
            "[{kind}] {marker:?}"
        );
        let info = bugsee_evidence::parse::parse_crash_info(&marker);
        if kind.starts_with("pf_") {
            assert_eq!(info.exception, 0xC000_0006, "[{kind}] {marker:?}");
        }
        // What recovery will say: no null dereference for a missing address.
        if matches!(kind, "av_params_0" | "av_params_1" | "pf_params_0") {
            assert_eq!(info.addr, "unknown", "[{kind}] {marker:?}");
            let facts = bugsee_evidence::signal::FaultFacts {
                exception: info.exception,
                addr_unknown: true,
                ..Default::default()
            };
            assert_eq!(
                bugsee_evidence::signal::crash_cause(&facts),
                Some(if kind == "pf_params_0" {
                    "failed read of a mapped file"
                } else {
                    "invalid memory access"
                })
            );
        }
    }

    // The same with stale slots in the record: still 0, never the stale value.
    for kind in ["av_stale_0", "av_stale_1"] {
        let (output, marker, _) = spawn_child(kind);
        assert!(!output.status.success(), "[{kind}] child must die");
        assert!(
            marker.contains("address=0x0\n") && marker.contains("address=unknown\n"),
            "[{kind}] stale slot reported as the address: {marker:?}"
        );
    }

    // The CRT abort() IS observable: SIGABRT, reported as the abort family.
    let (output, marker, modules) = spawn_child("crt_abort");
    assert!(!output.status.success(), "[crt_abort] child must die");
    // Ended the way an `abort()` ends without the SDK (fast-fail, which Windows
    // Error Reporting sees), not by an exit(3) from the SIGABRT hook.
    assert_eq!(
        output.status.code().map(|c| c as u32),
        Some(0xC000_0409),
        "[crt_abort] abort() must still fast-fail: {:?}",
        output.status
    );
    assert!(
        marker.contains("signal=6"),
        "[crt_abort] no SIGABRT marker: {marker:?}"
    );
    let info = bugsee_evidence::parse::parse_crash_info(&marker);
    assert_eq!(info.exception, 0x4000_0015, "[crt_abort] {marker:?}");
    assert_eq!(
        bugsee_evidence::signal::windows_exception_name(info.exception),
        Some("STATUS_FATAL_APP_EXIT")
    );
    check_goldens("crt_abort", &marker, &modules);

    // Rust's abort() is NOT: the kernel ends the process with the fast-fail
    // status and nothing in-process runs, so there is no marker. This pins the
    // documented limit (DESIGN.md section 12) - recovery falls back to the panic
    // snapshot, or an abnormal-exit report.
    let (output, marker, _) = spawn_child("rust_abort");
    assert_eq!(
        output.status.code().map(|c| c as u32),
        Some(0xC000_0409),
        "Rust abort() is a fast-fail (STATUS_STACK_BUFFER_OVERRUN): {:?}",
        output.status
    );
    assert!(
        marker.is_empty(),
        "a fast-fail must not reach an in-process handler: {marker:?}"
    );

    // A handler that never returns must be ended by the watchdog.
    let started = std::time::Instant::now();
    let (output, _, _) = spawn_child("wedged_handler");
    assert_eq!(
        output.status.code().map(|c| c as u32),
        Some(bugsee_native::WATCHDOG_EXIT_CODE),
        "a wedged handler must be killed by the watchdog: {:?}",
        output.status
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(30));
}
