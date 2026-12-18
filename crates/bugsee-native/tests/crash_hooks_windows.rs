//
//  crash_hooks_windows.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Windows hooks that must survive an event the process lives through, and a
//! host's CRT invalid-parameter handler.
//!
//! * A host that installed its own invalid-parameter handler (a no-op, so CRT
//!   calls just fail with an error code) must keep running, and the report the
//!   SDK wrote for the event must not outlive it. The `crash-handler` crate this
//!   crate used to build on ended the process with status 0 here.
//! * After an event the process survives (a host that handles `raise(SIGABRT)`),
//!   the hooks must still be armed: the CRT resets a `signal` disposition to the
//!   default before every delivery, and `crash-handler` never put its hook back.
//!   Every round must write a fresh marker, and a real fault afterwards must still
//!   be reported.
//!
//! Each case runs in a child process that re-enters the same test function.

#![cfg(windows)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

const KIND_ENV: &str = "BUGSEE_HOOKS_KIND";
const PATH_ENV: &str = "BUGSEE_HOOKS_MARKER";
/// Exit status a child that lived through every event ends with: distinct from the
/// 0 a silent `exit(0)` would give and from any crash status.
const SURVIVED: i32 = 7;
const SIGABRT: i32 = 22;

type InvalidParameterHandler = unsafe extern "C" fn(*const u16, *const u16, *const u16, u32, usize);

unsafe extern "C" {
    fn _set_invalid_parameter_handler(
        new: Option<InvalidParameterHandler>,
    ) -> Option<InvalidParameterHandler>;
    fn signal(sig: i32, handler: usize) -> usize;
    fn raise(sig: i32) -> i32;
    fn abort() -> !;
    fn _purecall() -> i32;
}

unsafe extern "C-unwind" {
    /// Fails (returns -1) through the invalid-parameter handler: no such descriptor.
    /// Declared as allowed to unwind so a host handler may leave by unwinding.
    fn _close(fd: i32) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn RaiseException(code: u32, flags: u32, nargs: u32, args: *const usize);
    fn SetUnhandledExceptionFilter(
        filter: Option<unsafe extern "system" fn(*const std::ffi::c_void) -> i32>,
    ) -> usize;
}

static HOST_CALLS: AtomicU32 = AtomicU32::new(0);
static MARKERS_SEEN: AtomicU32 = AtomicU32::new(0);

fn marker_path() -> PathBuf {
    PathBuf::from(std::env::var(PATH_ENV).expect("marker path"))
}

/// Bit n set: the SDK had already written its marker when the host handler ran for
/// the n-th time (0-based), i.e. that event was reported.
static REPORTED_BEFORE_HOST: AtomicU32 = AtomicU32::new(0);

unsafe extern "C" fn host_invalid_parameter(
    _: *const u16,
    _: *const u16,
    _: *const u16,
    _: u32,
    _: usize,
) {
    let n = HOST_CALLS.fetch_add(1, Ordering::SeqCst);
    if marker_path().exists() {
        REPORTED_BEFORE_HOST.fetch_or(1 << n, Ordering::SeqCst);
    }
}

/// A host unhandled-exception filter, installed before the SDK, that ends in
/// `abort()` like a crash reporter that writes its dump and then gives up.
unsafe extern "system" fn host_filter_aborts(_: *const std::ffi::c_void) -> i32 {
    // SAFETY: CRT call.
    unsafe { abort() }
}

/// A host invalid-parameter handler that ends the process.
unsafe extern "C" fn host_invalid_parameter_exits(
    _: *const u16,
    _: *const u16,
    _: *const u16,
    _: u32,
    _: usize,
) {
    std::process::exit(9);
}

/// A host invalid-parameter handler that leaves by unwinding (the Rust analogue of
/// a C++ exception thrown from the handler).
unsafe extern "C-unwind" fn host_invalid_parameter_throws(
    _: *const u16,
    _: *const u16,
    _: *const u16,
    _: u32,
    _: usize,
) {
    HOST_CALLS.fetch_add(1, Ordering::SeqCst);
    if marker_path().exists() {
        REPORTED_BEFORE_HOST.fetch_or(1, Ordering::SeqCst);
    }
    panic!("host handler leaves by unwinding");
}

/// The host's `SIGABRT` function: notes whether the SDK had already written its
/// marker, then removes it so the next round has to write a fresh one. It also
/// re-installs itself, the classic `signal(s, h)` idiom: the hook must keep chaining
/// to it and stay armed in front of it.
extern "C" fn host_abort(_sig: i32) {
    HOST_CALLS.fetch_add(1, Ordering::SeqCst);
    // SAFETY: re-registers this very function.
    unsafe { signal(SIGABRT, host_abort as *const () as usize) };
    let marker = marker_path();
    if marker.exists() {
        MARKERS_SEEN.fetch_add(1, Ordering::SeqCst);
        let _ = std::fs::remove_file(&marker);
    }
}

/// A host `SIGABRT` function that only returns.
extern "C" fn host_abort_quiet(_sig: i32) {
    HOST_CALLS.fetch_add(1, Ordering::SeqCst);
}

fn run_as_child_if_requested() {
    let Ok(kind) = std::env::var(KIND_ENV) else {
        return;
    };
    let marker = marker_path();
    match kind.as_str() {
        "host_invalid_parameter" => {
            // SAFETY: registers a handler with the documented signature.
            unsafe { _set_invalid_parameter_handler(Some(host_invalid_parameter)) };
            let _handler = bugsee_native::install(marker.clone()).expect("install handler");
            for round in 1..=6u32 {
                // SAFETY: deliberately invalid argument; the host handler swallows it.
                let rc = unsafe { _close(-1) };
                println!(
                    "ROUND {round} rc={rc} host_calls={} reported={} marker_present={} dying={}",
                    HOST_CALLS.load(Ordering::SeqCst),
                    REPORTED_BEFORE_HOST.load(Ordering::SeqCst),
                    marker.exists(),
                    bugsee_core::crash_flush::is_dying()
                );
            }
            std::process::exit(SURVIVED);
        }
        "filter_aborts" => {
            // SAFETY: registers a filter with the documented signature.
            unsafe { SetUnhandledExceptionFilter(Some(host_filter_aborts)) };
            let _handler = bugsee_native::install(marker).expect("install handler");
            // SAFETY: raises an access violation that reaches the unhandled filters.
            unsafe { RaiseException(0xC000_0005, 0, 0, std::ptr::null()) };
            std::process::exit(0);
        }
        "host_invalid_parameter_exits" => {
            // SAFETY: registers a handler with the documented signature.
            unsafe { _set_invalid_parameter_handler(Some(host_invalid_parameter_exits)) };
            let _handler = bugsee_native::install(marker).expect("install handler");
            // SAFETY: deliberately invalid argument; the host handler ends the process.
            unsafe { _close(-1) };
            std::process::exit(SURVIVED);
        }
        "host_invalid_parameter_unwinds" => {
            // SAFETY: registers a handler with the documented signature.
            unsafe {
                _set_invalid_parameter_handler(Some(std::mem::transmute::<
                    unsafe extern "C-unwind" fn(*const u16, *const u16, *const u16, u32, usize),
                    InvalidParameterHandler,
                >(
                    host_invalid_parameter_throws
                )))
            };
            std::panic::set_hook(Box::new(|_| {}));
            let _handler = bugsee_native::install(marker.clone()).expect("install handler");
            let caught = std::panic::catch_unwind(|| {
                // SAFETY: deliberately invalid argument; the host handler unwinds.
                unsafe { _close(-1) }
            });
            println!(
                "UNWOUND caught={} reported={} marker_present={}",
                caught.is_err(),
                REPORTED_BEFORE_HOST.load(Ordering::SeqCst),
                marker.exists()
            );
            std::process::exit(SURVIVED);
        }
        "heap_after_survive" => {
            // SAFETY: registers a handler with the documented signature.
            unsafe { _set_invalid_parameter_handler(Some(host_invalid_parameter)) };
            let _handler = bugsee_native::install(marker).expect("install handler");
            // An event the process survives, then heap corruption raised as an
            // exception (the vectored handler's case) that nobody handles.
            // SAFETY: deliberately invalid argument; the host handler swallows it.
            unsafe { _close(-1) };
            // SAFETY: raises an exception nobody handles.
            unsafe { RaiseException(0xC000_0374, 0, 0, std::ptr::null()) };
            std::process::exit(0);
        }
        "purecall" => {
            let _handler = bugsee_native::install(marker).expect("install handler");
            // SAFETY: a pure virtual call; the CRT handler returns and the CRT then
            // aborts.
            unsafe { _purecall() };
            std::process::exit(0);
        }
        "no_host_invalid_parameter" => {
            let _handler = bugsee_native::install(marker).expect("install handler");
            // SAFETY: deliberately invalid argument; nobody handles it, so the CRT
            // fails fast.
            unsafe { _close(-1) };
            std::process::exit(0);
        }
        "raise_without_host" => {
            let _handler = bugsee_native::install(marker).expect("install handler");
            // SAFETY: nobody handles it; the default action ends the process.
            unsafe { raise(SIGABRT) };
            // Reaching here means the SDK swallowed a fatal signal.
            println!("RETURNED");
            std::process::exit(SURVIVED);
        }
        "abort_with_host" => {
            // SAFETY: registers a handler with the documented signature.
            unsafe { signal(SIGABRT, host_abort_quiet as *const () as usize) };
            let _handler = bugsee_native::install(marker).expect("install handler");
            // SAFETY: deliberately aborting; the host function returns and the CRT
            // then ends the process.
            unsafe { abort() }
        }
        "reinstall_with_host" => {
            // The host installs its handler AFTER the SDK; the SDK is shut down and
            // started again. The host's handler must still be the one that runs.
            let first = bugsee_native::install(marker.clone()).expect("first install");
            // SAFETY: registers a handler with the documented signature.
            unsafe { _set_invalid_parameter_handler(Some(host_invalid_parameter)) };
            drop(first);
            let _second = bugsee_native::install(marker).expect("second install");
            // SAFETY: deliberately invalid argument; the host handler swallows it.
            let rc = unsafe { _close(-1) };
            println!(
                "AFTER rc={rc} host_calls={}",
                HOST_CALLS.load(Ordering::SeqCst)
            );
            std::process::exit(SURVIVED);
        }
        "reinstall" => {
            // A guard dropped and a second install: the hooks must work again and
            // must not chain into themselves.
            drop(bugsee_native::install(marker.clone()).expect("first install"));
            let _handler = bugsee_native::install(marker).expect("second install");
            // SAFETY: deliberate null write.
            unsafe {
                std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1)
            };
            std::process::exit(0);
        }
        "fatal_survives" => {
            // SAFETY: registers handlers with the documented signatures.
            unsafe {
                signal(SIGABRT, host_abort_quiet as *const () as usize);
                _set_invalid_parameter_handler(Some(host_invalid_parameter));
            }
            let _handler = bugsee_native::install(marker.clone()).expect("install handler");
            // A survived `SIGABRT` leaves its report; a recovered invalid-parameter
            // event afterwards must neither overwrite nor remove it.
            // SAFETY: the host function returns, so `raise` returns.
            unsafe { raise(SIGABRT) };
            let before = std::fs::read(&marker).unwrap_or_default();
            // SAFETY: deliberately invalid argument; the host handler swallows it.
            unsafe { _close(-1) };
            let after = std::fs::read(&marker).unwrap_or_default();
            println!(
                "MARKER present={} same={}",
                !before.is_empty(),
                before == after
            );
            std::process::exit(SURVIVED);
        }
        "survive_abort" => {
            // SAFETY: registers a handler with the documented signature.
            unsafe { signal(SIGABRT, host_abort as *const () as usize) };
            let _handler = bugsee_native::install(marker.clone()).expect("install handler");
            for round in 1..=3u32 {
                // SAFETY: the host handler returns, so `raise` returns.
                unsafe { raise(SIGABRT) };
                println!(
                    "ROUND {round} host_calls={} markers_seen={} dying={}",
                    HOST_CALLS.load(Ordering::SeqCst),
                    MARKERS_SEEN.load(Ordering::SeqCst),
                    bugsee_core::crash_flush::is_dying()
                );
            }
            // A real fault afterwards: the unhandled-exception filter is still ours.
            // SAFETY: deliberate null write.
            unsafe {
                std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1)
            };
            std::process::exit(0);
        }
        other => panic!("unknown kind {other}"),
    }
}

/// Run `cmd` to completion, killing it if it outlives `limit`.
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

fn spawn_child(kind: &str) -> (std::process::Output, String, String) {
    let dir = std::env::temp_dir().join(format!("bugsee-hooks-{}-{kind}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("crash_info.bgsfile");
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["windows_hooks", "--exact", "--nocapture"])
        .env(KIND_ENV, kind)
        .env(PATH_ENV, &marker);
    let output = output_with_timeout(cmd, std::time::Duration::from_secs(60));
    let written = std::fs::read_to_string(&marker).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    (output, written, stdout)
}

#[test]
fn windows_hooks() {
    run_as_child_if_requested();

    // A host invalid-parameter handler is final: the process lives on (with its own
    // exit status, not a silent 0), the host handler ran every time, the CRT call
    // failed, and no report is left behind.
    let (output, marker, stdout) = spawn_child("host_invalid_parameter");
    assert_eq!(
        output.status.code(),
        Some(SURVIVED),
        "a host invalid-parameter handler must not end the process: {:?}\n{stdout}",
        output.status
    );
    // More rounds than the SDK reports: the host's handler must run every time.
    // The first four events are reported (the marker existed when the host handler
    // ran); after that the SDK only chains.
    for round in 1..=6u32 {
        let reported = (1u32 << round.min(4)) - 1;
        assert!(
            stdout.contains(&format!(
                "ROUND {round} rc=-1 host_calls={round} reported={reported} marker_present=false dying=false"
            )),
            "round {round}: {stdout}"
        );
    }
    assert!(
        marker.is_empty(),
        "a recovered event left a marker: {marker:?}"
    );

    // A host filter that aborts after the fault must not replace its report.
    let (output, marker, _) = spawn_child("filter_aborts");
    // The host filter really ran and aborted (fast-fail), after the SDK's report.
    assert_eq!(output.status.code().map(|c| c as u32), Some(0xC000_0409));
    assert!(
        marker.contains("signal=11"),
        "the fault's report was replaced: {marker:?}"
    );

    // Fatal evidence survives a recovered event that follows it.
    let (output, marker, stdout) = spawn_child("fatal_survives");
    assert_eq!(
        output.status.code(),
        Some(SURVIVED),
        "{:?}\n{stdout}",
        output.status
    );
    assert!(
        marker.contains("signal=6"),
        "the earlier report was lost: {marker:?}"
    );
    assert!(
        stdout.contains("MARKER present=true same=true"),
        "the earlier report was changed: {stdout}"
    );

    // A host handler that ends the process leaves the report.
    let (output, marker, stdout) = spawn_child("host_invalid_parameter_exits");
    assert_eq!(
        output.status.code(),
        Some(9),
        "{:?}\n{stdout}",
        output.status
    );
    assert!(marker.contains("signal=6"), "not reported: {marker:?}");

    // A host handler that leaves by unwinding is a survived event too: no marker.
    let (output, marker, stdout) = spawn_child("host_invalid_parameter_unwinds");
    assert_eq!(
        output.status.code(),
        Some(SURVIVED),
        "{:?}\n{stdout}",
        output.status
    );
    assert!(
        stdout.contains("UNWOUND caught=true reported=1 marker_present=false"),
        "{stdout}"
    );
    assert!(
        marker.is_empty(),
        "an unwound event left a marker: {marker:?}"
    );

    // Heap corruption after a survived event is still reported.
    let (output, marker, _) = spawn_child("heap_after_survive");
    assert_eq!(output.status.code().map(|c| c as u32), Some(0xC000_0374));
    assert!(marker.contains("signal=6"), "not reported: {marker:?}");

    // A pure virtual call is reported, and the `abort()` the CRT makes after the
    // handler returns still ends the process the CRT's way.
    let (output, marker, _) = spawn_child("purecall");
    assert!(
        !output.status.success(),
        "child must die: {:?}",
        output.status
    );
    assert!(marker.contains("signal=6"), "not reported: {marker:?}");
    assert_eq!(output.status.code().map(|c| c as u32), Some(0xC000_0409));

    // With no host handler the CRT fails fast, and that IS a crash: reported.
    let (output, marker, _) = spawn_child("no_host_invalid_parameter");
    assert!(
        !output.status.success(),
        "child must die: {:?}",
        output.status
    );
    assert!(
        marker.contains("signal=6"),
        "an unhandled invalid parameter was not reported: {marker:?}"
    );
    // Still the CRT's fail-fast, not an exit from the hook.
    assert_eq!(output.status.code().map(|c| c as u32), Some(0xC000_0409));

    // `abort()` with a host `SIGABRT` function: the host runs, the process still
    // dies, and the report is there.
    let (output, marker, _) = spawn_child("abort_with_host");
    assert!(
        !output.status.success(),
        "child must die: {:?}",
        output.status
    );
    assert!(marker.contains("signal=6"), "not reported: {marker:?}");

    // A `raise(SIGABRT)` nobody handles still ends the process, as without the SDK.
    let (output, marker, stdout) = spawn_child("raise_without_host");
    assert!(
        !output.status.success() && !stdout.contains("RETURNED"),
        "an unhandled raise(SIGABRT) must end the process: {:?}\n{stdout}",
        output.status
    );
    assert_eq!(output.status.code().map(|c| c as u32), Some(0xC000_0409));
    assert!(marker.contains("signal=6"), "not reported: {marker:?}");

    // A host handler installed after the SDK survives a shutdown and a new install.
    let (output, _, stdout) = spawn_child("reinstall_with_host");
    assert_eq!(
        output.status.code(),
        Some(SURVIVED),
        "the host's handler was dropped on re-install: {:?}\n{stdout}",
        output.status
    );
    assert!(stdout.contains("AFTER rc=-1 host_calls=1"), "{stdout}");

    // Uninstall then install again works and the hooks do not loop.
    let (output, marker, _) = spawn_child("reinstall");
    assert!(
        !output.status.success(),
        "child must die: {:?}",
        output.status
    );
    assert!(marker.contains("signal=11"), "not reported: {marker:?}");
    // A filter that chained into itself would overflow the stack instead.
    assert_eq!(output.status.code().map(|c| c as u32), Some(0xC000_0005));

    // The hooks stay armed across events the process survives: every `raise` finds
    // a fresh marker (the host handler removes it each time), the host's own
    // function is still chained to, and a real fault afterwards is still reported.
    let (output, marker, stdout) = spawn_child("survive_abort");
    assert!(
        !output.status.success(),
        "the final fault must kill the child"
    );
    for round in 1..=3 {
        assert!(
            stdout.contains(&format!(
                "ROUND {round} host_calls={round} markers_seen={round} dying=false"
            )),
            "round {round}: {stdout}"
        );
    }
    assert!(
        marker.contains("signal=11"),
        "the fault after surviving events was not reported: {marker:?}"
    );
}
