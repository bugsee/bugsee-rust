//
//  early_start.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Crash capture armed before `launch` (`Bugsee::start_early`).
//!
//! Each crash scenario runs a real child process that dies of a real fault; the
//! parent then launches over the same data directory and checks what is
//! delivered. The in-process tests cover the state machine (idempotence, the
//! guard, `stop`), serialised because the SDK is process-global.

#![cfg(all(feature = "native", any(unix, windows)))]

use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bugsee::core::MockTransport;
use bugsee::{Bugsee, CrashSignals, LaunchOptions};
use zip::ZipArchive;

const CHILD_ENV: &str = "BUGSEE_EARLY_E2E_CHILD";
const DIR_ENV: &str = "BUGSEE_EARLY_E2E_DIR";
const VERSION: &str = "9.8.7-early";
const PACKAGE: &str = "com.example.early";

static SERIAL: Mutex<()> = Mutex::new(());

fn options(dir: &Path) -> LaunchOptions {
    LaunchOptions::new("APP_TOKEN")
        .data_dir(dir)
        .app_version(VERSION)
        .app_package_id(PACKAGE)
        .crash_signals(CrashSignals::DEFAULT)
        .with_transport(Arc::new(MockTransport::default()))
}

fn hooked(dir: &Path) -> LaunchOptions {
    options(dir).end_early_at_exit(true)
}

fn fault() -> ! {
    unsafe {
        let p: *mut u8 = std::hint::black_box(std::ptr::null_mut());
        std::ptr::write_volatile(p, 1);
    }
    // The platform failed to fault: end cleanly so the parent says so.
    std::process::exit(0);
}

/// The child half. `scenario` says how far the SDK got before the fault.
fn run_as_child_if_requested() {
    let Ok(scenario) = std::env::var(CHILD_ENV) else {
        return;
    };
    let dir = PathBuf::from(std::env::var(DIR_ENV).expect("data dir"));
    match scenario.as_str() {
        // Dies between the early start and any launch.
        "before_launch" => {
            let guard = Bugsee::start_early(&options(&dir)).expect("early start");
            std::mem::forget(guard);
            fault();
        }
        // Early start, launch (adopting it), then dies.
        "after_launch" => {
            let guard = Bugsee::start_early(&options(&dir)).expect("early start");
            let _launched = Bugsee::launch_with(options(&dir)).expect("launch");
            drop(guard);
            std::thread::sleep(Duration::from_millis(300));
            fault();
        }
        // Early start in one directory, launch into another, then dies: the launch's
        // own handlers must be the ones armed.
        "after_launch_other_dir" => {
            let other = dir.join("other");
            let guard = Bugsee::start_early(&options(&dir)).expect("early start");
            let _launched = Bugsee::launch_with(options(&other)).expect("launch");
            drop(guard);
            std::thread::sleep(Duration::from_millis(300));
            fault();
        }
        // An uncaught panic while the early start is armed (the guard unwinds).
        "panic_before_launch" => {
            let _guard = Bugsee::start_early(&options(&dir)).expect("early start");
            panic!("early boom");
        }
        // Early start with the guard dropped at a clean end: no launch ever came.
        "never_launched_clean" => {
            let guard = Bugsee::start_early(&options(&dir)).expect("early start");
            drop(guard);
            std::process::exit(0);
        }
        // Early start, the process just ends without disarming.
        "never_launched_unclean" => {
            let guard = Bugsee::start_early(&options(&dir)).expect("early start");
            std::mem::forget(guard);
            std::process::exit(0);
        }
        // Opted in to the exit hook; the process ends through `exit`
        // (`ExitProcess` on Windows) with nothing disarmed.
        "hook_exit" => {
            let guard = Bugsee::start_early(&hooked(&dir)).expect("early start");
            std::mem::forget(guard);
            std::process::exit(0);
        }
        // Opted in; the process ends through the C runtime's `exit` (on Windows
        // that is the CRT hook, not the `ExitProcess` one).
        "hook_crt_exit" => {
            extern "C" {
                fn exit(code: std::os::raw::c_int) -> !;
            }
            let guard = Bugsee::start_early(&hooked(&dir)).expect("early start");
            std::mem::forget(guard);
            // SAFETY: the C runtime's `exit`, as a C host would call it.
            unsafe { exit(0) };
        }
        // A hooked early start is stopped, then an unhooked one is started and
        // the process just ends: the earlier opt-in does not carry over.
        "hook_then_unhooked" => {
            drop(Bugsee::start_early(&hooked(&dir)).expect("first"));
            let guard = Bugsee::start_early(&options(&dir)).expect("second");
            std::mem::forget(guard);
            std::process::exit(0);
        }
        // Opted in, but the host disarmed first: the hook finds nothing.
        "hook_after_stop" => {
            let guard = Bugsee::start_early(&hooked(&dir)).expect("early start");
            drop(guard);
            std::process::exit(0);
        }
        // Opted in, then launched without `flush_at_exit`: the launched SDK owns
        // the session and the early hook must leave it alone (abnormal exit).
        "hook_then_launch" => {
            let guard = Bugsee::start_early(&hooked(&dir)).expect("early start");
            let _launched = Bugsee::launch_with(options(&dir)).expect("launch");
            std::mem::forget(guard);
            std::process::exit(0);
        }
        // Opted in, launched with `flush_at_exit`: one clean end, by the launch.
        "hook_then_launch_flush" => {
            let guard = Bugsee::start_early(&hooked(&dir)).expect("early start");
            let _launched = Bugsee::launch_with(hooked(&dir).flush_at_exit(Duration::from_secs(2)))
                .expect("launch");
            std::mem::forget(guard);
            std::process::exit(0);
        }
        // A fault left evidence for the session (written here, as the native
        // handler does) and the process then ends through a plain exit: the
        // hook must leave the marker, so the exit stays a crash.
        "hook_with_evidence" | "hook_with_evidence_crt" => {
            let guard = Bugsee::start_early(&hooked(&dir)).expect("early start");
            std::mem::forget(guard);
            for g in std::fs::read_dir(dir.join("capture").join("generations"))
                .expect("generations")
                .flatten()
            {
                let crash = g.path().join("crash");
                std::fs::write(crash.join("crash_info.bgsfile"), b"x").expect("evidence");
            }
            if scenario == "hook_with_evidence_crt" {
                #[cfg(unix)]
                unsafe {
                    libc::exit(0)
                };
                #[cfg(windows)]
                {
                    extern "C" {
                        fn exit(code: std::os::raw::c_int) -> !;
                    }
                    // SAFETY: the C runtime's `exit`.
                    unsafe { exit(0) };
                }
            }
            std::process::exit(0);
        }
        // A host SIGSEGV handler installed before the early start ends the
        // process with a plain `exit` after ours recorded the fault: the hook
        // must not turn that crash into a clean exit.
        #[cfg(unix)]
        "hook_host_exits_after_fault" => {
            extern "C" fn host_handler(_: libc::c_int) {
                // SAFETY: the host's choice, the point of the scenario.
                unsafe { libc::exit(0) };
            }
            // SAFETY: installing a plain handler before the SDK's.
            unsafe {
                libc::signal(
                    libc::SIGSEGV,
                    host_handler as *const () as libc::sighandler_t,
                )
            };
            let guard = Bugsee::start_early(&hooked(&dir)).expect("early start");
            std::mem::forget(guard);
            fault();
        }
        // A forked child that exits normally must not end its parent's session;
        // the parent then dies of a fault, which is still reported.
        #[cfg(unix)]
        "hook_fork_child_exits" => {
            let guard = Bugsee::start_early(&hooked(&dir)).expect("early start");
            std::mem::forget(guard);
            // SAFETY: the child only calls `exit`.
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                unsafe { libc::exit(0) };
            }
            // A failed fork or an abnormal child must not pass as the hook
            // having been exercised: end with a distinct, clean status.
            let mut status = 0;
            let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
            if pid <= 0
                || waited != pid
                || !libc::WIFEXITED(status)
                || libc::WEXITSTATUS(status) != 0
            {
                std::process::exit(42);
            }
            fault();
        }
        // A host exit handler that stops the SDK, registered before the early
        // start (so it runs after our hook) or after it (so it runs first).
        "hook_host_atexit_before" | "hook_host_atexit_after" => {
            use std::sync::atomic::{AtomicBool, Ordering};
            use std::sync::OnceLock;
            static DIR: OnceLock<PathBuf> = OnceLock::new();
            static EXPECT_ENDED: AtomicBool = AtomicBool::new(false);
            fn live(dir: &Path) -> usize {
                std::fs::read_dir(dir.join("capture").join("generations"))
                    .map(|d| {
                        d.flatten()
                            .filter(|g| g.path().join("crash").join("alive.bgsmeta").exists())
                            .count()
                    })
                    .unwrap_or(0)
            }
            extern "C" fn host_stop() {
                // Proves the order: the session is already ended when the hook
                // ran first, and still live when this handler runs first.
                let ended = live(DIR.get().unwrap()) == 0;
                if ended != EXPECT_ENDED.load(Ordering::SeqCst) {
                    // The wrong order: end without the clean exit the parent expects.
                    std::process::abort();
                }
                Bugsee::stop();
            }
            DIR.set(dir.clone()).unwrap();
            #[cfg(windows)]
            extern "C" {
                // The table the C runtime's `exit` runs, as the SDK's own hook uses.
                #[cfg(target_env = "msvc")]
                fn _crt_atexit(callback: extern "C" fn()) -> std::os::raw::c_int;
                #[cfg(not(target_env = "msvc"))]
                fn atexit(callback: extern "C" fn()) -> std::os::raw::c_int;
                fn exit(code: std::os::raw::c_int) -> !;
            }
            let register = || {
                // SAFETY: registering a plain `extern "C"` function, in the
                // process-wide table the CRT's `exit` runs (on Windows).
                #[cfg(unix)]
                unsafe {
                    libc::atexit(host_stop)
                };
                #[cfg(all(windows, target_env = "msvc"))]
                unsafe {
                    _crt_atexit(host_stop)
                };
                #[cfg(all(windows, not(target_env = "msvc")))]
                unsafe {
                    atexit(host_stop)
                };
            };
            if scenario == "hook_host_atexit_before" {
                // Registered first, so it runs after our hook.
                EXPECT_ENDED.store(true, Ordering::SeqCst);
                register();
            }
            let guard = Bugsee::start_early(&hooked(&dir)).expect("early start");
            std::mem::forget(guard);
            if scenario == "hook_host_atexit_after" {
                // Registered last, so it runs before our hook.
                register();
            }
            // The C runtime's `exit` runs its handler table on Windows too.
            #[cfg(unix)]
            std::process::exit(0);
            #[cfg(windows)]
            // SAFETY: the C runtime's `exit`, as a C host would call it.
            unsafe {
                exit(0)
            };
        }
        other => panic!("unknown scenario {other}"),
    }
}

fn run_child(scenario: &str, dir: &Path) -> std::process::Output {
    std::process::Command::new(std::env::current_exe().expect("test exe"))
        .arg("--exact")
        .arg(format!("{scenario}_child_entry"))
        .env(CHILD_ENV, scenario)
        .env(DIR_ENV, dir)
        .output()
        .expect("spawn child")
}

/// Launch over `dir`, let recovery run, and return the delivered bundles.
fn relaunch_and_collect(dir: &Path) -> Vec<Vec<u8>> {
    let mock = Arc::new(MockTransport::default());
    let guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(dir)
            .app_version("1.0.0-later")
            .crash_signals(CrashSignals::NONE)
            .with_transport(mock.clone()),
    )
    .expect("relaunch");
    std::thread::sleep(Duration::from_millis(1500));
    Bugsee::flush(Duration::from_secs(10));
    let bundles = mock.uploaded_bundles.lock().unwrap().clone();
    drop(guard);
    bundles
}

fn entry(bundle: &[u8], name: &str) -> Option<Vec<u8>> {
    let mut zip = ZipArchive::new(Cursor::new(bundle)).expect("bundle is a zip");
    for i in 0..zip.len() {
        let mut e = zip.by_index(i).expect("zip entry");
        if e.name().is_ok_and(|n| n == name) {
            let mut raw = Vec::new();
            e.read_to_end(&mut raw).expect("read entry");
            return Some(raw);
        }
    }
    None
}

fn tmp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "bugsee-early-{tag}-{}",
        bugsee::core::util::random_hex(8)
    ));
    std::fs::create_dir_all(&dir).expect("create data dir");
    dir
}

// The child entry points: each one only dispatches to the scenario the parent set.
#[test]
fn before_launch_child_entry() {
    run_as_child_if_requested();
}
#[test]
fn after_launch_child_entry() {
    run_as_child_if_requested();
}
#[test]
fn after_launch_other_dir_child_entry() {
    run_as_child_if_requested();
}
#[cfg(feature = "panic")]
#[test]
fn panic_before_launch_child_entry() {
    run_as_child_if_requested();
}
#[test]
fn never_launched_clean_child_entry() {
    run_as_child_if_requested();
}
#[test]
fn never_launched_unclean_child_entry() {
    run_as_child_if_requested();
}
#[test]
fn hook_exit_child_entry() {
    run_as_child_if_requested();
}
#[test]
fn hook_crt_exit_child_entry() {
    run_as_child_if_requested();
}
#[test]
fn hook_then_unhooked_child_entry() {
    run_as_child_if_requested();
}
#[test]
fn hook_host_atexit_before_child_entry() {
    run_as_child_if_requested();
}
#[test]
fn hook_host_atexit_after_child_entry() {
    run_as_child_if_requested();
}
#[test]
fn hook_with_evidence_child_entry() {
    run_as_child_if_requested();
}
#[test]
fn hook_with_evidence_crt_child_entry() {
    run_as_child_if_requested();
}
#[test]
fn hook_after_stop_child_entry() {
    run_as_child_if_requested();
}
#[test]
fn hook_then_launch_child_entry() {
    run_as_child_if_requested();
}
#[test]
fn hook_then_launch_flush_child_entry() {
    run_as_child_if_requested();
}
#[cfg(unix)]
#[test]
fn hook_host_exits_after_fault_child_entry() {
    run_as_child_if_requested();
}
#[cfg(unix)]
#[test]
fn hook_fork_child_exits_child_entry() {
    run_as_child_if_requested();
}

#[test]
fn a_crash_before_launch_is_reported_on_the_next_launch() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("before");
    let out = run_child("before_launch", &dir);
    assert!(!out.status.success(), "the child should die of the fault");

    let bundles = relaunch_and_collect(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(bundles.len(), 1, "exactly one report for the crash");
    let crash: serde_json::Value =
        serde_json::from_slice(&entry(&bundles[0], "crash.json").expect("crash.json")).unwrap();
    assert_eq!(crash["signal"]["name"], "SIGSEGV", "{crash}");
    assert!(
        crash["frames"].as_array().is_some_and(|f| !f.is_empty()),
        "the crash carries a stack"
    );
    // The release that crashed, not the one that recovered it.
    let all: Vec<u8> = ["request.json", "crash.json"]
        .iter()
        .filter_map(|n| entry(&bundles[0], n))
        .flatten()
        .collect();
    let text = String::from_utf8_lossy(&all);
    assert!(
        text.contains(VERSION) && text.contains(PACKAGE) && !text.contains("1.0.0-later"),
        "the report carries the early session's app identity"
    );
}

#[test]
fn a_crash_after_the_launch_that_adopted_the_early_start_is_one_report() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("after");
    let out = run_child("after_launch", &dir);
    assert!(!out.status.success(), "the child should die of the fault");

    let bundles = relaunch_and_collect(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        bundles.len(),
        1,
        "one crash is one report, not one per generation the process started"
    );
    let crash: serde_json::Value =
        serde_json::from_slice(&entry(&bundles[0], "crash.json").expect("crash.json")).unwrap();
    assert_eq!(crash["signal"]["name"], "SIGSEGV", "{crash}");
}

#[test]
fn an_early_start_that_is_dropped_at_a_clean_exit_reports_nothing() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("clean");
    let out = run_child("never_launched_clean", &dir);
    assert!(out.status.success(), "{:?}", out);
    let bundles = relaunch_and_collect(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(bundles.is_empty(), "a clean end is not an abnormal exit");
}

#[test]
fn an_early_start_that_is_never_disarmed_reads_as_one_abnormal_exit() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("unclean");
    let out = run_child("never_launched_unclean", &dir);
    assert!(out.status.success(), "{:?}", out);
    let bundles = relaunch_and_collect(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(bundles.len(), 1, "the session that was left behind");
}

#[test]
fn the_exit_hook_ends_an_early_start_at_a_clean_exit() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("hook-exit");
    let out = run_child("hook_exit", &dir);
    assert!(out.status.success(), "{:?}", out);
    let bundles = relaunch_and_collect(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(bundles.is_empty(), "the exit ended the session cleanly");
}

#[test]
fn the_exit_hook_ends_an_early_start_through_the_c_runtime_exit() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("hook-crt");
    let out = run_child("hook_crt_exit", &dir);
    assert!(out.status.success(), "{:?}", out);
    let bundles = relaunch_and_collect(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(bundles.is_empty());
}

/// The host's own exit handler stops the SDK, before or after our hook: either
/// order ends the session once and cleanly.
#[test]
fn the_exit_hook_is_safe_in_either_order_with_a_host_exit_handler() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for scenario in ["hook_host_atexit_before", "hook_host_atexit_after"] {
        let dir = tmp_dir(scenario);
        let out = run_child(scenario, &dir);
        assert!(out.status.success(), "{scenario}: {out:?}");
        let bundles = relaunch_and_collect(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(bundles.is_empty(), "{scenario}");
    }
}

#[test]
fn an_earlier_opt_in_does_not_carry_over_to_a_later_early_start() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("hook-reset");
    let out = run_child("hook_then_unhooked", &dir);
    assert!(out.status.success(), "{:?}", out);
    let bundles = relaunch_and_collect(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(bundles.len(), 1, "the unhooked start was left behind");
}

/// Recorded evidence of a fault keeps the exit a crash on every platform, through
/// both exit paths (on Windows `process::exit` and the CRT's `exit` differ).
#[test]
fn the_exit_hook_leaves_the_marker_when_a_fault_left_evidence() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for scenario in ["hook_with_evidence", "hook_with_evidence_crt"] {
        let dir = tmp_dir(scenario);
        let out = run_child(scenario, &dir);
        assert!(out.status.success(), "{scenario}: {out:?}");
        let marker_left = std::fs::read_dir(dir.join("capture").join("generations"))
            .map(|d| {
                d.flatten()
                    .any(|g| g.path().join("crash").join("alive.bgsmeta").exists())
            })
            .unwrap_or(false);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(marker_left, "{scenario}: the marker must survive");
    }
}

#[test]
fn the_exit_hook_is_harmless_after_the_host_disarmed() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("hook-stopped");
    let out = run_child("hook_after_stop", &dir);
    assert!(out.status.success(), "{:?}", out);
    let bundles = relaunch_and_collect(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(bundles.is_empty());
}

#[test]
fn the_exit_hook_leaves_a_launched_session_to_the_launch() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("hook-launch");
    let out = run_child("hook_then_launch", &dir);
    assert!(out.status.success(), "{:?}", out);
    let bundles = relaunch_and_collect(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        bundles.len(),
        1,
        "a launched SDK without flush_at_exit is an abnormal exit, as ever"
    );
}

#[test]
fn the_exit_hook_and_a_launch_with_its_own_exit_handling_end_it_once() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("hook-launch-flush");
    let out = run_child("hook_then_launch_flush", &dir);
    assert!(out.status.success(), "{:?}", out);
    let bundles = relaunch_and_collect(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(bundles.is_empty(), "one clean end, by the launch");
}

#[cfg(unix)]
#[test]
fn the_exit_hook_keeps_a_fault_a_crash_when_the_host_exits_after_it() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("hook-fault");
    let out = run_child("hook_host_exits_after_fault", &dir);
    assert!(out.status.success(), "the host handler exits 0: {:?}", out);
    let bundles = relaunch_and_collect(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(bundles.len(), 1, "the crash is reported, not a clean exit");
    let crash: serde_json::Value =
        serde_json::from_slice(&entry(&bundles[0], "crash.json").expect("crash.json")).unwrap();
    assert_eq!(crash["signal"]["name"], "SIGSEGV", "{crash}");
}

#[cfg(unix)]
#[test]
fn the_exit_hook_does_nothing_in_a_forked_child() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("hook-fork");
    let out = run_child("hook_fork_child_exits", &dir);
    assert!(!out.status.success(), "the parent dies of the fault");
    assert_ne!(out.status.code(), Some(42), "the fork or the child failed");
    let bundles = relaunch_and_collect(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        bundles.len(),
        1,
        "the child's exit did not end the parent's session"
    );
    let crash: serde_json::Value =
        serde_json::from_slice(&entry(&bundles[0], "crash.json").expect("crash.json")).unwrap();
    assert_eq!(crash["signal"]["name"], "SIGSEGV", "{crash}");
}

#[test]
fn starting_early_is_idempotent_and_the_guard_disarms_it() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("idem");
    let first = Bugsee::start_early(&options(&dir)).expect("first");
    let second = Bugsee::start_early(&options(&dir)).expect("second is a no-op");
    let sessions = || {
        std::fs::read_dir(dir.join("capture").join("generations"))
            .map(|d| d.count())
            .unwrap_or(0)
    };
    assert_eq!(sessions(), 1, "only the first call starts a session");
    drop(second);
    assert_eq!(sessions(), 1, "a no-op guard disarms nothing");
    Bugsee::stop_early();
    Bugsee::stop_early();
    drop(first);
    // Disarmed cleanly: no live marker left for the next launch to report.
    assert!(relaunch_and_collect(&dir).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn launch_takes_the_early_start_over_and_a_late_guard_drop_is_harmless() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("adopt");
    let early = Bugsee::start_early(&options(&dir)).expect("early");
    let launched = Bugsee::launch_with(options(&dir)).expect("launch");
    assert!(Bugsee::is_active());
    // Dropping the early guard after the launch must leave the launched SDK be.
    drop(early);
    assert!(Bugsee::is_active());
    // Starting early again while launched is a no-op.
    drop(Bugsee::start_early(&options(&dir)).expect("no-op"));
    assert_eq!(
        std::fs::read_dir(dir.join("capture").join("generations"))
            .unwrap()
            .count(),
        1,
        "the launch continued the early session"
    );
    drop(launched);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stop_also_ends_an_early_start() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("stop");
    let early = Bugsee::start_early(&options(&dir)).expect("early");
    Bugsee::stop();
    drop(early);
    assert!(relaunch_and_collect(&dir).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_early_start_without_a_usable_data_directory_is_an_error() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("nodir");
    let file = dir.join("a-file");
    std::fs::write(&file, b"x").unwrap();
    // A path under a regular file can never be created.
    let result = Bugsee::start_early(&options(&file.join("sub")));
    assert!(result.is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_launch_with_a_different_data_directory_ends_the_early_session() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let a = tmp_dir("a");
    let b = tmp_dir("b");
    let early = Bugsee::start_early(&options(&a)).expect("early");
    let launched = Bugsee::launch_with(options(&b)).expect("launch");
    drop(early);
    drop(launched);
    // The early session ended cleanly: nothing left to report from `a`.
    assert!(relaunch_and_collect(&a).is_empty());
    let _ = std::fs::remove_dir_all(&a);
    let _ = std::fs::remove_dir_all(&b);
}

/// A forked child does not inherit the early start, and leaves the parent's
/// session alone: ending the early start in the child must not end the parent's.
#[cfg(unix)]
#[test]
fn a_forked_child_lets_go_of_the_parents_early_start() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("fork");
    let early = Bugsee::start_early(&options(&dir)).expect("early");
    let marker = || {
        std::fs::read_dir(dir.join("capture").join("generations"))
            .unwrap()
            .flatten()
            .map(|g| g.path().join("crash").join("alive.bgsmeta"))
            .filter(|m| m.exists())
            .count()
    };
    assert_eq!(marker(), 1);
    // SAFETY: the child only calls the SDK, then `_exit`s.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        Bugsee::stop_early();
        unsafe { libc::_exit(0) };
    }
    let mut status = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    assert_eq!(marker(), 1, "the child did not end the parent's session");
    drop(early);
    assert_eq!(marker(), 0, "the parent's guard ends it");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_crash_after_launching_into_another_directory_is_reported_from_there() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("other");
    let out = run_child("after_launch_other_dir", &dir);
    let leftovers = std::fs::read_dir(dir.join("capture").join("generations"))
        .map(|d| d.count())
        .unwrap_or(0);
    assert_eq!(leftovers, 0, "the early directory keeps no generation");
    assert!(!out.status.success(), "the child should die of the fault");
    let bundles = relaunch_and_collect(&dir.join("other"));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(bundles.len(), 1, "the launch's own handlers recorded it");
    let crash: serde_json::Value =
        serde_json::from_slice(&entry(&bundles[0], "crash.json").expect("crash.json")).unwrap();
    assert_eq!(
        crash["signal"]["name"], "SIGSEGV",
        "native evidence: {crash}"
    );
}

#[test]
fn an_old_guard_does_not_end_a_later_early_start() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("oldguard");
    let first = Bugsee::start_early(&options(&dir)).expect("first");
    let launched = Bugsee::launch_with(options(&dir)).expect("launch");
    drop(launched);
    let second = Bugsee::start_early(&options(&dir)).expect("second");
    drop(first);
    let live = std::fs::read_dir(dir.join("capture").join("generations"))
        .unwrap()
        .flatten()
        .filter(|g| g.path().join("crash").join("alive.bgsmeta").exists())
        .count();
    assert_eq!(live, 1, "the second start is still armed");
    drop(second);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "panic")]
#[test]
fn an_uncaught_panic_before_launch_is_reported_as_the_cause() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("panic");
    let out = run_child("panic_before_launch", &dir);
    assert!(!out.status.success());
    let bundles = relaunch_and_collect(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(bundles.len(), 1, "one report");
    let crash = String::from_utf8_lossy(&entry(&bundles[0], "crash.json").unwrap()).into_owned();
    assert!(
        crash.contains("early boom"),
        "the panic is the cause: {crash}"
    );
}

/// The same options with a relative data directory still mean the same
/// directory after the process changed its working directory.
#[test]
fn a_chdir_between_the_early_start_and_the_launch_keeps_the_adoption() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let base = tmp_dir("chdir");
    let sub = base.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let previous = std::env::current_dir().unwrap();
    std::env::set_current_dir(&base).unwrap();
    let opts = options(Path::new("rel-data"));
    let early = Bugsee::start_early(&opts).expect("early");
    std::env::set_current_dir(&sub).unwrap();
    let launched = Bugsee::launch_with(opts).expect("launch");
    std::env::set_current_dir(&previous).unwrap();
    let generations = std::fs::read_dir(base.join("rel-data").join("capture").join("generations"))
        .unwrap()
        .count();
    assert_eq!(
        generations, 1,
        "the early session was adopted, not replaced"
    );
    assert!(
        !sub.join("rel-data").exists(),
        "nothing was created under the new working directory"
    );
    drop(early);
    drop(launched);
    let _ = std::fs::remove_dir_all(&base);
}

/// Whether the calling thread has an alternate signal stack.
#[cfg(all(unix, feature = "panic"))]
fn has_alt_stack() -> bool {
    let mut old: libc::stack_t = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::sigaltstack(std::ptr::null(), &mut old) }, 0);
    old.ss_flags & libc::SS_DISABLE == 0
}

// `spawn_guarded` is part of the `panic` feature.
#[cfg(all(unix, feature = "panic"))]
#[test]
fn a_thread_started_in_the_early_window_is_prepared_for_stack_overflow() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("prepared");
    assert!(!bugsee::core::thread::has_prepare_hook());
    let early = Bugsee::start_early(&options(&dir)).expect("early");
    assert!(bugsee::core::thread::has_prepare_hook());
    static PREPARED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    bugsee::spawn_guarded("early-window", || {
        PREPARED.store(has_alt_stack(), std::sync::atomic::Ordering::SeqCst)
    })
    .expect("spawn")
    .join()
    .expect("join");
    let prepared = PREPARED.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        prepared,
        "an SDK thread started while armed has an alternate stack"
    );
    drop(early);
    assert!(
        !bugsee::core::thread::has_prepare_hook(),
        "disarming leaves no hook"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stop_and_disarm_leave_no_prepare_hook() {
    let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmp_dir("hook-stop");
    // stop() ends an early start and its hook.
    let early = Bugsee::start_early(&options(&dir)).expect("early");
    assert!(bugsee::core::thread::has_prepare_hook());
    Bugsee::stop();
    assert!(!bugsee::core::thread::has_prepare_hook());
    drop(early);
    // After a launch, stop() clears what the launch set.
    let guard = Bugsee::launch_with(options(&dir)).expect("launch");
    assert!(bugsee::core::thread::has_prepare_hook());
    Bugsee::stop();
    assert!(!bugsee::core::thread::has_prepare_hook());
    drop(guard);
    // A launch that adopted an early start keeps the hook, and stop clears it.
    let early = Bugsee::start_early(&options(&dir)).expect("early");
    let guard = Bugsee::launch_with(options(&dir)).expect("launch");
    assert!(bugsee::core::thread::has_prepare_hook());
    drop(early);
    assert!(
        bugsee::core::thread::has_prepare_hook(),
        "launch owns it now"
    );
    Bugsee::stop();
    assert!(!bugsee::core::thread::has_prepare_hook());
    drop(guard);
    // Signals NONE: nothing armed, no hook.
    let early =
        Bugsee::start_early(&options(&dir).crash_signals(CrashSignals::NONE)).expect("early");
    assert!(!bugsee::core::thread::has_prepare_hook());
    drop(early);
    let _ = std::fs::remove_dir_all(&dir);
}
