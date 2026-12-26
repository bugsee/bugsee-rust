//
//  reassert_windows.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! A host that replaces the unhandled-exception filter after launch, through the
//! facade: the SDK puts its filter back at the end of launch and on the worker's
//! housekeeping tick, `auto_reassert_crash_handlers(false)` turns that off, the
//! manual `Bugsee::reassert_crash_handlers` still works, and a stop leaves the
//! host's filter where the host put it.
//!
//! Each case runs in a child process that re-enters `child_entry`.

#![cfg(all(windows, feature = "native"))]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bugsee::core::transport::{Transport, TransportError};
use bugsee::{Bugsee, CrashSignals, HandlerCheck, LaunchOptions};

const KIND_ENV: &str = "BUGSEE_REASSERT_WIN_KIND";
const DIR_ENV: &str = "BUGSEE_REASSERT_WIN_DIR";
const ACCESS_VIOLATION: u32 = 0xC000_0005;

static SERIAL: Mutex<()> = Mutex::new(());

/// An unreachable backend: nothing is delivered, everything stays queued.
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

#[link(name = "kernel32")]
unsafe extern "system" {
    fn RaiseException(code: u32, flags: u32, nargs: u32, args: *const usize);
    fn SetUnhandledExceptionFilter(filter: usize) -> usize;
}

type Filter = unsafe extern "system" fn(*const std::ffi::c_void) -> i32;

static HOST_RAN: AtomicUsize = AtomicUsize::new(0);

/// A filter that replaces the SDK's and handles the event itself.
unsafe extern "system" fn host_swallow(_: *const std::ffi::c_void) -> i32 {
    HOST_RAN.fetch_add(1, Ordering::SeqCst);
    1 // EXCEPTION_EXECUTE_HANDLER
}

fn set_filter(f: Filter) -> usize {
    // SAFETY: registers a filter with the documented signature.
    unsafe { SetUnhandledExceptionFilter(f as usize) }
}

fn current_filter() -> usize {
    // SAFETY: reads by swapping in nothing, and puts the value back.
    unsafe {
        let cur = SetUnhandledExceptionFilter(0);
        SetUnhandledExceptionFilter(cur);
        cur
    }
}

fn host_is_on_top() -> bool {
    current_filter() == host_swallow as *const () as usize
}

/// Wait (bounded) until the SDK's filter is back on top of the host's.
fn wait_for_sdk_filter(limit: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < limit {
        if !host_is_on_top() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

fn fault() {
    // SAFETY: raises an access violation that nobody handles.
    unsafe { RaiseException(ACCESS_VIOLATION, 0, 0, std::ptr::null()) };
}

fn options(dir: &Path) -> LaunchOptions {
    LaunchOptions::new("APP_TOKEN")
        .data_dir(dir.join("data"))
        .with_transport(Arc::new(Unreachable))
}

/// Not a test by itself: the body of the child. A plain run does nothing.
#[test]
fn child_entry() {
    let Ok(kind) = std::env::var(KIND_ENV) else {
        return;
    };
    let dir = PathBuf::from(std::env::var(DIR_ENV).unwrap());
    match kind.as_str() {
        // The housekeeping tick puts the SDK back in front, and the fault is
        // reported; the host's filter still runs and decides the outcome.
        "tick" => {
            let _guard = Bugsee::launch_with(options(&dir)).expect("launch");
            set_filter(host_swallow);
            if !wait_for_sdk_filter(Duration::from_secs(15)) {
                println!("NO_TICK");
                std::process::exit(3);
            }
            fault();
            std::process::exit(0);
        }
        // Turned off: the host's filter stays on top however long we wait, the
        // fault is not reported ...
        "opt_out" => {
            let _guard = Bugsee::launch_with(options(&dir).auto_reassert_crash_handlers(false))
                .expect("launch");
            set_filter(host_swallow);
            std::thread::sleep(Duration::from_secs(5));
            println!("TOP host={}", host_is_on_top());
            fault();
            std::process::exit(0);
        }
        // ... but the manual call still puts the SDK back.
        "opt_out_manual" => {
            let _guard = Bugsee::launch_with(options(&dir).auto_reassert_crash_handlers(false))
                .expect("launch");
            set_filter(host_swallow);
            println!("CHECK {:?}", Bugsee::reassert_crash_handlers());
            println!("TOP host={}", host_is_on_top());
            fault();
            std::process::exit(0);
        }
        // A stop leaves the host's filter alone: both when the SDK had put itself
        // back on top (the displaced filter is restored) and when it had not.
        "stop_after_tick" => {
            let _guard = Bugsee::launch_with(options(&dir)).expect("launch");
            set_filter(host_swallow);
            let back = wait_for_sdk_filter(Duration::from_secs(15));
            Bugsee::stop();
            println!("STOP back={back} host_on_top={}", host_is_on_top());
            println!("AFTER {:?}", Bugsee::reassert_crash_handlers());
            std::process::exit(0);
        }
        "stop_without_tick" => {
            let _guard = Bugsee::launch_with(options(&dir).auto_reassert_crash_handlers(false))
                .expect("launch");
            set_filter(host_swallow);
            Bugsee::stop();
            println!("STOP host_on_top={}", host_is_on_top());
            std::process::exit(0);
        }
        // No crash kind selected: nothing is installed, so nothing is checked or
        // taken.
        "none_selected" => {
            set_filter(host_swallow);
            let _guard = Bugsee::launch_with(options(&dir).crash_signals(CrashSignals::NONE))
                .expect("launch");
            std::thread::sleep(Duration::from_secs(3));
            println!("CHECK {:?}", Bugsee::reassert_crash_handlers());
            println!("TOP host={}", host_is_on_top());
            std::process::exit(0);
        }
        // Not launched: nothing to check.
        "before_launch" => {
            println!("CHECK {:?}", Bugsee::reassert_crash_handlers());
            std::process::exit(0);
        }
        // Leaves a crashed session behind for `launch_end`.
        "crash_for_recovery" => {
            let _guard = Bugsee::launch_with(options(&dir)).expect("launch");
            fault();
            std::process::exit(0);
        }
        // A host that replaces the filter while the launch recovers the earlier
        // crash: the check at the end of launch puts the SDK back, with no wait
        // for a tick.
        "launch_end" => {
            let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let flag = ran.clone();
            // A generous budget: the recovery pass has to run before launch returns.
            let launched = Bugsee::launch_with(
                options(&dir)
                    .launch_recovery_budget(Duration::from_secs(60))
                    .before_send(move |_| {
                        flag.store(true, Ordering::SeqCst);
                        set_filter(host_swallow);
                        true
                    }),
            )
            .expect("launch");
            println!(
                "LAUNCH recovered={} host_on_top={}",
                ran.load(Ordering::SeqCst),
                host_is_on_top()
            );
            drop(launched);
            std::process::exit(0);
        }
        other => panic!("unknown kind {other}"),
    }
}

fn find_file(dir: &Path, name: &str) -> Option<PathBuf> {
    for e in std::fs::read_dir(dir).ok()?.flatten() {
        let p = e.path();
        if p.file_name().is_some_and(|n| n == name) {
            return Some(p);
        }
        if p.is_dir() {
            if let Some(found) = find_file(&p, name) {
                return Some(found);
            }
        }
    }
    None
}

struct Run {
    code: Option<u32>,
    stdout: String,
    stderr: String,
    marker: String,
}

fn run_child_in(kind: &str, dir: &Path) -> Run {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["child_entry", "--exact", "--nocapture", "--test-threads=1"])
        .env(KIND_ENV, kind)
        .env(DIR_ENV, dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let t_out = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = std::io::Read::read_to_string(&mut out, &mut s);
        s
    });
    let t_err = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = std::io::Read::read_to_string(&mut err, &mut s);
        s
    });
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if start.elapsed() > Duration::from_secs(90) {
            let _ = child.kill();
            panic!("[{kind}] child did not end");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    Run {
        code: status.code().map(|c| c as u32),
        stdout: t_out.join().unwrap_or_default(),
        stderr: t_err.join().unwrap_or_default(),
        marker: find_file(&dir.join("data"), "crash_info.bgsfile")
            .and_then(|p| std::fs::read_to_string(p).ok())
            .unwrap_or_default(),
    }
}

fn fresh_dir(kind: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "bugsee-reassert-win-{kind}-{}",
        bugsee::core::util::random_hex(6)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_child(kind: &str) -> Run {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = fresh_dir(kind);
    let run = run_child_in(kind, &dir);
    let _ = std::fs::remove_dir_all(&dir);
    run
}

#[test]
fn the_tick_puts_the_sdk_back_and_the_fault_is_reported() {
    let r = run_child("tick");
    assert_eq!(r.code, Some(ACCESS_VIOLATION), "{} {}", r.stdout, r.stderr);
    assert!(
        r.marker.contains("signal=11"),
        "the fault after a replacement was not reported: {:?} {}",
        r.marker,
        r.stderr
    );
    assert!(
        r.stderr
            .contains("another component replaced the unhandled-exception filter"),
        "the replacement was not noted: {}",
        r.stderr
    );
}

#[test]
fn opting_out_leaves_the_replacement_alone_until_the_manual_call() {
    let r = run_child("opt_out");
    assert!(
        r.stdout.contains("TOP host=true"),
        "{} {}",
        r.stdout,
        r.stderr
    );
    assert!(
        r.marker.is_empty(),
        "reported although the SDK was not in the chain: {:?}",
        r.marker
    );

    let r = run_child("opt_out_manual");
    assert!(
        r.stdout.contains("CHECK Checked { replaced: 1 }"),
        "{} {}",
        r.stdout,
        r.stderr
    );
    assert!(r.stdout.contains("TOP host=false"), "{}", r.stdout);
    assert!(
        r.marker.contains("signal=11"),
        "not reported: {:?}",
        r.marker
    );
}

#[test]
fn a_stop_leaves_the_hosts_filter_in_place() {
    let r = run_child("stop_after_tick");
    assert!(
        r.stdout.contains("STOP back=true host_on_top=true"),
        "{} {}",
        r.stdout,
        r.stderr
    );
    assert!(r.stdout.contains("AFTER NotInstalled"), "{}", r.stdout);

    let r = run_child("stop_without_tick");
    assert!(
        r.stdout.contains("STOP host_on_top=true"),
        "{} {}",
        r.stdout,
        r.stderr
    );
}

#[test]
fn nothing_is_checked_or_taken_when_no_crash_kind_is_selected() {
    let r = run_child("none_selected");
    assert!(
        r.stdout.contains("CHECK NotInstalled") && r.stdout.contains("TOP host=true"),
        "{} {}",
        r.stdout,
        r.stderr
    );
    let r = run_child("before_launch");
    assert!(r.stdout.contains("CHECK NotInstalled"), "{}", r.stdout);
    // The type is public and matchable by hosts.
    let _ = HandlerCheck::Unsupported;
}

#[test]
fn launch_checks_once_more_when_it_ends() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = fresh_dir("launch_end");
    let first = run_child_in("crash_for_recovery", &dir);
    assert!(first.marker.contains("signal=11"), "{:?}", first.marker);
    let r = run_child_in("launch_end", &dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        r.stdout.contains("LAUNCH recovered=true host_on_top=false"),
        "{} {}",
        r.stdout,
        r.stderr
    );
}
