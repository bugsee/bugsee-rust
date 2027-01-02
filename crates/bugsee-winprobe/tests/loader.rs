//! Loading and unloading under an interpreter host, and what needs the loader
//! lock (and so must not be called from `DllMain`).

#![cfg(all(windows, target_env = "msvc"))]

mod common;

use common::*;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

/// A `python` of this test's pointer width, if the machine has one.
fn python() -> Option<&'static str> {
    let mut command = Command::new("python");
    command.args(["-I", "-c", "import struct; print(struct.calcsize('P'))"]);
    let ran = std::panic::catch_unwind(|| run(command)).ok()?;
    (ran.code == Some(0) && ran.out.trim() == size_of::<usize>().to_string()).then_some("python")
}

fn python_case(python: &str, case: &str) -> (Outcome, bool) {
    let data = Scratch::new(case);
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/py/host.py");
    let mut command = Command::new(python);
    command
        .arg("-I")
        .arg(script)
        .arg(probe_dll())
        .arg(&data.0)
        .arg(case);
    let outcome = run(command);
    let marker = crash_marker(&data.0);
    println!("python {case}: exit {:x?}, marker {marker}", outcome.code);
    (outcome, marker)
}

#[test]
fn an_interpreter_loads_and_unloads_the_library() {
    let Some(python) = python() else {
        println!("NOT RUN: no python of this width on PATH");
        return;
    };
    let (cycles, _) = python_case(python, "cycles");
    assert_eq!(cycles.code, Some(0), "{}", cycles.out);
    assert!(cycles.out.contains("cycles done"), "{}", cycles.out);

    let (exit, marker) = python_case(python, "free_and_exit");
    assert_eq!(exit.code, Some(0), "{}", exit.out);
    assert!(!marker, "{}", exit.out);

    // The interpreter catches the fault itself; the SDK stays out of it.
    let (caught, marker) = python_case(python, "handled_fault");
    assert_eq!(caught.code, Some(0), "{}", caught.out);
    assert!(caught.out.contains("caught"), "{}", caught.out);
    assert!(!marker, "{}", caught.out);

    // The interpreter shares the C runtime with the library.
    let (abort, marker) = python_case(python, "abort");
    assert_eq!(abort.code, Some(STATUS_FAIL_FAST), "{}", abort.out);
    assert!(marker, "{}", abort.out);
}

const CHILD: &str = "BUGSEE_WINPROBE_LOADER";
const HOLD: Duration = Duration::from_secs(3);

#[link(name = "ntdll")]
unsafe extern "system" {
    fn LdrLockLoaderLock(flags: u32, disposition: *mut u32, cookie: *mut usize) -> i32;
    fn LdrUnlockLoaderLock(flags: u32, cookie: usize) -> i32;
}

/// Holds the loader lock for `HOLD` on another thread, as a slow `DllMain`
/// would, and times an early start made meanwhile.
fn early_start_under_a_held_loader_lock(data: &Path) {
    let (held, is_held) = std::sync::mpsc::channel();
    let holder = std::thread::spawn(move || {
        let mut cookie = 0;
        // SAFETY: released below, on the same thread.
        let status = unsafe { LdrLockLoaderLock(0, std::ptr::null_mut(), &mut cookie) };
        assert!(status >= 0);
        held.send(()).unwrap();
        std::thread::sleep(HOLD);
        // SAFETY: the cookie of the lock taken above.
        unsafe { LdrUnlockLoaderLock(0, cookie) };
    });
    is_held.recv().unwrap();
    let wide: Vec<u16> = data.as_os_str().encode_wide().chain(Some(0)).collect();
    let started = Instant::now();
    // SAFETY: NUL-terminated.
    let ok = unsafe { bugsee_winprobe::wp_start_early(wide.as_ptr()) };
    println!("early_start_ms={}", started.elapsed().as_millis());
    assert_eq!(ok, 1);
    holder.join().unwrap();
    bugsee_winprobe::wp_stop();
}

#[test]
fn an_early_start_waits_for_the_loader_lock() {
    if let Ok(dir) = std::env::var(CHILD) {
        early_start_under_a_held_loader_lock(Path::new(&dir));
        return;
    }
    let data = Scratch::new("loader-lock");
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "an_early_start_waits_for_the_loader_lock",
            "--nocapture",
        ])
        .env(CHILD, &data.0);
    let outcome = run(command);
    assert_eq!(outcome.code, Some(0), "{}", outcome.out);
    let ms: u128 = outcome
        .out
        .split_whitespace()
        .find_map(|word| word.split_once("early_start_ms=")?.1.parse().ok())
        .unwrap_or_else(|| panic!("no time in {}", outcome.out));
    println!("early start under a loader lock held for {HOLD:?}: {ms} ms");
    assert!(ms >= HOLD.as_millis() - 100, "did not wait: {ms} ms");
}
