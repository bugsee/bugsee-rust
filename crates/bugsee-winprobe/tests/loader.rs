//! Loading and unloading under an interpreter host, and what waits for the
//! loader lock, which `DllMain` runs under.

#![cfg(all(windows, target_env = "msvc"))]

mod common;

use common::*;
use std::ffi::c_void;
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
        // CI's 64-bit runners have one; there, a skip would lose the probe.
        assert!(
            std::env::var_os("CI").is_none() || cfg!(target_pointer_width = "32"),
            "no python on PATH"
        );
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
const HOLD: Duration = Duration::from_secs(5);

#[link(name = "ntdll")]
unsafe extern "system" {
    fn LdrLockLoaderLock(flags: u32, disposition: *mut u32, cookie: *mut usize) -> i32;
    fn LdrUnlockLoaderLock(flags: u32, cookie: usize) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *const c_void;
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

/// The exports of the probe DLL, loaded as a host loads it (not the copy of the
/// code linked into this executable).
struct Dll {
    start_early: unsafe extern "C" fn(*const u16) -> i32,
    pin: extern "C" fn() -> i32,
    stop: extern "C" fn(),
}

impl Dll {
    fn load() -> Dll {
        let path = wide(&probe_dll());
        // SAFETY: a NUL-terminated path, NUL-terminated names, and the types the
        // exports are declared with.
        unsafe {
            let module = LoadLibraryW(path.as_ptr());
            assert!(!module.is_null(), "LoadLibrary");
            let export = |name: &std::ffi::CStr| {
                let address = GetProcAddress(module, name.as_ptr().cast());
                assert!(!address.is_null(), "no export {name:?}");
                address
            };
            Dll {
                start_early: std::mem::transmute::<
                    *const c_void,
                    unsafe extern "C" fn(*const u16) -> i32,
                >(export(c"wp_start_early")),
                pin: std::mem::transmute::<*const c_void, extern "C" fn() -> i32>(export(
                    c"wp_pin",
                )),
                stop: std::mem::transmute::<*const c_void, extern "C" fn()>(export(c"wp_stop")),
            }
        }
    }
}

/// Times an early start. With `hold`, another thread holds the loader lock for
/// `HOLD` meanwhile. That is the lock a `DllMain` runs under, not all of what a
/// real one does: no load is in progress here.
fn timed_early_start(data: &Path, hold: bool) {
    // Loaded before the lock is taken: loading needs it.
    let dll = Dll::load();
    let (held, is_held) = std::sync::mpsc::channel();
    let holder = hold.then(|| {
        std::thread::spawn(move || {
            let mut cookie = 0;
            // SAFETY: released below, on the same thread.
            let status = unsafe { LdrLockLoaderLock(0, std::ptr::null_mut(), &mut cookie) };
            assert!(status >= 0);
            held.send(()).unwrap();
            std::thread::sleep(HOLD);
            let released = Instant::now();
            // SAFETY: the cookie of the lock taken above.
            unsafe { LdrUnlockLoaderLock(0, cookie) };
            released
        })
    });
    if hold {
        is_held.recv().unwrap();
    }
    let data = wide(data);
    let started = Instant::now();
    // SAFETY: NUL-terminated.
    let ok = unsafe { (dll.start_early)(data.as_ptr()) };
    let done = Instant::now();
    println!("early_start_ms={}", (done - started).as_millis());
    assert_eq!(ok, 1);
    if let Some(holder) = holder {
        // Pinning goes through the loader: does it wait?
        assert_ne!((dll.pin)(), 0);
        let pinned = Instant::now();
        // The control that the lock is really held: a new thread cannot start
        // under it.
        let started_a_thread = std::thread::spawn(Instant::now).join().unwrap();
        let released = holder.join().unwrap();
        println!("early_start_waited={}", done >= released);
        println!("pin_waited={}", pinned >= released);
        println!("new_thread_waited={}", started_a_thread >= released);
    }
    (dll.stop)();
}

#[test]
fn an_early_start_does_not_wait_for_the_loader_lock() {
    if let Ok(mode) = std::env::var(CHILD) {
        let data = Scratch::new("loader-lock");
        timed_early_start(&data.0, mode == "held");
        return;
    }
    let time = |mode: &str| -> (u128, String) {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "an_early_start_does_not_wait_for_the_loader_lock",
                "--nocapture",
            ])
            .env(CHILD, mode);
        let outcome = run(command);
        assert_eq!(outcome.code, Some(0), "{}", outcome.out);
        let ms = outcome
            .out
            .split_whitespace()
            .find_map(|word| word.split_once("early_start_ms=")?.1.parse().ok())
            .unwrap_or_else(|| panic!("no time in {}", outcome.out));
        (ms, outcome.out)
    };
    // The control: on its own it takes far less than the lock is held for.
    let (free, _) = time("free");
    assert!(free < HOLD.as_millis(), "slow without the lock: {free} ms");
    let (held, out) = time("held");
    println!("early start: {free} ms; with the loader lock held for {HOLD:?}: {held} ms");
    println!("{out}");
    assert!(out.contains("early_start_waited=false"), "{out}");
    assert!(out.contains("pin_waited=false"), "{out}");
    assert!(out.contains("new_thread_waited=true"), "{out}");
}
