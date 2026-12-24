//
//  crash_late_library.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! A library loaded AFTER the crash handler is installed (a plugin, an extension
//! module of an interpreter, a delay-loaded DLL) must show up in the module list
//! the report is joined with, so a crash inside it resolves to that library; and
//! one that has been unloaded must not.
//!
//! Each case runs in a child process that re-enters the same test function: it
//! installs the handler, loads `tests/fixtures/late_lib.rs` (compiled here with
//! `rustc`), and crashes inside it or after unloading it. The parent then reads
//! `crash_info.bgsfile` and `crash_modules.bgsfile` the way recovery does and
//! resolves the frames.
//!
//! How the table learns of the load differs by platform (see `modules.rs`):
//! dyld and `LdrRegisterDllNotification` tell it at once; on Linux and Android a
//! poller notices within a fraction of a second, and `refresh_modules` makes it
//! immediate. There is one case per way.

#![cfg(any(unix, windows))]

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const KIND_ENV: &str = "BUGSEE_LATE_KIND";
const DIR_ENV: &str = "BUGSEE_LATE_DIR";
const LIB_ENV: &str = "BUGSEE_LATE_LIB";

#[cfg(unix)]
mod loader {
    use std::ffi::{c_void, CString};

    pub fn load(path: &str) -> *mut c_void {
        let c = CString::new(path).unwrap();
        // SAFETY: NUL-terminated path.
        unsafe { libc::dlopen(c.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) }
    }
    pub fn symbol(handle: *mut c_void, name: &str) -> *mut c_void {
        let c = CString::new(name).unwrap();
        // SAFETY: `handle` came from `load`; NUL-terminated name.
        unsafe { libc::dlsym(handle, c.as_ptr()) }
    }
    pub fn unload(handle: *mut c_void) -> bool {
        // SAFETY: `handle` came from `load`.
        unsafe { libc::dlclose(handle) == 0 }
    }
}

#[cfg(windows)]
mod loader {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(name: *const u16) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
        fn FreeLibrary(module: *mut c_void) -> i32;
    }

    pub fn load(path: &str) -> *mut c_void {
        let wide: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
        // SAFETY: NUL-terminated path.
        unsafe { LoadLibraryW(wide.as_ptr()) }
    }
    pub fn symbol(handle: *mut c_void, name: &str) -> *mut c_void {
        let c = format!("{name}\0");
        // SAFETY: `handle` came from `load`; NUL-terminated name.
        unsafe { GetProcAddress(handle, c.as_ptr()) }
    }
    pub fn unload(handle: *mut c_void) -> bool {
        // SAFETY: `handle` came from `load`.
        unsafe { FreeLibrary(handle) != 0 }
    }
}

/// The file name the fixture library is built under (and reported by).
fn lib_file_name() -> String {
    lib_name("bugsee_late_fixture")
}

/// The file name of the initialiser fixture library.
fn ctor_file_name() -> String {
    lib_name("bugsee_late_ctor_fixture")
}

fn lib_name(stem: &str) -> String {
    if cfg!(windows) {
        format!("{stem}.dll")
    } else if cfg!(target_vendor = "apple") {
        format!("lib{stem}.dylib")
    } else {
        format!("lib{stem}.so")
    }
}

fn tracked_has(name: impl AsRef<str>) -> bool {
    bugsee_native::tracked_modules_for_test()
        .iter()
        .any(|m| m.3 == name.as_ref())
}

/// Wait, up to `limit`, for `ready` to hold; whether it did.
fn within(limit: Duration, mut ready: impl FnMut() -> bool) -> bool {
    let started = Instant::now();
    loop {
        if ready() {
            return true;
        }
        if started.elapsed() > limit {
            return false;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn call(handle: *mut c_void, name: &str) {
    let p = loader::symbol(handle, name);
    assert!(!p.is_null(), "the fixture has no export {name}");
    // SAFETY: every export of the fixture is `extern "C" fn()`.
    let f: extern "C" fn() = unsafe { std::mem::transmute(p) };
    f();
}

/// The child half: runs only when re-invoked with the kind in the environment.
fn run_as_child_if_requested() {
    let Ok(kind) = std::env::var(KIND_ENV) else {
        return;
    };
    let dir = PathBuf::from(std::env::var(DIR_ENV).expect("dir"));
    let lib = std::env::var(LIB_ENV).expect("lib");
    let marker = dir.join("crash_info.bgsfile");
    let first = bugsee_native::install(marker.clone()).expect("install handler");
    // A re-launch installs the new handler before the old one is dropped. On
    // Windows the second install is refused (one set of hooks per process) and the
    // facade keeps the first, which is the other way the count must stay right.
    let _handler = if kind == "relaunched" {
        match bugsee_native::install(marker) {
            Ok(second) => {
                drop(first);
                second
            }
            Err(e) if cfg!(windows) => {
                eprintln!("second install refused as expected on Windows: {e}");
                first
            }
            Err(e) => panic!("install the second handler: {e}"),
        }
    } else if kind == "reinstalled" {
        // Stopped, then a library loaded while nothing is installed, then a new
        // install: the list must be read again, not stay empty.
        drop(first);
        let handle = loader::load(&lib);
        assert!(!handle.is_null(), "loading {lib} failed");
        let second = bugsee_native::install(marker).expect("install again");
        call(handle, "bugsee_late_crash");
        drop(second);
        unreachable!("the library crashes");
    } else {
        first
    };

    // A crash while the loader is still running the library's own initialiser.
    if kind == "constructor" {
        let _ = loader::load(&lib);
        panic!("the library should have crashed as it loaded");
    }

    // The library is not loaded yet, so it cannot be in the list.
    assert!(!tracked_has(lib_file_name()), "not loaded yet");

    let handle = loader::load(&lib);
    assert!(!handle.is_null(), "loading {lib} failed");

    match kind.as_str() {
        // The loader tells the SDK: no refresh, no waiting.
        "notified" => {
            assert!(tracked_has(lib_file_name()), "load notice not seen");
            call(handle, "bugsee_late_crash");
        }
        // The host says so, right after its own load.
        "refreshed" => {
            bugsee_native::refresh_modules();
            assert!(tracked_has(lib_file_name()));
            call(handle, "bugsee_late_crash");
        }
        // Nothing but the poller: it must notice on its own.
        "polled" => {
            assert!(
                within(Duration::from_secs(20), || tracked_has(lib_file_name())),
                "the poller did not notice the load"
            );
            call(handle, "bugsee_late_crash");
        }
        // Loaded, seen, unloaded, forgotten; then a crash in the host's own code.
        "unloaded" => {
            bugsee_native::refresh_modules();
            let anchor: extern "C" fn() -> usize =
                unsafe { std::mem::transmute(loader::symbol(handle, "bugsee_late_anchor")) };
            let inside = anchor();
            let seen = bugsee_native::tracked_modules_for_test()
                .into_iter()
                .find(|m| m.3 == lib_file_name())
                .expect("loaded library is tracked");
            assert!(
                (seen.0..seen.0 + seen.1).contains(&inside),
                "the recorded range holds the library's code"
            );
            assert!(loader::unload(handle), "unload failed");
            bugsee_native::refresh_modules();
            // Apple and Windows say so at once; Linux/Android on the next look.
            assert!(
                within(Duration::from_secs(20), || !tracked_has(lib_file_name())),
                "the unloaded library is still listed"
            );
            let p = std::hint::black_box(std::ptr::null_mut::<u8>());
            // SAFETY: deliberately not: this is the crash.
            unsafe { std::ptr::write_volatile(p, 1) };
        }
        // A re-launch: the second handler is installed before the first is dropped,
        // as the facade does. The first one's drop must not switch tracking off.
        // (No refresh: on Linux the poller started by the second install must
        // still be running after the first handler's drop.)
        "relaunched" => {
            assert!(
                within(Duration::from_secs(20), || tracked_has(lib_file_name())),
                "the load was not noticed after the first handler was dropped"
            );
            call(handle, "bugsee_late_crash");
        }
        other => panic!("unknown kind {other}"),
    }
    println!("SURVIVED");
    std::process::exit(0);
}

/// Compile the fixture library into `dir`.
fn build_fixture(dir: &Path, kind: &str) -> PathBuf {
    let (source, name) = if kind == "constructor" {
        ("late_ctor_lib.rs", ctor_file_name())
    } else {
        ("late_lib.rs", lib_file_name())
    };
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(source);
    let lib = dir.join(name);
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let out = Command::new(rustc)
        .args(["--edition", "2021", "--crate-type", "cdylib"])
        .args(["-C", "opt-level=1", "-C", "debuginfo=0"])
        .arg("-o")
        .arg(&lib)
        .arg(&src)
        .output()
        .expect("run rustc");
    assert!(
        out.status.success(),
        "building the fixture library failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    lib
}

/// Run `cmd` to completion, killing it if it outlives `limit`.
fn output_with_timeout(mut cmd: Command, limit: Duration) -> std::process::Output {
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
    let started = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().expect("try_wait") {
            break s;
        }
        if started.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            panic!("child did not exit within {limit:?}; killed");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    std::process::Output {
        status,
        stdout: t_out.join().unwrap_or_default(),
        stderr: t_err.join().unwrap_or_default(),
    }
}

struct Run {
    marker: String,
    modules: Vec<bugsee_evidence::parse::ModuleEntry>,
    log: String,
}

/// Run the child of `test` in `kind`; it must die of the crash.
fn run(test: &str, kind: &str) -> Run {
    let dir = std::env::temp_dir().join(format!("bugsee-late-{}-{kind}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let lib = build_fixture(&dir, kind);

    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args([test, "--exact", "--nocapture"])
        .env(KIND_ENV, kind)
        .env(DIR_ENV, &dir)
        .env(LIB_ENV, &lib);
    let child = output_with_timeout(cmd, Duration::from_secs(120));
    let log = format!(
        "stdout={} stderr={}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    assert!(
        !child.status.success() && !log.contains("SURVIVED"),
        "the child should have crashed: {log}"
    );
    let marker = std::fs::read_to_string(dir.join("crash_info.bgsfile"))
        .unwrap_or_else(|e| panic!("no crash marker ({e}): {log}"));
    let modules = bugsee_evidence::parse::read_modules(&dir.join("crash_modules.bgsfile"));
    let _ = std::fs::remove_dir_all(&dir);
    Run {
        marker,
        modules,
        log,
    }
}

/// The module the way recovery picks it: the one whose range holds `pc`, the
/// highest base among those.
fn resolve(pc: usize, modules: &[bugsee_evidence::parse::ModuleEntry]) -> Option<(&str, usize)> {
    modules
        .iter()
        .filter(|m| m.base <= pc && pc - m.base < m.size)
        .max_by_key(|m| m.base)
        .map(|m| (m.name.as_str(), pc - m.base))
}

/// Some frame of the crash falls inside the late library, which is listed with a
/// range that holds the offset.
fn assert_crash_is_in_the_library(r: &Run, lib_name: &str) {
    let info = bugsee_evidence::parse::parse_crash_info(&r.marker);
    assert!(!info.frames.is_empty(), "frames captured: {}", r.marker);
    let hit = info
        .frames
        .iter()
        .filter_map(|&pc| resolve(pc, &r.modules))
        .find(|(name, _)| *name == lib_name);
    let (_, offset) = hit.unwrap_or_else(|| {
        panic!(
            "no frame resolves to {}; frames {:x?}, modules {:#?}\n{}",
            lib_name, info.frames, r.modules, r.log
        )
    });
    let m = r.modules.iter().find(|m| m.name == lib_name).unwrap();
    assert!(offset < m.size);
}

#[cfg(any(target_vendor = "apple", windows))]
#[test]
fn a_crash_in_a_library_loaded_after_install_resolves_to_it_when_the_loader_notifies() {
    run_as_child_if_requested();
    assert_crash_is_in_the_library(
        &run(
            "a_crash_in_a_library_loaded_after_install_resolves_to_it_when_the_loader_notifies",
            "notified",
        ),
        &lib_file_name(),
    );
}

#[test]
fn a_crash_in_a_library_loaded_after_install_resolves_to_it_after_a_refresh() {
    run_as_child_if_requested();
    assert_crash_is_in_the_library(
        &run(
            "a_crash_in_a_library_loaded_after_install_resolves_to_it_after_a_refresh",
            "refreshed",
        ),
        &lib_file_name(),
    );
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_crash_in_a_library_loaded_after_install_resolves_to_it_once_the_poller_notices() {
    run_as_child_if_requested();
    assert_crash_is_in_the_library(
        &run(
            "a_crash_in_a_library_loaded_after_install_resolves_to_it_once_the_poller_notices",
            "polled",
        ),
        &lib_file_name(),
    );
}

#[cfg(target_vendor = "apple")]
#[test]
fn a_crash_in_a_librarys_own_initialiser_resolves_to_it() {
    run_as_child_if_requested();
    assert_crash_is_in_the_library(
        &run(
            "a_crash_in_a_librarys_own_initialiser_resolves_to_it",
            "constructor",
        ),
        &ctor_file_name(),
    );
}

#[test]
fn a_relaunch_keeps_tracking_loads_after_the_first_handler_is_dropped() {
    run_as_child_if_requested();
    assert_crash_is_in_the_library(
        &run(
            "a_relaunch_keeps_tracking_loads_after_the_first_handler_is_dropped",
            "relaunched",
        ),
        &lib_file_name(),
    );
}

#[test]
fn a_library_loaded_while_nothing_was_installed_is_listed_by_the_next_install() {
    run_as_child_if_requested();
    assert_crash_is_in_the_library(
        &run(
            "a_library_loaded_while_nothing_was_installed_is_listed_by_the_next_install",
            "reinstalled",
        ),
        &lib_file_name(),
    );
}

// musl never unloads a library on `dlclose`.
#[cfg(not(target_env = "musl"))]
#[test]
fn an_unloaded_library_is_forgotten_and_never_listed_in_a_later_crash() {
    run_as_child_if_requested();
    let r = run(
        "an_unloaded_library_is_forgotten_and_never_listed_in_a_later_crash",
        "unloaded",
    );
    // The child asserted the library was tracked, then gone, before it crashed in
    // its own code; the report's list is the one written then.
    assert!(r.marker.contains("signal="), "{}", r.marker);
    assert!(
        !r.modules.is_empty(),
        "the module list was written: {}",
        r.log
    );
    assert!(
        r.modules.iter().all(|m| m.name != lib_file_name()),
        "the unloaded library is still in the report's list: {:#?}",
        r.modules
    );
}
