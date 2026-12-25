//
//  crash_reassert_windows.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! A host that replaces the SDK's unhandled-exception filter (or a CRT handler)
//! after it was installed, and the check that puts the SDK's hook back in front.
//!
//! Windows can only swap a handler, not read it, so the check is a swap. These
//! cases pin what it must do: the report is written when the replacement did not
//! chain, the replacement still runs and decides the outcome, a replacement that
//! chains back to the SDK is not looped on (and the handler that was behind the
//! SDK stays reachable), a host that replaces on a timer does not turn the
//! periodic check into a fight, hooks that were not selected are not installed by
//! the check, and a stop leaves the host's handler where the host put it.
//!
//! Each case runs in a child process that re-enters the same test function.

#![cfg(windows)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use bugsee_native::{
    default_backend, install, install_with, reassert_crash_handlers, reassert_crash_handlers_tick,
    BackendConfig, CrashSignals, HandlerCheck,
};

const KIND_ENV: &str = "BUGSEE_REASSERT_KIND";
const PATH_ENV: &str = "BUGSEE_REASSERT_MARKER";
const SURVIVED: i32 = 7;
const SIGABRT: i32 = 22;
const ACCESS_VIOLATION: u32 = 0xC000_0005;
const FAST_FAIL: u32 = 0xC000_0409;
/// `GetModuleHandleExW` flags.
const UNCHANGED_REFCOUNT: u32 = 0x2;
const FROM_ADDRESS: u32 = 0x4;

type Filter = unsafe extern "system" fn(*const std::ffi::c_void) -> i32;
type InvalidParameterHandler = unsafe extern "C" fn(*const u16, *const u16, *const u16, u32, usize);
type PurecallHandler = unsafe extern "C" fn();

unsafe extern "C" {
    fn _set_invalid_parameter_handler(
        new: Option<InvalidParameterHandler>,
    ) -> Option<InvalidParameterHandler>;
    fn _set_purecall_handler(new: Option<PurecallHandler>) -> Option<PurecallHandler>;
    fn signal(sig: i32, handler: usize) -> usize;
    fn raise(sig: i32) -> i32;
    fn _purecall() -> i32;
}

unsafe extern "C-unwind" {
    /// Fails (returns -1) through the invalid-parameter handler: no such descriptor.
    fn _close(fd: i32) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn RaiseException(code: u32, flags: u32, nargs: u32, args: *const usize);
    fn SetUnhandledExceptionFilter(filter: usize) -> usize;
    fn LoadLibraryW(name: *const u16) -> *mut std::ffi::c_void;
    fn GetModuleHandleW(name: *const u16) -> *mut std::ffi::c_void;
    fn GetProcAddress(module: *mut std::ffi::c_void, name: *const u8) -> usize;
    fn FreeLibrary(module: *mut std::ffi::c_void) -> i32;
    fn GetModuleHandleExW(
        flags: u32,
        address: *const std::ffi::c_void,
        module: *mut *mut std::ffi::c_void,
    ) -> i32;
    #[cfg(target_arch = "x86_64")]
    fn VirtualAlloc(addr: *mut u8, size: usize, kind: u32, protect: u32) -> *mut u8;
    #[cfg(target_arch = "x86_64")]
    fn VirtualFree(addr: *mut u8, size: usize, kind: u32) -> i32;
}

fn marker_path() -> PathBuf {
    PathBuf::from(std::env::var(PATH_ENV).expect("marker path"))
}

/// Add a byte to a file next to the marker: the parent reads which handlers ran
/// and how often.
fn touch(name: &str) {
    use std::io::Write;
    let dir = marker_path().parent().unwrap().to_path_buf();
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(name))
    {
        let _ = f.write_all(b"x");
    }
}

/// What a chaining host handler was handed as its previous.
static HOST_PREV: AtomicUsize = AtomicUsize::new(0);
static HOST_CALLS: AtomicUsize = AtomicUsize::new(0);
static SAW_MARKER: AtomicUsize = AtomicUsize::new(0);

/// A filter that replaces the SDK's and does not chain: it handles the event.
unsafe extern "system" fn host_swallow(_: *const std::ffi::c_void) -> i32 {
    touch("host_ran");
    1 // EXCEPTION_EXECUTE_HANDLER
}

/// A filter that does not chain. It handles the event (so the process ends at once
/// instead of going through Windows Error Reporting, which takes seconds).
unsafe extern "system" fn host_decline(_: *const std::ffi::c_void) -> i32 {
    HOST_CALLS.fetch_add(1, Ordering::SeqCst);
    touch("host_ran");
    1
}

/// A filter installed after the SDK that chains to what it displaced (the SDK's
/// own filter), as a well-behaved host does.
unsafe extern "system" fn host_chain(info: *const std::ffi::c_void) -> i32 {
    touch("host_ran");
    let prev = HOST_PREV.load(Ordering::SeqCst);
    if prev == 0 {
        return 1;
    }
    // SAFETY: stored from the value `SetUnhandledExceptionFilter` returned.
    unsafe { std::mem::transmute::<usize, Filter>(prev)(info) }
}

static BASE_PREV: AtomicUsize = AtomicUsize::new(0);

/// A filter that was in force before the SDK and that a host installs again later,
/// keeping what it displaced (by then the SDK's) as its previous.
unsafe extern "system" fn base_chain(info: *const std::ffi::c_void) -> i32 {
    touch("behind_ran");
    let prev = BASE_PREV.load(Ordering::SeqCst);
    if prev == 0 {
        return 1;
    }
    // SAFETY: stored from the value `SetUnhandledExceptionFilter` returned.
    unsafe { std::mem::transmute::<usize, Filter>(prev)(info) }
}

static HOST_PREV2: AtomicUsize = AtomicUsize::new(0);

/// A second chaining host filter.
unsafe extern "system" fn host_chain2(info: *const std::ffi::c_void) -> i32 {
    touch("host2_ran");
    let prev = HOST_PREV2.load(Ordering::SeqCst);
    if prev == 0 {
        return 1;
    }
    // SAFETY: stored from the value `SetUnhandledExceptionFilter` returned.
    unsafe { std::mem::transmute::<usize, Filter>(prev)(info) }
}

/// The filter that was in place before the SDK (a crash reporter, say).
unsafe extern "system" fn behind_filter(_: *const std::ffi::c_void) -> i32 {
    touch("behind_ran");
    1
}

unsafe extern "C" fn host_iph(_: *const u16, _: *const u16, _: *const u16, _: u32, _: usize) {
    HOST_CALLS.fetch_add(1, Ordering::SeqCst);
    if marker_path().exists() {
        SAW_MARKER.fetch_add(1, Ordering::SeqCst);
    }
    touch("host_ran");
}

unsafe extern "C" fn host_iph_chain(
    expr: *const u16,
    func: *const u16,
    file: *const u16,
    line: u32,
    reserved: usize,
) {
    HOST_CALLS.fetch_add(1, Ordering::SeqCst);
    if marker_path().exists() {
        SAW_MARKER.fetch_add(1, Ordering::SeqCst);
    }
    touch("host_ran");
    let prev = HOST_PREV.load(Ordering::SeqCst);
    if prev != 0 {
        // SAFETY: stored from the value `_set_invalid_parameter_handler` returned.
        unsafe {
            std::mem::transmute::<usize, InvalidParameterHandler>(prev)(
                expr, func, file, line, reserved,
            )
        };
    }
}

unsafe extern "C" fn behind_iph(_: *const u16, _: *const u16, _: *const u16, _: u32, _: usize) {
    touch("behind_ran");
}

unsafe extern "C" fn host_purecall() {
    touch("host_ran");
}

extern "C" fn host_abort(_sig: i32) {
    touch("host_ran");
}

/// A filter stub in executable memory, `mov eax, 1; ret`, that can be released
/// again like a module that is unloaded.
#[cfg(target_arch = "x86_64")]
fn stub_filter() -> usize {
    const MEM_COMMIT_RESERVE: u32 = 0x3000;
    const PAGE_EXECUTE_READWRITE: u32 = 0x40;
    // SAFETY: a fresh page, written before it is run.
    unsafe {
        let page = VirtualAlloc(
            std::ptr::null_mut(),
            4096,
            MEM_COMMIT_RESERVE,
            PAGE_EXECUTE_READWRITE,
        );
        assert!(!page.is_null());
        std::ptr::copy_nonoverlapping([0xB8u8, 1, 0, 0, 0, 0xC3].as_ptr(), page, 6);
        page as usize
    }
}

#[cfg(target_arch = "x86_64")]
fn unload(stub: usize) {
    const MEM_RELEASE: u32 = 0x8000;
    // SAFETY: releases the page `stub_filter` made.
    unsafe { VirtualFree(stub as *mut u8, 0, MEM_RELEASE) };
}

fn av() {
    // SAFETY: raises an access violation that nobody handles.
    unsafe { RaiseException(ACCESS_VIOLATION, 0, 0, std::ptr::null()) };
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

fn checked(n: u32) {
    assert_eq!(
        reassert_crash_handlers(),
        HandlerCheck::Checked { replaced: n },
        "the check found a different number of replaced hooks"
    );
}

fn run_as_child_if_requested() {
    let Ok(kind) = std::env::var(KIND_ENV) else {
        return;
    };
    let marker = marker_path();
    match kind.as_str() {
        // The bug: without a check, a non-chaining replacement loses the report.
        "swallow_unchecked" => {
            let _h = install(marker).expect("install");
            set_filter(host_swallow);
            av();
            std::process::exit(0);
        }
        // The fix: the check puts the SDK back in front; the host still runs and its
        // return value (handle it: the process ends with the fault's code) stands.
        "swallow_checked" => {
            let _h = install(marker).expect("install");
            set_filter(host_swallow);
            checked(1);
            av();
            std::process::exit(0);
        }
        // A replacement that chains to the SDK's filter (it captured it as its
        // previous): no recursion, the report is written, and the filter that was
        // behind the SDK still runs.
        "chain_to_ours" => {
            set_filter(behind_filter);
            let _h = install(marker).expect("install");
            HOST_PREV.store(set_filter(host_chain), Ordering::SeqCst);
            checked(1);
            av();
            std::process::exit(0);
        }
        // Replacements before and after a periodic check.
        "replace_around_tick" => {
            let _h = install(marker).expect("install");
            set_filter(host_decline);
            reassert_crash_handlers_tick();
            // Ours is back on top: the host installs again and gets ours.
            let displaced = set_filter(host_decline);
            assert_ne!(
                displaced, host_decline as *const () as usize,
                "the tick did not act"
            );
            reassert_crash_handlers_tick();
            av();
            std::process::exit(0);
        }
        // A host that re-installs before every tick: the checks back off.
        "tick_backoff" => {
            let _h = install(marker).expect("install");
            let mut on_top = Vec::new();
            for _ in 0..9 {
                // After a check ours is on top and the host gets it as its previous;
                // after a skipped one the host finds its own filter still there.
                let displaced = set_filter(host_decline);
                on_top.push(displaced != host_decline as *const () as usize);
                reassert_crash_handlers_tick();
            }
            // The first entry says nothing (nothing was checked yet).
            let pattern: String = on_top[1..]
                .iter()
                .map(|&checked| if checked { 'Y' } else { 'N' })
                .collect();
            println!("PATTERN {pattern}");
            // The manual check is never skipped.
            let first = reassert_crash_handlers();
            println!("MANUAL {first:?}");
            av();
            std::process::exit(0);
        }
        // A fault in one thread while others swap hooks and check.
        "concurrent_checks" => {
            let _h = install(marker).expect("install");
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let mut threads = Vec::new();
            for _ in 0..2 {
                let stop = stop.clone();
                threads.push(std::thread::spawn(move || {
                    while !stop.load(Ordering::SeqCst) {
                        reassert_crash_handlers();
                    }
                }));
            }
            let host = std::thread::spawn({
                let stop = stop.clone();
                move || {
                    while !stop.load(Ordering::SeqCst) {
                        let displaced = set_filter(host_chain);
                        // Never chain to itself.
                        if displaced != host_chain as *const () as usize {
                            HOST_PREV.store(displaced, Ordering::SeqCst);
                        }
                        std::thread::yield_now();
                    }
                }
            });
            std::thread::sleep(std::time::Duration::from_millis(300));
            // Fault while they run.
            let t = std::thread::spawn(av);
            let _ = t.join();
            stop.store(true, Ordering::SeqCst);
            for t in threads {
                let _ = t.join();
            }
            let _ = host.join();
            std::process::exit(0);
        }
        // A chaining host filter, a check, then a stop: the host's filter is left on
        // top, calls the SDK's (now passing through) and runs once, with the filter
        // that was behind the SDK after it.
        "chain_then_stop" => {
            set_filter(behind_filter);
            let h = install(marker).expect("install");
            HOST_PREV.store(set_filter(host_chain), Ordering::SeqCst);
            checked(1);
            drop(h);
            println!(
                "TOP host={}",
                current_filter() == host_chain as *const () as usize
            );
            av();
            std::process::exit(0);
        }
        // The same, then a launch again: it must not loop on the host's filter, and
        // each handler runs once with and without a check after the relaunch.
        "chain_stop_relaunch" | "chain_stop_relaunch_checked" => {
            set_filter(behind_filter);
            let h = install(marker.clone()).expect("install");
            HOST_PREV.store(set_filter(host_chain), Ordering::SeqCst);
            checked(1);
            drop(h);
            let _h = install(marker).expect("second install");
            if kind == "chain_stop_relaunch_checked" {
                checked(1);
            }
            av();
            std::process::exit(0);
        }
        // A host that installs its chaining filter again after a check, so it is on
        // top and calls the SDK's from the outside: run once, not twice.
        "host_reinstalls" => {
            set_filter(behind_filter);
            let _h = install(marker).expect("install");
            HOST_PREV.store(set_filter(host_chain), Ordering::SeqCst);
            checked(1);
            HOST_PREV.store(set_filter(host_chain), Ordering::SeqCst);
            av();
            std::process::exit(0);
        }
        // Two different replacements adopted by two checks: both stay in the chain.
        "two_replacements" => {
            set_filter(behind_filter);
            let _h = install(marker).expect("install");
            HOST_PREV.store(set_filter(host_chain), Ordering::SeqCst);
            checked(1);
            HOST_PREV2.store(set_filter(host_chain2), Ordering::SeqCst);
            checked(1);
            av();
            std::process::exit(0);
        }
        // The host installs again the filter that was in force before the SDK, with
        // the SDK's as its previous: base -> ours -> base must not loop.
        "base_reinstall" => {
            set_filter(base_chain);
            let _h = install(marker).expect("install");
            BASE_PREV.store(set_filter(base_chain), Ordering::SeqCst);
            checked(1);
            av();
            std::process::exit(0);
        }
        // A stop leaves the host's filter on top; a second host filter goes over
        // that one, chaining to it; then launch again with no check: ours has the
        // second as what is behind it, which leads back to ours.
        "stop_install_relaunch" => {
            let h = install(marker.clone()).expect("install");
            HOST_PREV.store(set_filter(host_chain), Ordering::SeqCst);
            checked(1);
            drop(h);
            HOST_PREV2.store(set_filter(host_chain2), Ordering::SeqCst);
            let _h = install(marker).expect("second install");
            av();
            std::process::exit(0);
        }
        // Two adopted replacements, then a stop (and optionally a launch again): the
        // newest is left on top, and both it and the older one still run once, then
        // what was behind the SDK.
        "two_then_stop" | "two_stop_relaunch" => {
            set_filter(behind_filter);
            let h = install(marker.clone()).expect("install");
            HOST_PREV.store(set_filter(host_chain), Ordering::SeqCst);
            checked(1);
            HOST_PREV2.store(set_filter(host_chain2), Ordering::SeqCst);
            checked(1);
            drop(h);
            let _h2 = if kind == "two_stop_relaunch" {
                Some(install(marker).expect("second install"))
            } else {
                None
            };
            av();
            std::process::exit(0);
        }
        // The install-time filter was installed again over ours (so it calls ours),
        // then a stop: it goes back on top and runs once.
        "base_reinstall_stop" => {
            set_filter(base_chain);
            let h = install(marker).expect("install");
            BASE_PREV.store(set_filter(base_chain), Ordering::SeqCst);
            checked(1);
            drop(h);
            av();
            std::process::exit(0);
        }
        // A replacement, then the install-time filter put on top again over it (so it
        // calls ours), then a stop: the install-time filter runs once, and the
        // replacement is still reached through ours.
        "reinstalled_base_then_stop" => {
            set_filter(base_chain);
            let h = install(marker).expect("install");
            HOST_PREV.store(set_filter(host_chain), Ordering::SeqCst);
            checked(1);
            BASE_PREV.store(set_filter(base_chain), Ordering::SeqCst);
            checked(1);
            drop(h);
            av();
            std::process::exit(0);
        }
        // An adopted replacement puts itself on top again (so it calls ours), then a
        // stop: through the host on top, ours continues behind it only, so it runs
        // once.
        "adopted_reinstalled_then_stop" => {
            set_filter(behind_filter);
            let h = install(marker).expect("install");
            HOST_PREV.store(set_filter(host_chain), Ordering::SeqCst);
            checked(1);
            HOST_PREV.store(set_filter(host_chain), Ordering::SeqCst);
            drop(h);
            av();
            std::process::exit(0);
        }
        // A slot found empty (a host cleared it, or read it by swapping) is not a
        // replacement and forgets nothing.
        "cleared_slot" => {
            set_filter(behind_filter);
            let _h = install(marker).expect("install");
            // SAFETY: clears the filter, as a host reading it by swapping does.
            unsafe { SetUnhandledExceptionFilter(0) };
            checked(0);
            av();
            std::process::exit(0);
        }
        // `signal(SIGABRT, SIG_DFL)` is what the CRT does itself for a delivery: not
        // taken for a replacement.
        "abort_default" => {
            let _h = install(marker).expect("install");
            // SAFETY: the default disposition.
            unsafe { signal(SIGABRT, 0) };
            checked(0);
            // SAFETY: the SDK's hook is back and the default ends the process.
            unsafe { raise(SIGABRT) };
            println!("RETURNED");
            std::process::exit(SURVIVED);
        }
        // Reading the disposition by setting it to ignore and putting it back (a
        // scripting runtime does this at start-up) must not leave an ignore behind.
        "abort_ignore_probe" => {
            let _h = install(marker).expect("install");
            // SAFETY: CRT calls.
            let read = unsafe { signal(SIGABRT, 1) };
            checked(0);
            // SAFETY: puts back what was read.
            unsafe { signal(SIGABRT, read) };
            checked(0);
            // SAFETY: the SDK's hook is on top and the default ends the process.
            unsafe { raise(SIGABRT) };
            println!("RETURNED");
            std::process::exit(SURVIVED);
        }
        "not_installed" => {
            println!("BEFORE {:?}", reassert_crash_handlers());
            let h = install(marker).expect("install");
            println!("DURING {:?}", reassert_crash_handlers());
            drop(h);
            println!("AFTER {:?}", reassert_crash_handlers());
            std::process::exit(SURVIVED);
        }
        // A stop after a replacement leaves the host's filter in place: whether the
        // check had put ours back on top (the displaced one is restored) or not
        // (the host's was never taken).
        "stop_after_replacement" => {
            let h = install(marker.clone()).expect("install");
            set_filter(host_decline);
            drop(h);
            let unchecked = current_filter() == host_decline as *const () as usize;
            let h = install(marker).expect("second install");
            set_filter(host_swallow);
            checked(1);
            drop(h);
            let checked_then_stopped = current_filter() == host_swallow as *const () as usize;
            println!("STOP unchecked={unchecked} checked={checked_then_stopped}");
            std::process::exit(SURVIVED);
        }
        // A replacement a check adopted that the host took off again (it put ours
        // back) and whose code is then unloaded: a stop puts it back on top, so its
        // module must stay loaded.
        "stop_pins_the_restored_module" => {
            // A system DLL this process has not loaded, with a function it defines
            // itself (not a forward to another module).
            let mut found = None;
            for (dll, func) in [
                ("winmm.dll\0", c"timeGetTime"),
                ("version.dll\0", c"GetFileVersionInfoSizeW"),
                ("msimg32.dll\0", c"GradientFill"),
            ] {
                let wide: Vec<u16> = dll.encode_utf16().collect();
                // SAFETY: plain loader calls; the module is looked up by name.
                unsafe {
                    if !GetModuleHandleW(wide.as_ptr()).is_null() {
                        continue;
                    }
                    let module = LoadLibraryW(wide.as_ptr());
                    if module.is_null() {
                        continue;
                    }
                    let f = GetProcAddress(module, func.as_ptr().cast());
                    let mut owner = std::ptr::null_mut();
                    GetModuleHandleExW(
                        FROM_ADDRESS | UNCHANGED_REFCOUNT,
                        f as *const _,
                        &mut owner,
                    );
                    if f != 0 && owner == module {
                        found = Some((module, f));
                        break;
                    }
                    FreeLibrary(module);
                }
            }
            let (module, f) = found.expect("a system DLL to load for this case");
            // SAFETY: filters registered and taken off with the documented calls.
            unsafe {
                let h = install(marker).expect("install");
                let ours = SetUnhandledExceptionFilter(f);
                checked(1);
                // The host takes it off again: back to what it displaced, ours.
                SetUnhandledExceptionFilter(ours);
                drop(h);
                let on_top = current_filter() == f;
                FreeLibrary(module);
                let mut now = std::ptr::null_mut();
                let loaded =
                    GetModuleHandleExW(FROM_ADDRESS | UNCHANGED_REFCOUNT, f as *const _, &mut now)
                        != 0;
                println!("PIN on_top={on_top} still_loaded={loaded}");
            }
            std::process::exit(SURVIVED);
        }
        // The same with a replacement in no module (generated code): it cannot be
        // pinned, so the install-time filter goes back instead.
        #[cfg(target_arch = "x86_64")]
        "stop_unpinnable_restores_base" => {
            set_filter(behind_filter);
            let h = install(marker).expect("install");
            let stub = stub_filter();
            // SAFETY: registers a stub that is a valid filter.
            let ours = unsafe { SetUnhandledExceptionFilter(stub) };
            checked(1);
            // SAFETY: puts back what the stub displaced.
            unsafe { SetUnhandledExceptionFilter(ours) };
            drop(h);
            let base = current_filter() == behind_filter as *const () as usize;
            let stale = current_filter() == stub;
            println!("STOP base={base} stub_on_top={stale}");
            std::process::exit(SURVIVED);
        }
        // Stop and launch again after a replacement.
        "relaunch_after_replacement" => {
            let h = install(marker.clone()).expect("install");
            set_filter(host_decline);
            drop(h);
            let _h = install(marker).expect("second install");
            checked(1);
            av();
            std::process::exit(0);
        }
        // A replacement that is gone from memory by the time of the check (the system
        // itself reports such a previous filter as none, which is not a
        // replacement): nothing is called in the freed code, the filter behind the SDK
        // still runs, and the fault is reported.
        #[cfg(target_arch = "x86_64")]
        "unloaded_before_check" => {
            set_filter(behind_filter);
            let _h = install(marker).expect("install");
            let stub = stub_filter();
            // SAFETY: registers a function pointer into the stub.
            unsafe { SetUnhandledExceptionFilter(stub) };
            unload(stub);
            checked(0);
            av();
            std::process::exit(0);
        }
        // A replacement the check adopted that is unloaded afterwards (its module
        // restored the SDK's filter and went away): the filter behind the SDK runs
        // instead of the freed code.
        #[cfg(target_arch = "x86_64")]
        "unloaded_after_check" => {
            set_filter(behind_filter);
            let _h = install(marker).expect("install");
            let stub = stub_filter();
            // SAFETY: registers a function pointer into the stub.
            let ours = unsafe { SetUnhandledExceptionFilter(stub) };
            checked(1);
            // The "module" puts back what it displaced and is unloaded.
            // SAFETY: restores the value the call above returned.
            unsafe { SetUnhandledExceptionFilter(ours) };
            unload(stub);
            av();
            std::process::exit(0);
        }
        // The CRT hooks: replaced after install, put back by the check.
        "iph_replaced" => {
            let _h = install(marker.clone()).expect("install");
            // SAFETY: registers a handler with the documented signature.
            unsafe { _set_invalid_parameter_handler(Some(host_iph)) };
            checked(1);
            // SAFETY: deliberately invalid argument; the host handler swallows it.
            let rc = unsafe { _close(-1) };
            println!(
                "IPH rc={rc} host_calls={} saw_marker={} marker_after={}",
                HOST_CALLS.load(Ordering::SeqCst),
                SAW_MARKER.load(Ordering::SeqCst),
                marker.exists()
            );
            std::process::exit(SURVIVED);
        }
        "iph_chain_to_ours" => {
            // SAFETY: registers handlers with the documented signature.
            unsafe { _set_invalid_parameter_handler(Some(behind_iph)) };
            let _h = install(marker).expect("install");
            // SAFETY: as above.
            let prev = unsafe { _set_invalid_parameter_handler(Some(host_iph_chain)) };
            HOST_PREV.store(prev.map_or(0, |f| f as usize), Ordering::SeqCst);
            checked(1);
            // SAFETY: deliberately invalid argument; the handlers return.
            let rc = unsafe { _close(-1) };
            println!(
                "IPH rc={rc} host_calls={} saw_marker={}",
                HOST_CALLS.load(Ordering::SeqCst),
                SAW_MARKER.load(Ordering::SeqCst),
            );
            std::process::exit(SURVIVED);
        }
        // Nothing was behind the SDK's handler at install; a host handler that chains
        // to it is adopted, and the call then ends the process through ours: it is
        // reported (as the fatal event it is) and the host handler ran once.
        "iph_adopted_chain_ends_process" => {
            let _h = install(marker).expect("install");
            // SAFETY: registers a handler with the documented signature.
            let prev = unsafe { _set_invalid_parameter_handler(Some(host_iph_chain)) };
            HOST_PREV.store(prev.map_or(0, |f| f as usize), Ordering::SeqCst);
            checked(1);
            // SAFETY: deliberately invalid argument; the chain ends in a fast-fail.
            unsafe { _close(-1) };
            std::process::exit(SURVIVED);
        }
        "purecall_replaced" => {
            let _h = install(marker).expect("install");
            // SAFETY: registers a handler with the documented signature.
            unsafe { _set_purecall_handler(Some(host_purecall)) };
            checked(1);
            // SAFETY: the host handler returns and the CRT then aborts.
            unsafe { _purecall() };
            std::process::exit(0);
        }
        "abort_replaced" => {
            let _h = install(marker).expect("install");
            // SAFETY: registers a function with the documented signature.
            unsafe { signal(SIGABRT, host_abort as *const () as usize) };
            checked(1);
            // SAFETY: the host function returns, so `raise` returns.
            unsafe { raise(SIGABRT) };
            println!("RETURNED");
            std::process::exit(SURVIVED);
        }
        // Hooks the selection did not install are not installed by the check.
        "unselected_hooks" => {
            let config = BackendConfig::new(marker).with_crash_signals(CrashSignals::SEGV);
            let _h = install_with(&*default_backend(), config).expect("install");
            // SAFETY: registers handlers with the documented signatures.
            unsafe {
                _set_invalid_parameter_handler(Some(host_iph));
                _set_purecall_handler(Some(host_purecall));
                signal(SIGABRT, host_abort as *const () as usize);
            }
            // Only the filter is installed, and it is in place.
            checked(0);
            reassert_crash_handlers_tick();
            // SAFETY: reads the slots by swapping in nothing, then restores them.
            let (iph, purecall, abort) = unsafe {
                let iph = _set_invalid_parameter_handler(None);
                _set_invalid_parameter_handler(iph);
                let pc = _set_purecall_handler(None);
                _set_purecall_handler(pc);
                let ab = signal(SIGABRT, host_abort as *const () as usize);
                (iph, pc, ab)
            };
            println!(
                "SLOTS iph={} purecall={} abort={}",
                iph.map(|f| f as usize) == Some(host_iph as *const () as usize),
                pc_is(purecall, host_purecall),
                abort == host_abort as *const () as usize,
            );
            std::process::exit(SURVIVED);
        }
        other => panic!("unknown kind {other}"),
    }
}

fn pc_is(slot: Option<PurecallHandler>, f: PurecallHandler) -> bool {
    slot.map(|s| s as usize) == Some(f as usize)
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

struct Run {
    code: Option<u32>,
    marker: String,
    stdout: String,
    stderr: String,
    files: Vec<(String, u64)>,
}

impl Run {
    /// How many times the handler that leaves `name` ran.
    fn count(&self, name: &str) -> u64 {
        self.files
            .iter()
            .find(|(f, _)| f == name)
            .map_or(0, |(_, n)| *n)
    }

    fn ran(&self, name: &str) -> bool {
        self.count(name) > 0
    }
}

fn spawn_child(kind: &str) -> Run {
    let dir = std::env::temp_dir().join(format!("bugsee-reassert-{}-{kind}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("crash_info.bgsfile");
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["windows_reassert", "--exact", "--nocapture"])
        .env(KIND_ENV, kind)
        .env(PATH_ENV, &marker);
    let output = output_with_timeout(cmd, std::time::Duration::from_secs(60));
    let run = Run {
        code: output.status.code().map(|c| c as u32),
        marker: std::fs::read_to_string(&marker).unwrap_or_default(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        files: std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| {
                let e = e.ok()?;
                let len = e.metadata().ok()?.len();
                Some((e.file_name().to_string_lossy().into_owned(), len))
            })
            .collect(),
    };
    let _ = std::fs::remove_dir_all(&dir);
    run
}

#[test]
fn windows_reassert() {
    run_as_child_if_requested();

    // The loss the check exists for: the host's filter replaced the SDK's and
    // did not chain, so the fault was not reported.
    let r = spawn_child("swallow_unchecked");
    assert!(r.ran("host_ran"), "the host filter did not run");
    assert!(
        r.marker.is_empty(),
        "no check was made, yet the fault was reported: {:?}",
        r.marker
    );

    // With the check: reported, and the host's filter still ran and decided the
    // outcome (it handled the exception, which ends the process with its code).
    let r = spawn_child("swallow_checked");
    assert!(
        r.marker.contains("signal=11"),
        "not reported: {:?}",
        r.marker
    );
    assert!(r.ran("host_ran"), "the replacement no longer runs");
    assert_eq!(r.code, Some(ACCESS_VIOLATION), "{}", r.stderr);
    assert!(
        r.stderr
            .contains("another component replaced the unhandled-exception filter"),
        "the replacement was not noted: {}",
        r.stderr
    );

    // A replacement that chains back to the SDK: no loop, one report, and the
    // filter that was behind the SDK is still reached.
    let r = spawn_child("chain_to_ours");
    assert_eq!(
        r.code,
        Some(ACCESS_VIOLATION),
        "looped or lost the event: {:?} {}",
        r.code,
        r.stderr
    );
    assert!(
        r.marker.contains("signal=11"),
        "not reported: {:?}",
        r.marker
    );
    assert!(r.ran("host_ran"), "the replacement did not run");
    assert!(r.ran("behind_ran"), "the original previous filter was lost");

    // Before and after a periodic check.
    let r = spawn_child("replace_around_tick");
    assert!(
        r.marker.contains("signal=11"),
        "not reported: {:?}",
        r.marker
    );
    assert!(r.ran("host_ran"));
    assert_eq!(r.code, Some(ACCESS_VIOLATION), "{}", r.stderr);

    // Back-off: ticks 1, 2, 3, 5 and 8 check, the others are skipped (Y = ours was
    // back on top when the host next installed).
    let r = spawn_child("tick_backoff");
    assert!(
        r.stdout.contains("PATTERN YYYNYNNY"),
        "unexpected back-off: {} {}",
        r.stdout,
        r.stderr
    );
    assert!(
        r.stdout.contains("MANUAL Checked { replaced: 1 }"),
        "the manual check was held back: {}",
        r.stdout
    );
    assert!(
        r.marker.contains("signal=11"),
        "not reported: {:?}",
        r.marker
    );
    // However often it happens, it is said at most a few times.
    assert!(
        r.stderr.matches("bugsee:").count() <= 4,
        "log spam: {}",
        r.stderr
    );

    let r = spawn_child("concurrent_checks");
    assert!(
        r.marker.contains("signal=11"),
        "a fault during checks was lost: {:?} {:?} {}",
        r.code,
        r.marker,
        r.stderr
    );

    // A stop after a check leaves the host's filter on top: it calls the SDK's
    // (passing through now) and then what was behind it, each once, and the stop
    // means no report.
    let r = spawn_child("chain_then_stop");
    assert!(
        r.stdout.contains("TOP host=true"),
        "{} {}",
        r.stdout,
        r.stderr
    );
    assert_eq!(r.code, Some(ACCESS_VIOLATION), "{}", r.stderr);
    assert_eq!(
        r.count("host_ran"),
        1,
        "the host filter ran twice or not at all"
    );
    assert_eq!(r.count("behind_ran"), 1);
    assert!(r.marker.is_empty(), "reported after a stop: {:?}", r.marker);

    // Stop and launch again: no loop on the host's filter, one run of each handler,
    // the fault reported.
    for kind in ["chain_stop_relaunch", "chain_stop_relaunch_checked"] {
        let r = spawn_child(kind);
        assert_eq!(
            r.code,
            Some(ACCESS_VIOLATION),
            "[{kind}] looped or lost the event: {:?} {}",
            r.code,
            r.stderr
        );
        assert!(
            r.marker.contains("signal=11"),
            "[{kind}] not reported: {:?}",
            r.marker
        );
        assert_eq!(r.count("host_ran"), 1, "[{kind}]");
        assert_eq!(r.count("behind_ran"), 1, "[{kind}]");
    }

    // A host that put its filter on top again after a check: it runs once.
    let r = spawn_child("host_reinstalls");
    assert_eq!(r.code, Some(ACCESS_VIOLATION), "{}", r.stderr);
    assert!(
        r.marker.contains("signal=11"),
        "not reported: {:?}",
        r.marker
    );
    assert_eq!(r.count("host_ran"), 1, "the host filter ran twice");
    assert_eq!(r.count("behind_ran"), 1);

    // Two replacements adopted in turn: both stay in the chain, once each.
    let r = spawn_child("two_replacements");
    assert_eq!(r.code, Some(ACCESS_VIOLATION), "{}", r.stderr);
    assert!(
        r.marker.contains("signal=11"),
        "not reported: {:?}",
        r.marker
    );
    assert_eq!(r.count("host_ran"), 1);
    assert_eq!(r.count("host2_ran"), 1);
    assert_eq!(r.count("behind_ran"), 1);

    let r = spawn_child("base_reinstall");
    assert_eq!(
        r.code,
        Some(ACCESS_VIOLATION),
        "looped: {:?} {}",
        r.code,
        r.stderr
    );
    assert!(
        r.marker.contains("signal=11"),
        "not reported: {:?}",
        r.marker
    );
    assert_eq!(
        r.count("behind_ran"),
        1,
        "the base filter ran twice or not at all"
    );

    let r = spawn_child("stop_install_relaunch");
    assert_eq!(
        r.code,
        Some(ACCESS_VIOLATION),
        "looped: {:?} {}",
        r.code,
        r.stderr
    );
    assert!(
        r.marker.contains("signal=11"),
        "not reported: {:?}",
        r.marker
    );
    assert_eq!(r.count("host2_ran"), 1);
    assert_eq!(r.count("host_ran"), 1);

    let r = spawn_child("two_then_stop");
    assert_eq!(r.code, Some(ACCESS_VIOLATION), "{} {}", r.stdout, r.stderr);
    assert_eq!(r.count("host2_ran"), 1);
    assert_eq!(
        r.count("host_ran"),
        1,
        "the older replacement was dropped by the stop"
    );
    assert_eq!(r.count("behind_ran"), 1);
    assert!(r.marker.is_empty(), "reported after a stop: {:?}", r.marker);

    let r = spawn_child("two_stop_relaunch");
    assert_eq!(r.code, Some(ACCESS_VIOLATION), "{} {}", r.stdout, r.stderr);
    assert!(
        r.marker.contains("signal=11"),
        "not reported: {:?}",
        r.marker
    );
    assert_eq!(r.count("host2_ran"), 1);
    assert_eq!(r.count("host_ran"), 1);
    assert_eq!(r.count("behind_ran"), 1);

    let r = spawn_child("base_reinstall_stop");
    assert_eq!(r.code, Some(ACCESS_VIOLATION), "{} {}", r.stdout, r.stderr);
    assert_eq!(
        r.count("behind_ran"),
        1,
        "the base filter ran twice or not at all"
    );

    let r = spawn_child("reinstalled_base_then_stop");
    assert_eq!(r.code, Some(ACCESS_VIOLATION), "{} {}", r.stdout, r.stderr);
    assert_eq!(
        r.count("behind_ran"),
        1,
        "the base filter ran twice or not at all"
    );
    assert_eq!(
        r.count("host_ran"),
        1,
        "the replacement was dropped by the stop"
    );

    let r = spawn_child("adopted_reinstalled_then_stop");
    assert_eq!(r.code, Some(ACCESS_VIOLATION), "{} {}", r.stdout, r.stderr);
    assert_eq!(
        r.count("host_ran"),
        1,
        "the host filter ran twice after the stop"
    );
    assert_eq!(r.count("behind_ran"), 1);

    let r = spawn_child("cleared_slot");
    assert_eq!(r.code, Some(ACCESS_VIOLATION), "{}", r.stderr);
    assert!(
        r.marker.contains("signal=11"),
        "not reported: {:?}",
        r.marker
    );
    assert_eq!(r.count("behind_ran"), 1, "a cleared slot forgot the chain");

    let r = spawn_child("abort_default");
    assert_eq!(r.code, Some(FAST_FAIL), "{} {}", r.stdout, r.stderr);
    assert!(
        r.marker.contains("signal=6"),
        "not reported: {:?}",
        r.marker
    );

    let r = spawn_child("abort_ignore_probe");
    assert_eq!(r.code, Some(FAST_FAIL), "{} {}", r.stdout, r.stderr);
    assert!(
        r.marker.contains("signal=6"),
        "not reported: {:?}",
        r.marker
    );

    let r = spawn_child("not_installed");
    assert_eq!(r.code, Some(SURVIVED as u32), "{}", r.stderr);
    assert!(r.stdout.contains("BEFORE NotInstalled"), "{}", r.stdout);
    assert!(
        r.stdout.contains("DURING Checked { replaced: 0 }"),
        "{}",
        r.stdout
    );
    assert!(r.stdout.contains("AFTER NotInstalled"), "{}", r.stdout);

    let r = spawn_child("stop_after_replacement");
    assert_eq!(r.code, Some(SURVIVED as u32), "{}", r.stderr);
    assert!(
        r.stdout.contains("STOP unchecked=true checked=true"),
        "a stop put a stale filter over the host's: {}",
        r.stdout
    );

    let r = spawn_child("stop_pins_the_restored_module");
    assert_eq!(r.code, Some(SURVIVED as u32), "{}", r.stderr);
    assert!(
        r.stdout.contains("PIN on_top=true still_loaded=true"),
        "a stop left a handler on top whose module could be unloaded: {}",
        r.stdout
    );

    #[cfg(target_arch = "x86_64")]
    {
        let r = spawn_child("stop_unpinnable_restores_base");
        assert_eq!(r.code, Some(SURVIVED as u32), "{}", r.stderr);
        assert!(
            r.stdout.contains("STOP base=true stub_on_top=false"),
            "a stop put a handler that is in no module on top: {}",
            r.stdout
        );
    }

    let r = spawn_child("relaunch_after_replacement");
    assert!(
        r.marker.contains("signal=11"),
        "not reported: {:?}",
        r.marker
    );
    assert!(r.ran("host_ran"));

    #[cfg(target_arch = "x86_64")]
    {
        let r = spawn_child("unloaded_before_check");
        assert_eq!(r.code, Some(ACCESS_VIOLATION), "{}", r.stderr);
        assert!(
            r.marker.contains("signal=11"),
            "not reported: {:?}",
            r.marker
        );
        assert!(r.ran("behind_ran"), "the filter behind the SDK was dropped");

        let r = spawn_child("unloaded_after_check");
        assert_eq!(
            r.code,
            Some(ACCESS_VIOLATION),
            "ran freed code: {:?} {}",
            r.code,
            r.stderr
        );
        assert!(
            r.marker.contains("signal=11"),
            "not reported: {:?}",
            r.marker
        );
        assert!(
            r.ran("behind_ran"),
            "the filter behind the SDK was not reached"
        );
    }

    // CRT hooks.
    let r = spawn_child("iph_replaced");
    assert_eq!(r.code, Some(SURVIVED as u32), "{}", r.stderr);
    assert!(
        r.stdout
            .contains("IPH rc=-1 host_calls=1 saw_marker=1 marker_after=false"),
        "{}",
        r.stdout
    );

    let r = spawn_child("iph_chain_to_ours");
    assert_eq!(r.code, Some(SURVIVED as u32), "{} {}", r.stdout, r.stderr);
    assert!(
        r.stdout.contains("IPH rc=-1 host_calls=1 saw_marker=1"),
        "{}",
        r.stdout
    );
    assert!(
        r.ran("behind_ran"),
        "the original previous handler was lost"
    );

    let r = spawn_child("iph_adopted_chain_ends_process");
    assert_eq!(r.code, Some(FAST_FAIL), "{} {}", r.stdout, r.stderr);
    assert!(
        r.marker.contains("signal=") && !r.marker.is_empty(),
        "not reported: {:?}",
        r.marker
    );
    assert_eq!(r.count("host_ran"), 1);

    let r = spawn_child("purecall_replaced");
    assert_eq!(r.code, Some(FAST_FAIL), "{}", r.stderr);
    assert!(
        r.marker.contains("signal=6"),
        "not reported: {:?}",
        r.marker
    );
    assert!(r.ran("host_ran"));

    let r = spawn_child("abort_replaced");
    assert_eq!(r.code, Some(SURVIVED as u32), "{} {}", r.stdout, r.stderr);
    assert!(
        r.marker.contains("signal=6"),
        "not reported: {:?}",
        r.marker
    );
    assert!(r.ran("host_ran"));

    let r = spawn_child("unselected_hooks");
    assert_eq!(r.code, Some(SURVIVED as u32), "{} {}", r.stdout, r.stderr);
    assert!(
        r.stdout.contains("SLOTS iph=true purecall=true abort=true"),
        "the check installed a hook that was not selected: {}",
        r.stdout
    );
}
