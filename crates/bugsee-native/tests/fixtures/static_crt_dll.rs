//
//  static_crt_dll.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The fixture DLL of `crash_static_crt_windows.rs`: a `cdylib` built with
//! `-C target-feature=+crt-static`, so it carries its own copy of the C runtime
//! (the `/MT` model) and none of its `abort`, `signal`, invalid-parameter or
//! purecall state is the host process's. Compiled by the test with `rustc`.

const SIGABRT: i32 = 22;
const SIG_DFL: usize = 0;
const CALL_REPORTFAULT: u32 = 0x2;

unsafe extern "C" {
    fn abort() -> !;
    fn raise(sig: i32) -> i32;
    fn signal(sig: i32, handler: usize) -> usize;
    fn _close(fd: i32) -> i32;
    fn _purecall() -> i32;
    fn _set_abort_behavior(flags: u32, mask: u32) -> u32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn RaiseException(code: u32, flags: u32, nargs: u32, args: *const usize);
}

/// The `SIGABRT` disposition of THIS copy of the CRT (and put back as it was).
#[unsafe(no_mangle)]
pub extern "C" fn dll_sigabrt_disposition() -> usize {
    // SAFETY: CRT calls; the disposition is restored.
    unsafe {
        let prev = signal(SIGABRT, SIG_DFL);
        signal(SIGABRT, prev);
        prev
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn dll_abort() {
    // SAFETY: deliberately aborting.
    unsafe { abort() }
}

#[unsafe(no_mangle)]
pub extern "C" fn dll_raise_sigabrt() {
    // SAFETY: deliberately raising; the default action ends the process.
    unsafe { raise(SIGABRT) };
}

/// A CRT call with a bad argument: this copy's invalid-parameter handler runs.
#[unsafe(no_mangle)]
pub extern "C" fn dll_invalid_parameter() {
    // SAFETY: deliberately invalid.
    unsafe { _close(-1) };
}

#[unsafe(no_mangle)]
pub extern "C" fn dll_purecall() {
    // SAFETY: deliberately aborting.
    unsafe { _purecall() };
}

/// `abort()` after the fast-fail is switched off for this copy of the CRT (as a
/// host does to suppress the Windows Error Reporting dialog).
#[unsafe(no_mangle)]
pub extern "C" fn dll_abort_without_fastfail() {
    // SAFETY: deliberately aborting.
    unsafe {
        _set_abort_behavior(0, CALL_REPORTFAULT);
        abort()
    }
}

/// An ordinary SEH exception raised from the DLL: it reaches the unhandled filter
/// whatever CRT the DLL has (the control case).
#[unsafe(no_mangle)]
pub extern "C" fn dll_raise_access_violation() {
    // The shape of a real access violation: write access, address 0.
    let info = [1usize, 0];
    // SAFETY: deliberately raising; `info` outlives the call.
    unsafe { RaiseException(0xC000_0005, 0, 2, info.as_ptr()) };
}
