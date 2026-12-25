//
//  late_lib.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The fixture library of `crash_late_library.rs`: a `cdylib` the test loads AFTER
//! the crash handler is installed, to stand for a plugin, an extension module of an
//! interpreter or a delay-loaded DLL. Compiled by the test with `rustc`.

/// Fault inside this library: a write to an unmapped address.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn bugsee_late_crash() {
    // SAFETY: deliberately not: this is the crash.
    unsafe { std::ptr::write_volatile(std::hint::black_box(8usize) as *mut u8, 1) };
}

/// An address inside this library, to find where it was loaded.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn bugsee_late_anchor() -> usize {
    bugsee_late_anchor as usize
}
