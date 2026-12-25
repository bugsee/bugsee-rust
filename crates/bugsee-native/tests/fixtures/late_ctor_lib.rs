//
//  late_ctor_lib.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The fixture library of the initialiser case of `crash_late_library.rs`: it
//! crashes as it is loaded, in an initialiser (Apple only: the Windows loader
//! swallows a fault in `DllMain` and fails the load instead). A separate library
//! from `late_lib.rs` because one with an initialiser is not unloaded by every
//! loader, and that library is also the unload fixture.

/// Fault inside this library: a write to an unmapped address.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn bugsee_late_crash() {
    // SAFETY: deliberately not: this is the crash.
    unsafe { std::ptr::write_volatile(std::hint::black_box(8usize) as *mut u8, 1) };
}

/// Loading crashes, before the loader returns to the host.
#[cfg(target_vendor = "apple")]
extern "C" fn init() {
    bugsee_late_crash();
}

#[cfg(target_vendor = "apple")]
#[used]
#[unsafe(link_section = "__DATA,__mod_init_func")]
static INIT: extern "C" fn() = init;
