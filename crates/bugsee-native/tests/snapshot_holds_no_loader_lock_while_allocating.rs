//
//  snapshot_holds_no_loader_lock_while_allocating.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Reading the loaded-module list must not allocate while the loader's lock is held.
//!
//! A host allocator (or a heap profiler) may hold its own lock while it walks the
//! stack through `dl_iterate_phdr`, which takes the loader's lock. If the SDK's
//! walk allocated inside its callback it would hold the loader's lock and wait for
//! the allocator's: the opposite order, so the two threads deadlock and every later
//! `dlopen` in the process hangs with them.
//!
//! The allocator below makes that observable without relying on a race. While the
//! test thread is "armed", every allocation it makes asks a helper thread to run a
//! `dl_iterate_phdr` pass of its own and waits (bounded) for the answer. If the
//! allocating thread holds the loader's lock, the helper cannot get it and the
//! allocation records a violation. Nothing here can hang: the wait has a deadline,
//! and the helper finishes as soon as the lock is released.

// musl's `dl_iterate_phdr` does not hold the loader's lock across its callback, so
// the probe has nothing to observe there.
#![cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(target_env = "musl")
))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

thread_local! {
    /// Set on the test thread around the call under test. Const-initialised with no
    /// destructor, so reading it never allocates.
    static ARMED: Cell<bool> = const { Cell::new(false) };
}

/// Requests made to the helper, and requests it has answered.
static ASKED: AtomicU64 = AtomicU64::new(0);
static ANSWERED: AtomicU64 = AtomicU64::new(0);
static HELPER_UP: AtomicBool = AtomicBool::new(false);
static VIOLATION: AtomicBool = AtomicBool::new(false);
static CHECKS: AtomicU64 = AtomicU64::new(0);

struct Probe;

unsafe impl GlobalAlloc for Probe {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        check_loader_lock_is_free();
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        check_loader_lock_is_free();
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Probe = Probe;

fn check_loader_lock_is_free() {
    if !ARMED.try_with(Cell::get).unwrap_or(false) || VIOLATION.load(Ordering::Relaxed) {
        return;
    }
    // Disarm while asking, so the check cannot recurse into itself.
    ARMED.with(|a| a.set(false));
    CHECKS.fetch_add(1, Ordering::Relaxed);
    let ticket = ASKED.fetch_add(1, Ordering::AcqRel) + 1;
    let deadline = Instant::now() + Duration::from_secs(5);
    while ANSWERED.load(Ordering::Acquire) < ticket {
        if Instant::now() >= deadline {
            VIOLATION.store(true, Ordering::Release);
            return; // stays disarmed
        }
        std::thread::yield_now();
    }
    ARMED.with(|a| a.set(true));
}

extern "C" fn nothing(
    _: *mut libc::dl_phdr_info,
    _: libc::size_t,
    _: *mut libc::c_void,
) -> libc::c_int {
    1
}

fn start_helper() {
    std::thread::spawn(|| {
        HELPER_UP.store(true, Ordering::Release);
        let mut served = 0;
        loop {
            let asked = ASKED.load(Ordering::Acquire);
            if served < asked {
                // Blocks for as long as another thread holds the loader's lock.
                unsafe { libc::dl_iterate_phdr(Some(nothing), core::ptr::null_mut()) };
                served = asked;
                ANSWERED.store(served, Ordering::Release);
            } else {
                std::thread::sleep(Duration::from_micros(50));
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while !HELPER_UP.load(Ordering::Acquire) {
        assert!(Instant::now() < deadline, "helper thread did not start");
        std::thread::yield_now();
    }
}

/// Run `f` with the probe armed; returns its result.
fn armed<T>(f: impl FnOnce() -> T) -> T {
    ARMED.with(|a| a.set(true));
    let out = f();
    ARMED.with(|a| a.set(false));
    out
}

extern "C" fn allocating(
    _: *mut libc::dl_phdr_info,
    _: libc::size_t,
    _: *mut libc::c_void,
) -> libc::c_int {
    let v: Vec<u8> = Vec::with_capacity(64);
    std::hint::black_box(&v);
    1
}

#[test]
fn the_snapshot_allocates_only_outside_the_loaders_lock() {
    start_helper();

    // The probe itself: an allocation made inside a walk's callback is caught, so
    // a pass below means something.
    armed(|| unsafe { libc::dl_iterate_phdr(Some(allocating), core::ptr::null_mut()) });
    assert!(
        VIOLATION.swap(false, Ordering::SeqCst),
        "the probe did not notice an allocation inside a walk"
    );

    // The code under test.
    let before = CHECKS.load(Ordering::Relaxed);
    let modules = armed(bugsee_native::snapshot_modules_for_test);
    assert!(
        !VIOLATION.load(Ordering::SeqCst),
        "snapshot_modules allocated while the loader's lock was held"
    );
    assert!(
        CHECKS.load(Ordering::Relaxed) > before,
        "the snapshot allocated nothing, so nothing was checked"
    );
    assert!(!modules.is_empty());
}
