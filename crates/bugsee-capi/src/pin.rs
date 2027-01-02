//! Keeps the module that holds this library in the process.
//!
//! What the library keeps (and the threads and handlers of later calls) lives in
//! its own data and code, and some hosts unload a library behind the program's
//! back: PHP's FFI closes it when the last object that refers to it goes. The
//! header asks a host not to unload after the first call of a function that
//! returns a status; this makes that hold for the functions that are built.

use std::sync::atomic::{AtomicU8, Ordering};

static PIN: AtomicU8 = AtomicU8::new(0);

/// How many refusals of the loader are asked again. Where the code is part of the
/// program the loader may refuse every time, and there is nothing to hold.
const ATTEMPTS: u8 = 8;
const PINNED: u8 = u8::MAX;

/// Pins the module, once it has worked. Not for a signal handler or the fatal
/// path: it calls the loader. Racing callers (and a child forked in the middle) may
/// do it twice, which is harmless, and none of them can be left waiting for another.
pub(crate) fn pin_library() {
    attempt(&PIN, || {
        platform::pin(pin_library as fn() as *const core::ffi::c_void)
    });
}

/// Runs `pin` unless it already worked or was refused too often. The state counts
/// the refusals.
fn attempt(state: &AtomicU8, pin: impl FnOnce() -> bool) {
    let refused = state.load(Ordering::Acquire);
    if refused >= ATTEMPTS {
        return;
    }
    if pin() {
        state.store(PINNED, Ordering::Release);
    } else {
        // Loses to a racing success, never undoes it.
        let _ = state.compare_exchange(refused, refused + 1, Ordering::AcqRel, Ordering::Acquire);
    }
}

#[cfg(unix)]
mod platform {
    use core::ffi::c_void;

    /// `dlopen` of the module itself with `RTLD_NODELETE`; `RTLD_NOLOAD` so that
    /// nothing is ever loaded by it. Where the code is part of the program (the
    /// static object linked into it) there is nothing to unload and a refusal of
    /// the loader changes nothing.
    pub(super) fn pin(address: *const c_void) -> bool {
        // SAFETY: `Dl_info` is plain pointers, which zero is valid for.
        let mut info: libc::Dl_info = unsafe { core::mem::zeroed() };
        // SAFETY: an address of this module and room for the answer.
        if unsafe { libc::dladdr(address.cast_mut().cast(), &mut info) } == 0
            || info.dli_fname.is_null()
        {
            return false;
        }
        // SAFETY: a NUL-terminated name from the loader. The handle is kept for
        // the life of the process on purpose.
        unsafe {
            let handle = libc::dlopen(
                info.dli_fname,
                libc::RTLD_LAZY | libc::RTLD_NOLOAD | libc::RTLD_NODELETE,
            );
            if handle.is_null() {
                // Reading it clears it: a host that asks `dlerror` later must not
                // be told of this.
                libc::dlerror();
            }
            !handle.is_null()
        }
    }
}

#[cfg(windows)]
mod platform {
    use core::ffi::c_void;

    const GET_MODULE_HANDLE_EX_FLAG_PIN: u32 = 0x1;
    const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x4;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleExW(flags: u32, address: *const u16, module: *mut *mut c_void) -> i32;
    }

    pub(super) fn pin(address: *const c_void) -> bool {
        let mut module = core::ptr::null_mut();
        // SAFETY: with FROM_ADDRESS the "name" is an address inside the module.
        unsafe {
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                address.cast(),
                &mut module,
            ) != 0
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod platform {
    pub(super) fn pin(_address: *const core::ffi::c_void) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_pin_that_worked_is_remembered_and_refusals_are_bounded() {
        let state = AtomicU8::new(0);
        let mut calls = 0;
        for answer in [false, false, true, false, false] {
            attempt(&state, || {
                calls += 1;
                answer
            });
        }
        assert_eq!((calls, state.load(Ordering::Relaxed)), (3, PINNED));

        let state = AtomicU8::new(0);
        let mut calls = 0;
        for _ in 0..3 * ATTEMPTS {
            attempt(&state, || {
                calls += 1;
                false
            });
        }
        assert_eq!(calls, ATTEMPTS);
    }

    // On ELF the loader does not find a test program by the name it was run as; there
    // the load test and the PHP check pin the real shared library.
    #[cfg(any(target_vendor = "apple", windows))]
    #[test]
    fn the_module_can_be_pinned() {
        assert!(platform::pin(
            pin_library as fn() as *const core::ffi::c_void
        ));
    }
}
