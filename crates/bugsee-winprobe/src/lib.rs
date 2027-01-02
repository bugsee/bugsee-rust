//! Probes of the Windows behaviour the C interface relies on. Test code only:
//! nothing here ships. The results are in `RESULTS.md`.
//!
//! Built as a DLL the test hosts load, and as a Rust library the tests call.

#![cfg(windows)]

pub mod fatal;

use std::ffi::{c_void, OsString};
use std::os::windows::ffi::OsStringExt;
use std::sync::atomic::{AtomicI32, Ordering};

const GET_MODULE_HANDLE_EX_FLAG_PIN: u32 = 0x1;
const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x4;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleExW(flags: u32, address: *const u16, module: *mut *mut c_void) -> i32;
}

static CALLS: AtomicI32 = AtomicI32::new(0);

/// Counts the calls made into this load of the module: a number that starts over
/// shows the module was unloaded and loaded again.
#[no_mangle]
pub extern "C" fn wp_count() -> i32 {
    CALLS.fetch_add(1, Ordering::SeqCst) + 1
}

/// Pins the module that holds this function. Nonzero on success.
#[no_mangle]
pub extern "C" fn wp_pin() -> i32 {
    let mut module = std::ptr::null_mut();
    // SAFETY: the address is a function of this module.
    unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            wp_count as *const () as *const u16,
            &mut module,
        )
    }
}

/// The SDK's early start, with its evidence under `dir`. 1 on success. The early
/// start stays in place until [`wp_stop`] or the end of the process.
///
/// # Safety
/// `dir` is a NUL-terminated UTF-16 string.
#[no_mangle]
pub unsafe extern "C" fn wp_start_early(dir: *const u16) -> i32 {
    // SAFETY: per the contract.
    let dir = unsafe {
        let len = (0..).take_while(|&i| *dir.add(i) != 0).count();
        OsString::from_wide(std::slice::from_raw_parts(dir, len))
    };
    let options = bugsee::LaunchOptions::new("probe").data_dir(dir);
    match bugsee::Bugsee::start_early(&options) {
        Ok(guard) => {
            std::mem::forget(guard);
            1
        }
        Err(e) => {
            eprintln!("early start: {e}");
            0
        }
    }
}

/// Ends the early start.
#[no_mangle]
pub extern "C" fn wp_stop() {
    bugsee::Bugsee::stop();
}
