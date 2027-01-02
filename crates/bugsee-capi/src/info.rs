//! The calls about the library itself.

use core::ffi::c_char;

use crate::error::copy_last_error;
use crate::guard::guard;

/// The ABI this library implements: `(major << 16) | minor`.
pub const ABI_VERSION: u32 = 0x0001_0000;

/// The SDK's release version, for display.
const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");

/// The names of the status values, with their numbers.
const STATUS_NAMES: [(i32, &str); 21] = [
    (0, "OK\0"),
    (1, "NOT_LAUNCHED\0"),
    (2, "NOOP\0"),
    (3, "ALREADY_LAUNCHED\0"),
    (4, "DROPPED\0"),
    (5, "DEGRADED\0"),
    (6, "FALLBACK\0"),
    (7, "TRUNCATED\0"),
    (-1, "INVALID_ARGUMENT\0"),
    (-2, "INVALID_HANDLE\0"),
    (-3, "INVALID_STATE\0"),
    (-4, "ABI_MISMATCH\0"),
    (-5, "UNSUPPORTED\0"),
    (-6, "UNKNOWN_KEY\0"),
    (-7, "TYPE_MISMATCH\0"),
    (-8, "LIMIT_EXCEEDED\0"),
    (-9, "TIMEOUT\0"),
    (-10, "IO\0"),
    (-11, "REENTRANT\0"),
    (-12, "PANIC\0"),
    (-13, "INTERNAL\0"),
];

pub(crate) fn status_name(status: i32) -> &'static str {
    STATUS_NAMES
        .iter()
        .find(|(value, _)| *value == status)
        .map_or("UNKNOWN\0", |(_, name)| name)
}

/// The ABI version of this library.
#[no_mangle]
pub extern "C" fn bugsee_abi_version() -> u32 {
    ABI_VERSION
}

/// The release version, a static NUL-terminated string.
#[no_mangle]
pub extern "C" fn bugsee_version() -> *const c_char {
    VERSION.as_ptr().cast()
}

/// Whether this build implements a `BUGSEE_CAP_*` capability. A capability is
/// claimed when all of what it names works: `bugsee_options_get` does, but
/// `BUGSEE_CAP_OPTIONS_READBACK` stays 0 until the options in effect can be read
/// back too (`bugsee_get_info`).
#[no_mangle]
pub extern "C" fn bugsee_has_capability(capability: i32) -> i32 {
    const NATIVE_CRASH: i32 = 1;
    const EARLY_START: i32 = 3;
    const BUILTIN_TRANSPORT: i32 = 31;
    match capability {
        // The handlers exist for Unix and Windows; elsewhere there is a stub.
        NATIVE_CRASH => i32::from(cfg!(any(unix, windows))),
        EARLY_START | BUILTIN_TRANSPORT => 1,
        _ => 0,
    }
}

/// The name of a status value, `"UNKNOWN"` for a value this library does not know.
#[no_mangle]
pub extern "C" fn bugsee_status_name(status: i32) -> *const c_char {
    status_name(status).as_ptr().cast()
}

/// Copies the message of the calling thread's last failure into `buf`; the
/// return value is its length, 0 when the thread has had none.
///
/// # Safety
///
/// `buf` must be NULL or point to at least `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn bugsee_last_error(buf: *mut c_char, cap: usize) -> usize {
    // SAFETY: forwarded from the caller's promise.
    guard(0, || unsafe { copy_last_error(buf, cap) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    fn name(status: i32) -> &'static str {
        // SAFETY: the pointer is to a static NUL-terminated string.
        unsafe { CStr::from_ptr(bugsee_status_name(status)) }
            .to_str()
            .unwrap()
    }

    #[test]
    fn status_names_cover_the_header() {
        assert_eq!(name(0), "OK");
        assert_eq!(name(-5), "UNSUPPORTED");
        assert_eq!(name(-13), "INTERNAL");
        assert_eq!(name(7), "TRUNCATED");
        assert_eq!(name(8), "UNKNOWN");
        assert_eq!(name(i32::MIN), "UNKNOWN");
    }

    #[test]
    fn version_is_static_text() {
        // SAFETY: as above.
        let v = unsafe { CStr::from_ptr(bugsee_version()) }
            .to_str()
            .unwrap();
        assert_eq!(v, env!("CARGO_PKG_VERSION"));
        assert_eq!(bugsee_abi_version(), 0x0001_0000);
    }

    #[test]
    fn capabilities() {
        let claimed: Vec<i32> = (-2..64)
            .filter(|c| bugsee_has_capability(*c) == 1)
            .collect();
        assert_eq!(claimed, [1, 3, 31]);
        assert_eq!(bugsee_has_capability(i32::MAX), 0);
    }
}
