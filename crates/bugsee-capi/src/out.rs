//! Helpers for the out-parameters of the header: every out-parameter that is not NULL
//! is written on every return, with a neutral value where the call has nothing to give.

use core::ffi::c_char;
use std::time::{SystemTime, UNIX_EPOCH};

/// Writes `value` through `ptr` unless it is NULL.
///
/// # Safety
///
/// `ptr` must be NULL or valid for a write of one `T`.
#[inline]
pub(crate) unsafe fn put<T>(ptr: *mut T, value: T) {
    if !ptr.is_null() {
        // SAFETY: not NULL, and valid for a write by the caller's promise.
        unsafe { ptr.write(value) };
    }
}

/// Makes the buffer the empty string, when there is room for the NUL.
///
/// # Safety
///
/// `buf` must be NULL or valid for `cap` bytes of writes.
#[inline]
pub(crate) unsafe fn nul(buf: *mut c_char, cap: usize) {
    if !buf.is_null() && cap > 0 {
        // SAFETY: not NULL and at least one byte is writable.
        unsafe { buf.write(0) };
    }
}

/// Milliseconds since the Unix epoch.
pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_unless_null() {
        let mut v = 7u32;
        // SAFETY: `v` is valid for a write; NULL is allowed.
        unsafe {
            put(&mut v, 0);
            put(core::ptr::null_mut::<u32>(), 1);
        }
        assert_eq!(v, 0);
        let mut b = [0x55 as c_char; 2];
        // SAFETY: two writable bytes; the empty-capacity and NULL cases write nothing.
        unsafe {
            nul(b.as_mut_ptr(), 0);
            assert_eq!(b[0], 0x55);
            nul(core::ptr::null_mut(), 5);
            nul(b.as_mut_ptr(), 2);
        }
        assert_eq!(b[0], 0);
    }

    #[test]
    fn the_clock_is_the_unix_clock() {
        assert!(now_ms() > 1_700_000_000_000);
    }
}
