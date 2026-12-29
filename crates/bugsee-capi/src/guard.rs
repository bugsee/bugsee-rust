//! The panic boundary of the C interface.

use std::panic::{catch_unwind, AssertUnwindSafe};

/// Runs `body` and returns its value, or `on_panic` if it panicked. No panic
/// leaves a function of this library: C has no way to catch one, and an unwind
/// into a C frame is undefined behaviour.
#[inline]
pub(crate) fn guard<T>(on_panic: T, body: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(body)).unwrap_or_else(|payload| {
        let what = payload
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("not a text");
        crate::error::set_last_error(&format!(
            "a panic was contained at the boundary of the library: {what}"
        ));
        on_panic
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_becomes_the_neutral_value_and_a_message() {
        std::panic::set_hook(Box::new(|_| {}));
        assert_eq!(guard(-12, || -> i32 { panic!("boom") }), -12);
        assert_eq!(
            guard(-12, || -> i32 { panic!("{}", String::from("formatted")) }),
            -12
        );
        assert_eq!(guard(7, || 8), 8);
        let mut buf = [0 as core::ffi::c_char; 128];
        // SAFETY: `buf` has 128 writable bytes.
        let n = unsafe { crate::error::copy_last_error(buf.as_mut_ptr(), buf.len()) };
        // SAFETY: the library wrote a NUL-terminated string of `n` bytes into `buf`.
        let text = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }
            .to_str()
            .unwrap();
        assert_eq!(text.len(), n);
        assert!(text.ends_with("formatted"), "{text}");
        let _ = std::panic::take_hook();
    }
}
