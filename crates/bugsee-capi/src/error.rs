//! The message of the calling thread's last failure.

use std::cell::RefCell;

use crate::types::{BugseeStatus, UNSUPPORTED};

thread_local! {
    static LAST_ERROR: RefCell<String> = const { RefCell::new(String::new()) };
}

/// Records the message of a failure for the calling thread.
pub(crate) fn set_last_error(message: &str) {
    crate::old_glibc::before_thread_state();
    // A thread that is already being torn down has no slot any more: the message
    // is then lost, which is all that can be done.
    let _ = LAST_ERROR.try_with(|slot| {
        if let Ok(mut slot) = slot.try_borrow_mut() {
            slot.clear();
            slot.push_str(message);
        }
    });
}

/// The answer of a function that is declared and exported but not built yet.
pub(crate) fn unsupported(function: &str) -> BugseeStatus {
    set_last_error(&format!("{function} is not available in this build yet"));
    UNSUPPORTED
}

/// Copies the calling thread's message into `buf` the way the header says: at
/// most `cap` bytes with the NUL, cut between two characters, and the full length
/// without the NUL is returned.
///
/// # Safety
///
/// `buf` must be NULL or point to at least `cap` writable bytes.
pub(crate) unsafe fn copy_last_error(buf: *mut core::ffi::c_char, cap: usize) -> usize {
    // Reading registers the destructor just as writing does.
    crate::old_glibc::before_thread_state();
    LAST_ERROR
        .try_with(|slot| {
            let Ok(message) = slot.try_borrow() else {
                return 0;
            };
            if !buf.is_null() && cap > 0 {
                let mut n = message.len().min(cap - 1);
                while !message.is_char_boundary(n) {
                    n -= 1;
                }
                // SAFETY: the caller promises `cap` writable bytes at `buf`, and
                // `n + 1 <= cap`.
                unsafe {
                    core::ptr::copy_nonoverlapping(message.as_ptr(), buf.cast::<u8>(), n);
                    buf.add(n).write(0);
                }
            }
            message.len()
        })
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::c_char;

    fn read(cap: usize) -> (usize, Vec<u8>) {
        let mut buf = vec![0x55u8; cap.max(1)];
        // SAFETY: `buf` has at least `cap` writable bytes.
        let n = unsafe { copy_last_error(buf.as_mut_ptr().cast::<c_char>(), cap) };
        (n, buf)
    }

    #[test]
    fn empty_until_something_fails() {
        std::thread::spawn(|| {
            let (n, buf) = read(4);
            assert_eq!((n, buf[0]), (0, 0));
        })
        .join()
        .unwrap();
    }

    #[test]
    fn a_failure_is_kept_for_its_thread_only() {
        set_last_error("abc");
        assert_eq!(unsupported("bugsee_x"), UNSUPPORTED);
        let (n, buf) = read(64);
        assert_eq!(&buf[..n], b"bugsee_x is not available in this build yet");
        assert_eq!(buf[n], 0);
        std::thread::spawn(|| assert_eq!(read(8).0, 0))
            .join()
            .unwrap();
    }

    #[test]
    fn truncation_cuts_between_characters() {
        set_last_error("a\u{e9}b"); // a, e-acute (2 bytes), b: 4 bytes
        let (n, buf) = read(3); // room for 2 bytes and the NUL
        assert_eq!(n, 4);
        assert_eq!(&buf[..2], b"a\0");
        let (_, buf) = read(4);
        assert_eq!(&buf[..4], "a\u{e9}\0".as_bytes());
        // NULL with a capacity of zero asks for the length only.
        // SAFETY: nothing is written.
        assert_eq!(unsafe { copy_last_error(core::ptr::null_mut(), 0) }, 4);
    }
}
