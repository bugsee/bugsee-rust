//! Text, bytes and paths as the header passes them: a pointer and a byte length.

use core::ffi::{c_char, CStr};
use std::path::PathBuf;

use crate::status::{Fail, OK, TRUNCATED};
use crate::types::BugseeStatus;

/// The length that means "NUL-terminated: measure it yourself" (`BUGSEE_NTS`).
pub(crate) const NTS: usize = usize::MAX;

/// The bytes of a `const char *` parameter that must be there. NULL is refused
/// whatever the length says.
///
/// # Safety
///
/// `ptr` must be NULL, or valid for reads of `len` bytes (with `len` of [`NTS`]:
/// up to and including a NUL), for as long as `'a`.
pub(crate) unsafe fn input<'a>(
    ptr: *const c_char,
    len: usize,
    what: &str,
) -> Result<&'a [u8], Fail> {
    // SAFETY: the caller's promise.
    unsafe { optional(ptr, len, what) }?
        .ok_or_else(|| Fail::invalid(format!("{what} must not be NULL")))
}

/// Like [`input`], with NULL meaning "absent".
///
/// # Safety
///
/// As for [`input`].
pub(crate) unsafe fn optional<'a>(
    ptr: *const c_char,
    len: usize,
    what: &str,
) -> Result<Option<&'a [u8]>, Fail> {
    if ptr.is_null() {
        return Ok(None);
    }
    if len == NTS {
        // SAFETY: NUL-terminated by the caller's promise.
        return Ok(Some(unsafe { CStr::from_ptr(ptr) }.to_bytes()));
    }
    if len > isize::MAX as usize {
        return Err(Fail::invalid(format!("the length of {what} is not a size")));
    }
    // SAFETY: not NULL, and `len` bytes are readable by the caller's promise.
    Ok(Some(unsafe {
        core::slice::from_raw_parts(ptr.cast::<u8>(), len)
    }))
}

/// The text the SDK keeps for `bytes`: each maximal ill-formed UTF-8 sequence and
/// each NUL becomes U+FFFD. Text is never refused for what it holds.
pub(crate) fn lossy(bytes: &[u8]) -> Result<String, Fail> {
    const REPLACEMENT: &str = "\u{fffd}";
    // Measured first, so that the one allocation can fail instead of aborting.
    let mut size = 0usize;
    for chunk in bytes.utf8_chunks() {
        let nuls = chunk.valid().bytes().filter(|&b| b == 0).count();
        let bad = usize::from(!chunk.invalid().is_empty());
        size = size
            .saturating_add(chunk.valid().len())
            .saturating_add((nuls.saturating_mul(2)).saturating_add(bad * REPLACEMENT.len()));
    }
    let mut out = String::new();
    out.try_reserve_exact(size)
        .map_err(|_| Fail::out_of_memory())?;
    for chunk in bytes.utf8_chunks() {
        for (i, part) in chunk.valid().split('\0').enumerate() {
            if i > 0 {
                out.push_str(REPLACEMENT);
            }
            out.push_str(part);
        }
        if !chunk.invalid().is_empty() {
            out.push_str(REPLACEMENT);
        }
    }
    Ok(out)
}

/// A file-system path from its bytes: as they are on Unix, and on Windows UTF-8
/// in which an unpaired surrogate may be written as in WTF-8. An empty path and
/// one with a NUL name no file and are refused.
pub(crate) fn path(bytes: &[u8]) -> Result<PathBuf, Fail> {
    if bytes.is_empty() {
        return Err(Fail::invalid("a path must not be empty"));
    }
    if bytes.contains(&0) {
        return Err(Fail::invalid("a path must not contain a NUL byte"));
    }
    platform_path(bytes)
}

#[cfg(unix)]
fn platform_path(bytes: &[u8]) -> Result<PathBuf, Fail> {
    use std::os::unix::ffi::OsStringExt;
    let mut owned = Vec::new();
    owned
        .try_reserve_exact(bytes.len())
        .map_err(|_| Fail::out_of_memory())?;
    owned.extend_from_slice(bytes);
    Ok(std::ffi::OsString::from_vec(owned).into())
}

#[cfg(windows)]
fn platform_path(bytes: &[u8]) -> Result<PathBuf, Fail> {
    use std::os::windows::ffi::OsStringExt;
    let wide = wtf8_to_wide(bytes)?;
    Ok(std::ffi::OsString::from_wide(&wide).into())
}

/// UTF-16 units of a WTF-8 path. Anything else that is not UTF-8 is refused: a
/// repaired path would name another file. So is a surrogate pair written as two
/// surrogates, which WTF-8 does not allow.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn wtf8_to_wide(bytes: &[u8]) -> Result<Vec<u16>, Fail> {
    let refuse = || Fail::invalid("a path must be UTF-8 (an unpaired surrogate as in WTF-8)");
    let mut wide = Vec::new();
    wide.try_reserve_exact(bytes.len())
        .map_err(|_| Fail::out_of_memory())?;
    let mut rest = bytes;
    let mut high_before = false;
    while !rest.is_empty() {
        let (valid, after) = match std::str::from_utf8(rest) {
            Ok(s) => (s, &rest[rest.len()..]),
            Err(e) => {
                let (valid, after) = rest.split_at(e.valid_up_to());
                (std::str::from_utf8(valid).map_err(|_| refuse())?, after)
            }
        };
        if !valid.is_empty() {
            wide.extend(valid.encode_utf16());
            high_before = false;
        }
        rest = after;
        if rest.is_empty() {
            break;
        }
        // The one thing WTF-8 adds: U+D800 to U+DFFF as three bytes.
        let [0xed, b1 @ 0xa0..=0xbf, b2 @ 0x80..=0xbf, ..] = *rest else {
            return Err(refuse());
        };
        let unit = 0xd000 | (u16::from(b1 & 0x3f) << 6) | u16::from(b2 & 0x3f);
        let is_high = unit < 0xdc00;
        if high_before && !is_high {
            return Err(refuse());
        }
        high_before = is_high;
        wide.push(unit);
        rest = &rest[3..];
    }
    Ok(wide)
}

/// Copies `text` into a caller's buffer: at most `cap` bytes with the NUL, cut
/// between two characters.
///
/// # Safety
///
/// `buf` must be NULL or valid for `cap` bytes of writes.
pub(crate) unsafe fn copy_cut(text: &str, buf: *mut c_char, cap: usize) {
    if buf.is_null() || cap == 0 {
        return;
    }
    let mut n = text.len().min(cap - 1);
    while !text.is_char_boundary(n) {
        n -= 1;
    }
    // SAFETY: `n + 1 <= cap` writable bytes by the caller's promise.
    unsafe {
        core::ptr::copy_nonoverlapping(text.as_ptr(), buf.cast::<u8>(), n);
        buf.add(n).write(0);
    }
}

/// The copy-out of the header: the text in `buf`, its full length in `*out_len`,
/// `TRUNCATED` when it did not fit (a NULL `buf` asks for the length only).
///
/// # Safety
///
/// `buf` must be NULL or valid for `cap` bytes of writes, `out_len` NULL or valid
/// for a write.
pub(crate) unsafe fn copy_out(
    text: &str,
    buf: *mut c_char,
    cap: usize,
    out_len: *mut usize,
) -> Result<BugseeStatus, Fail> {
    if out_len.is_null() {
        return Err(Fail::invalid("out_len must not be NULL"));
    }
    if buf.is_null() && cap > 0 {
        return Err(Fail::invalid("buf is NULL and cap is not 0"));
    }
    // SAFETY: the caller's promises.
    unsafe {
        out_len.write(text.len());
        copy_cut(text, buf, cap);
    }
    Ok(if buf.is_null() || text.len() < cap {
        OK
    } else {
        TRUNCATED
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(ptr: *const c_char, len: usize) -> Result<Option<Vec<u8>>, BugseeStatus> {
        // SAFETY: every caller below passes a pointer that is valid for `len`.
        unsafe { optional(ptr, len, "x") }
            .map(|o| o.map(<[u8]>::to_vec))
            .map_err(|f| f.status)
    }

    #[test]
    fn a_pointer_and_a_length() {
        let bytes: &[u8] = b"ab\0cd\0";
        let p = bytes.as_ptr().cast::<c_char>();
        assert_eq!(read(p, 5), Ok(Some(b"ab\0cd".to_vec())));
        assert_eq!(read(p, 0), Ok(Some(Vec::new())));
        assert_eq!(read(p, NTS), Ok(Some(b"ab".to_vec())));
        assert_eq!(read(core::ptr::null(), 7), Ok(None));
        assert_eq!(read(core::ptr::null(), NTS), Ok(None));
        assert_eq!(read(p, NTS - 1), Err(crate::status::INVALID_ARGUMENT));
        // SAFETY: NULL is allowed.
        let missing = unsafe { input(core::ptr::null(), 0, "x") };
        assert_eq!(missing.unwrap_err().message, "x must not be NULL");
    }

    #[test]
    fn text_is_repaired_not_refused() {
        for (bytes, want) in [
            (&b"plain"[..], "plain"),
            (b"", ""),
            (b"a\0b", "a\u{fffd}b"),
            (b"\0\0", "\u{fffd}\u{fffd}"),
            (b"a\xffb", "a\u{fffd}b"),
            // One U+FFFD for each maximal ill-formed subsequence.
            (b"\xe2\x82", "\u{fffd}"),
            (b"\xc0\xaf", "\u{fffd}\u{fffd}"),
            (b"\xed\xa0\x80", "\u{fffd}\u{fffd}\u{fffd}"),
        ] {
            assert_eq!(lossy(bytes).unwrap(), want, "{bytes:?}");
        }
    }

    #[test]
    fn wtf8_paths() {
        let ok = |b: &[u8]| wtf8_to_wide(b).unwrap();
        assert_eq!(
            ok("a\u{e9}\u{10000}".as_bytes()),
            [0x61, 0xe9, 0xd800, 0xdc00]
        );
        assert_eq!(ok(b"a\xed\xa0\x80b"), [0x61, 0xd800, 0x62]);
        assert_eq!(ok(b"\xed\xbf\xbf"), [0xdfff]);
        assert_eq!(ok(b"\xed\xb0\x80\xed\xa0\x80"), [0xdc00, 0xd800]);
        assert_eq!(ok(b"\xed\xa0\x80\xed\xa0\x80"), [0xd800, 0xd800]);
        for bad in [
            &b"a\xff"[..],
            b"\xed\xa0",
            b"\xc0\xaf",
            // A pair written as two surrogates.
            b"\xed\xa0\x80\xed\xb0\x80",
        ] {
            assert!(wtf8_to_wide(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn paths() {
        assert_eq!(path(b"/tmp/x").unwrap(), std::path::PathBuf::from("/tmp/x"));
        assert!(path(b"").is_err());
        assert!(path(b"a\0b").is_err());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            assert_eq!(path(b"a\xff").unwrap().as_os_str().as_bytes(), b"a\xff");
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            let p = path(b"a\xed\xa0\x80").unwrap();
            assert_eq!(
                p.as_os_str().encode_wide().collect::<Vec<_>>(),
                [0x61, 0xd800]
            );
            assert!(path(b"a\xff").is_err());
        }
    }

    #[test]
    fn copy_out_cuts_between_characters() {
        let run = |cap: usize| {
            let mut buf = [0x55u8; 8];
            let mut len = 99usize;
            // SAFETY: eight writable bytes, and `cap` is at most eight.
            let s = unsafe { copy_out("a\u{e9}b", buf.as_mut_ptr().cast(), cap, &mut len) };
            (s.unwrap(), len, buf)
        };
        assert_eq!(run(5), (OK, 4, *b"a\xc3\xa9b\0UUU"));
        assert_eq!(run(4), (TRUNCATED, 4, *b"a\xc3\xa9\0UUUU"));
        assert_eq!(run(3), (TRUNCATED, 4, *b"a\0UUUUUU"));
        assert_eq!(run(1), (TRUNCATED, 4, *b"\0UUUUUUU"));
        assert_eq!(run(0), (TRUNCATED, 4, *b"UUUUUUUU"));
        let mut len = 0;
        // SAFETY: NULL buffers write nothing.
        unsafe {
            assert_eq!(
                copy_out("ab", core::ptr::null_mut(), 0, &mut len).unwrap(),
                OK
            );
            assert_eq!(len, 2);
            assert!(copy_out("ab", core::ptr::null_mut(), 1, &mut len).is_err());
            assert!(copy_out("ab", core::ptr::null_mut(), 0, core::ptr::null_mut()).is_err());
        }
    }
}
