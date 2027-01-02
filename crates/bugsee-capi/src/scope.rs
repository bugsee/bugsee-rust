//! The user identifier and the attributes reports carry.

use core::ffi::c_char;

use bugsee::__host::{self, OverLimit, MAX_TOTAL, MAX_VALUE};
use serde_json::{Map, Value};

use crate::exports::call;
use crate::options::repair_surrogates;
use crate::status::{Fail, DEGRADED, LIMIT_EXCEEDED, NOOP, OK};
use crate::text;
use crate::types::*;

/// The most of a user identifier that is kept, in bytes. The session's saved
/// scope has a size limit of its own, and an identifier that outgrew it would
/// take the attributes with it. The call only answers `OK`, so the rest is cut.
const MAX_IDENTIFIER: usize = 1024;

/// `text`, cut to at most `limit` bytes between two characters.
fn cut(mut text: String, limit: usize) -> String {
    if text.len() > limit {
        let end = (0..=limit).rev().find(|&i| text.is_char_boundary(i));
        text.truncate(end.unwrap_or(0));
    }
    text
}

const VALUE_TEXT: i32 = 1;
const VALUE_JSON: i32 = 2;
/// The deepest JSON kept as JSON. The files a value is saved in add their own
/// levels, and a parser gives up at 128: a value that deep would take what is
/// saved beside it with it.
const MAX_DEPTH: usize = 100;

fn deeper_than(value: &Value, levels: usize) -> bool {
    match value {
        Value::Array(items) => levels == 0 || items.iter().any(|v| deeper_than(v, levels - 1)),
        Value::Object(map) => levels == 0 || map.values().any(|v| deeper_than(v, levels - 1)),
        _ => false,
    }
}

/// An attribute key: there, and not empty.
///
/// # Safety
///
/// As for [`text::input`].
unsafe fn key_bytes<'a>(key: *const c_char, len: usize) -> Result<&'a [u8], Fail> {
    // SAFETY: the caller's promise.
    let key = unsafe { text::input(key, len, "key") }?;
    if key.is_empty() {
        return Err(Fail::invalid("key must not be empty"));
    }
    Ok(key)
}

fn over(what: &str, limit: usize) -> Fail {
    Fail::new(
        LIMIT_EXCEEDED,
        format!("{what} take more than {limit} bytes"),
    )
}

/// Each NUL of each string and key becomes U+FFFD, as in plain text.
fn without_nul(value: Value) -> Value {
    let clean = |s: String| {
        if s.contains('\0') {
            s.replace('\0', "\u{fffd}")
        } else {
            s
        }
    };
    match value {
        Value::String(s) => Value::String(clean(s)),
        Value::Array(items) => Value::Array(items.into_iter().map(without_nul).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (clean(k), without_nul(v)))
                .collect::<Map<_, _>>(),
        ),
        other => other,
    }
}

/// The value an attribute keeps, and whether JSON had to be stored as text.
fn attribute_value(bytes: &[u8], value_type: i32) -> Result<(Value, bool), Fail> {
    match value_type {
        VALUE_TEXT | VALUE_JSON => {}
        _ => return Err(Fail::invalid(format!("unknown value type {value_type}"))),
    }
    if bytes.len() > MAX_VALUE {
        return Err(over("the bytes of the value", MAX_VALUE));
    }
    let text = text::lossy(bytes)?;
    if value_type == VALUE_TEXT {
        return Ok((Value::String(text), false));
    }
    match serde_json::from_str(&repair_surrogates(text.clone())?) {
        Ok(value) if !deeper_than(&value, MAX_DEPTH) => Ok((without_nul(value), false)),
        _ => Ok((Value::String(text), true)),
    }
}

/// See the header.
///
/// # Safety
///
/// `identifier` must be NULL or valid for `identifier_len` bytes (or
/// NUL-terminated, with `BUGSEE_NTS`).
#[no_mangle]
pub unsafe extern "C" fn bugsee_set_user_identifier(
    identifier: *const c_char,
    identifier_len: usize,
) -> BugseeStatus {
    call("bugsee_set_user_identifier", || {
        // SAFETY: the caller's promise.
        let bytes = unsafe { text::optional(identifier, identifier_len, "identifier") }?;
        // An empty identifier names nobody, as NULL does.
        let user = match bytes {
            Some(bytes) if !bytes.is_empty() => {
                // Whatever is beyond this cannot be kept, so is not converted.
                let bytes = &bytes[..bytes.len().min(MAX_IDENTIFIER + 4)];
                Some(cut(text::lossy(bytes)?, MAX_IDENTIFIER))
            }
            _ => None,
        };
        __host::set_user_identifier(user);
        Ok(OK)
    })
}

/// See the header.
///
/// # Safety
///
/// `key` and `value` must be NULL or valid for their lengths (or NUL-terminated,
/// with `BUGSEE_NTS`).
#[no_mangle]
pub unsafe extern "C" fn bugsee_set_attribute(
    key: *const c_char,
    key_len: usize,
    value: *const c_char,
    value_len: usize,
    value_type: i32,
) -> BugseeStatus {
    call("bugsee_set_attribute", || {
        // SAFETY: the caller's promises.
        let (key, value) = unsafe {
            (
                key_bytes(key, key_len)?,
                text::input(value, value_len, "value")?,
            )
        };
        let (value, as_text) = attribute_value(value, value_type)?;
        let all = || over("the keys and values of all attributes", MAX_TOTAL);
        // A key that could never fit is not worth copying.
        if key.len() > MAX_TOTAL {
            return Err(all());
        }
        if __host::stored_len(&value) > MAX_VALUE {
            return Err(over("the bytes of the value as stored", MAX_VALUE));
        }
        __host::set_attribute(&text::lossy(key)?, value).map_err(|OverLimit| all())?;
        Ok(if as_text { DEGRADED } else { OK })
    })
}

/// See the header.
///
/// # Safety
///
/// `key` must be NULL or valid for `key_len` bytes (or NUL-terminated, with
/// `BUGSEE_NTS`).
#[no_mangle]
pub unsafe extern "C" fn bugsee_clear_attribute(
    key: *const c_char,
    key_len: usize,
) -> BugseeStatus {
    call("bugsee_clear_attribute", || {
        // SAFETY: the caller's promise.
        let key = unsafe { key_bytes(key, key_len) }?;
        // Nothing this long was ever set.
        if key.len() > MAX_TOTAL {
            return Ok(if __host::storage().is_some() {
                NOOP
            } else {
                OK
            });
        }
        Ok(if __host::clear_attribute(&text::lossy(key)?) {
            NOOP
        } else {
            OK
        })
    })
}

/// See the header.
#[no_mangle]
pub extern "C" fn bugsee_clear_attributes() -> BugseeStatus {
    call("bugsee_clear_attributes", || {
        __host::clear_attributes();
        Ok(OK)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::INVALID_ARGUMENT;
    use serde_json::json;

    fn stored(bytes: &[u8], value_type: i32) -> (Value, bool) {
        attribute_value(bytes, value_type).unwrap()
    }

    fn refused(bytes: &[u8], value_type: i32) -> BugseeStatus {
        attribute_value(bytes, value_type).unwrap_err().status
    }

    #[test]
    fn values_as_they_are_stored() {
        assert_eq!(stored(b"[1]", VALUE_TEXT), (json!("[1]"), false));
        assert_eq!(stored(b" [1] ", VALUE_JSON), (json!([1]), false));
        assert_eq!(stored(b"[1", VALUE_JSON), (json!("[1"), true));
        assert_eq!(
            stored(b"a\xffb\0", VALUE_TEXT).0,
            json!("a\u{fffd}b\u{fffd}")
        );
        assert_eq!(
            stored(br#"{"a\u0000": ["\udcff\u0000"]}"#, VALUE_JSON),
            (json!({"a\u{fffd}": ["\u{fffd}\u{fffd}"]}), false)
        );
    }

    #[test]
    fn json_too_deep_for_the_saved_file_is_kept_as_text() {
        let nested = |n: usize| "[".repeat(n) + &"]".repeat(n);
        assert!(!stored(nested(MAX_DEPTH).as_bytes(), VALUE_JSON).1);
        assert!(stored(nested(MAX_DEPTH + 1).as_bytes(), VALUE_JSON).1);
    }

    #[test]
    fn a_long_identifier_is_cut_between_characters() {
        assert_eq!(cut("abc".into(), 3), "abc");
        assert_eq!(cut("abé".into(), 3), "ab");
        assert_eq!(cut("x".repeat(5000), MAX_IDENTIFIER).len(), MAX_IDENTIFIER);
    }

    #[test]
    fn what_is_refused() {
        assert_eq!(refused(b"x", 0), INVALID_ARGUMENT);
        assert_eq!(refused(b"x", 3), INVALID_ARGUMENT);
        assert_eq!(refused(&[b'x'; 1025], VALUE_TEXT), LIMIT_EXCEEDED);
        assert_eq!(refused(&[b' '; 1025], VALUE_JSON), LIMIT_EXCEEDED);
        assert!(attribute_value(&[b'x'; 1024], VALUE_TEXT).is_ok());
    }
}
