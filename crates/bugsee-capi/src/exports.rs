//! Every function of the C interface, defined with the type the header declares.
//!
//! Generated shape, maintained by hand: a function appears here exactly when the
//! header declares it, and `scripts/capi-check.sh` fails if the two disagree in
//! name or in type. Until the real behaviour lands each function answers
//! `UNSUPPORTED` (or the neutral value of its return type). The exceptions are
//! the options functions and the clock here, and the five calls in `info.rs`.
//!
//! A function that returns a status and does something goes through [`call`],
//! which also keeps the library loaded from then on. `bugsee_report_fatal` and
//! `bugsee_dispatch_wake` must not: the pinning calls the loader.

use core::ffi::{c_char, c_void};

use crate::error::{set_last_error, unsupported};
use crate::guard::guard;
use crate::options::{Input, Options};
use crate::out::{now_ms, nul, put};
use crate::pin::pin_library;
use crate::status::{answer, Fail, ABI_MISMATCH, DEGRADED, OK, PANIC, UNSUPPORTED};
use crate::text;
use crate::types::*;

/// The body of a function that returns a status.
fn call(function: &str, body: impl FnOnce() -> Result<BugseeStatus, Fail>) -> BugseeStatus {
    guard(PANIC, || {
        pin_library();
        answer(function, body())
    })
}

/// The options behind a handle.
///
/// # Safety
///
/// `options` must be NULL or a live handle from `bugsee_options_new` that no
/// other thread is using, for as long as `'a`.
unsafe fn handle<'a>(options: *mut BugseeOptions) -> Result<&'a mut Options, Fail> {
    // SAFETY: a handle is a boxed `Options` under another type's name.
    unsafe { options.cast::<Options>().as_mut() }
        .ok_or_else(|| Fail::invalid("options must not be NULL"))
}

/// The body of a typed setter.
///
/// # Safety
///
/// `options` as for [`handle`]; `key` as `text::input` asks.
unsafe fn set<'a>(
    function: &str,
    options: *mut BugseeOptions,
    key: *const c_char,
    key_len: usize,
    value: impl FnOnce() -> Result<Input<'a>, Fail>,
) -> BugseeStatus {
    call(function, || {
        // SAFETY: the caller's promises.
        let (options, key) = unsafe { (handle(options)?, text::input(key, key_len, "key")?) };
        options.set(key, value()?)?;
        Ok(OK)
    })
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
///
/// # Safety
///
/// Every pointer that is not NULL must be valid for the write the header describes.
#[no_mangle]
pub unsafe extern "C" fn bugsee_get_info(
    _what: i32,
    _buf: *mut c_char,
    _cap: usize,
    _out_len: *mut usize,
) -> BugseeStatus {
    // SAFETY: the caller promises that its pointers are valid for the writes (see above).
    unsafe {
        nul(_buf, _cap);
        put(_out_len, 0);
    }
    guard(PANIC, || unsupported("bugsee_get_info"))
}

/// See the header.
#[no_mangle]
pub extern "C" fn bugsee_now_ms() -> i64 {
    guard(0, now_ms)
}

/// See the header.
///
/// # Safety
///
/// `out` must be NULL or valid for a write.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_new(
    abi_version: u32,
    out: *mut *mut BugseeOptions,
) -> BugseeStatus {
    // SAFETY: the caller promises that `out` is valid for a write.
    unsafe {
        put(out, core::ptr::null_mut());
    }
    call("bugsee_options_new", || {
        if out.is_null() {
            return Err(Fail::invalid("out must not be NULL"));
        }
        // The minor would select the defaults of that minor; there is only one
        // set so far, and a newer minor gets this library's.
        let (theirs, ours) = (abi_version >> 16, crate::info::ABI_VERSION >> 16);
        if theirs != ours {
            return Err(Fail::new(
                ABI_MISMATCH,
                format!("built for ABI major {theirs}, this library is major {ours}"),
            ));
        }
        let options = Box::into_raw(Box::<Options>::default());
        // SAFETY: not NULL, checked above.
        unsafe { out.write(options.cast()) };
        Ok(OK)
    })
}

/// See the header.
///
/// # Safety
///
/// `options` must be NULL or a handle from `bugsee_options_new` that has not been
/// freed and that no other thread is using.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_free(options: *mut BugseeOptions) {
    guard((), || {
        if !options.is_null() {
            // SAFETY: a boxed `Options`, given up by the caller.
            drop(unsafe { Box::from_raw(options.cast::<Options>()) });
        }
    })
}

/// See the header.
///
/// # Safety
///
/// `options` must be NULL or a live handle no other thread is using; `key` and
/// `value` must be NULL or valid for their lengths (or NUL-terminated, with
/// `BUGSEE_NTS`).
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_string(
    options: *mut BugseeOptions,
    key: *const c_char,
    key_len: usize,
    value: *const c_char,
    value_len: usize,
) -> BugseeStatus {
    // SAFETY: the caller's promises, for the duration of this call.
    unsafe {
        set("bugsee_options_set_string", options, key, key_len, || {
            Ok(Input::Bytes(text::optional(value, value_len, "value")?))
        })
    }
}

/// See the header.
///
/// # Safety
///
/// `options` and `key` as in `bugsee_options_set_string`.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_bool(
    options: *mut BugseeOptions,
    key: *const c_char,
    key_len: usize,
    value: i32,
) -> BugseeStatus {
    // SAFETY: the caller's promises.
    unsafe {
        set("bugsee_options_set_bool", options, key, key_len, || {
            Ok(Input::Bool(value != 0))
        })
    }
}

/// See the header.
///
/// # Safety
///
/// `options` and `key` as in `bugsee_options_set_string`.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_int(
    options: *mut BugseeOptions,
    key: *const c_char,
    key_len: usize,
    value: i64,
) -> BugseeStatus {
    // SAFETY: the caller's promises.
    unsafe {
        set("bugsee_options_set_int", options, key, key_len, || {
            Ok(Input::Int(value))
        })
    }
}

/// See the header.
///
/// # Safety
///
/// `options` and `key` as in `bugsee_options_set_string`.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_double(
    options: *mut BugseeOptions,
    key: *const c_char,
    key_len: usize,
    value: f64,
) -> BugseeStatus {
    // SAFETY: the caller's promises.
    unsafe {
        set("bugsee_options_set_double", options, key, key_len, || {
            Ok(Input::Double(value))
        })
    }
}

/// See the header.
///
/// # Safety
///
/// `options` as in `bugsee_options_set_string`; `json` must be NULL or valid for
/// `json_len` (or NUL-terminated, with `BUGSEE_NTS`); `out_skipped` NULL or valid
/// for a write.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_json(
    options: *mut BugseeOptions,
    json: *const c_char,
    json_len: usize,
    out_skipped: *mut u32,
) -> BugseeStatus {
    // SAFETY: the caller promises that `out_skipped` is valid for a write.
    unsafe {
        put(out_skipped, 0);
    }
    call("bugsee_options_set_json", || {
        // SAFETY: the caller's promises.
        let (options, json) = unsafe { (handle(options)?, text::input(json, json_len, "json")?) };
        let (skipped, first) = options.set_json(json)?;
        // SAFETY: as above.
        unsafe { put(out_skipped, skipped) };
        Ok(match first {
            None => OK,
            Some(fail) => {
                // A note and not a failure, but the header has it name the first.
                set_last_error(&format!(
                    "bugsee_options_set_json: skipped {skipped}, the first: {}",
                    fail.message
                ));
                DEGRADED
            }
        })
    })
}

/// See the header.
///
/// # Safety
///
/// `options` as in `bugsee_options_set_string`; `key` NULL or valid for
/// `key_len`; `buf` NULL or valid for `cap` bytes of writes; `out_len` NULL or
/// valid for a write.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_get(
    options: *const BugseeOptions,
    key: *const c_char,
    key_len: usize,
    buf: *mut c_char,
    cap: usize,
    out_len: *mut usize,
) -> BugseeStatus {
    // SAFETY: the caller promises that its pointers are valid for the writes.
    unsafe {
        nul(buf, cap);
        put(out_len, 0);
    }
    call("bugsee_options_get", || {
        // SAFETY: the caller's promises; the handle is only read.
        let (options, key) = unsafe {
            (
                handle(options.cast_mut())?,
                text::input(key, key_len, "key")?,
            )
        };
        let json = options.get_json(key)?;
        // SAFETY: the caller's promises.
        unsafe { text::copy_out(&json, buf, cap, out_len) }
    })
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_start_early(_options: *const BugseeOptions) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_start_early"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_launch(_options: *const BugseeOptions) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_launch"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_relaunch(_options: *const BugseeOptions) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_relaunch"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_stop() -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_stop"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_flush(_timeout_ms: u32) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_flush"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_shutdown(_timeout_ms: u32) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_shutdown"))
}

/// See the header. Not available yet: answers 0.
#[no_mangle]
pub extern "C" fn bugsee_state() -> i32 {
    guard(0, || 0)
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_pause() -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_pause"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_resume() -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_resume"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_set_termination_flush(_timeout_ms: u32) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_set_termination_flush"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
///
/// # Safety
///
/// Every pointer that is not NULL must be valid for the write the header describes.
#[no_mangle]
pub unsafe extern "C" fn bugsee_storage_status(_out_flags: *mut u32) -> BugseeStatus {
    // SAFETY: the caller promises that its pointers are valid for the writes (see above).
    unsafe {
        put(_out_flags, 0);
    }
    guard(PANIC, || unsupported("bugsee_storage_status"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_delete_data(_flags: u32) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_delete_data"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_register_runtime(
    _name: *const c_char,
    _name_len: usize,
    _version: *const c_char,
    _version_len: usize,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_register_runtime"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_prepare_current_thread() -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_prepare_current_thread"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_set_crash_attachment(
    _name: *const c_char,
    _name_len: usize,
    _path: *const c_char,
    _path_len: usize,
    _mime: *const c_char,
    _mime_len: usize,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_set_crash_attachment"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_report_error(
    _document: *const c_void,
    _document_len: usize,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_report_error"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
///
/// The header promises that this call allocates nothing, uses no thread-local storage and
/// leaves `bugsee_last_error` alone, so it has neither a guard nor a message.
#[no_mangle]
pub extern "C" fn bugsee_report_fatal(
    _document: *const c_void,
    _document_len: usize,
) -> BugseeStatus {
    UNSUPPORTED
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_report_native_error(
    _name: *const c_char,
    _name_len: usize,
    _reason: *const c_char,
    _reason_len: usize,
    _domain: *const c_char,
    _domain_len: usize,
    _skip_frames: u32,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_report_native_error"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_set_user_identifier(
    _identifier: *const c_char,
    _identifier_len: usize,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_set_user_identifier"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_set_attribute(
    _key: *const c_char,
    _key_len: usize,
    _value: *const c_char,
    _value_len: usize,
    _value_type: i32,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_set_attribute"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_clear_attribute(_key: *const c_char, _key_len: usize) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_clear_attribute"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_clear_attributes() -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_clear_attributes"))
}

/// See the header. Not available yet: answers 0.
#[no_mangle]
pub extern "C" fn bugsee_log_enabled(_level: i32) -> i32 {
    guard(0, || 0)
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_log(
    _level: i32,
    _message: *const c_char,
    _message_len: usize,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_log"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_log_from(
    _level: i32,
    _source: i32,
    _tag: *const c_char,
    _tag_len: usize,
    _message: *const c_char,
    _message_len: usize,
    _timestamp_ms: i64,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_log_from"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_event(
    _name: *const c_char,
    _name_len: usize,
    _params: *const c_char,
    _params_len: usize,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_event"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_trace(
    _name: *const c_char,
    _name_len: usize,
    _value: *const c_char,
    _value_len: usize,
    _value_type: i32,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_trace"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_breadcrumb(
    _level: i32,
    _category: *const c_char,
    _category_len: usize,
    _type: *const c_char,
    _type_len: usize,
    _message: *const c_char,
    _message_len: usize,
    _data: *const c_char,
    _data_len: usize,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_breadcrumb"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_network_event(
    _event: *const c_char,
    _event_len: usize,
    _body: *const c_void,
    _body_len: usize,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_network_event"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
///
/// # Safety
///
/// Every pointer that is not NULL must be valid for the write the header describes.
#[no_mangle]
pub unsafe extern "C" fn bugsee_capture_batch(
    _batch: *const c_void,
    _batch_len: usize,
    _out_accepted: *mut u32,
) -> BugseeStatus {
    // SAFETY: the caller promises that its pointers are valid for the writes (see above).
    unsafe {
        put(_out_accepted, 0);
    }
    guard(PANIC, || unsupported("bugsee_capture_batch"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_upload(
    _summary: *const c_char,
    _summary_len: usize,
    _description: *const c_char,
    _description_len: usize,
    _severity: i32,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_upload"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
///
/// # Safety
///
/// Every pointer that is not NULL must be valid for the write the header describes.
#[no_mangle]
pub unsafe extern "C" fn bugsee_report_create(_out: *mut *mut BugseeReport) -> BugseeStatus {
    // SAFETY: the caller promises that its pointers are valid for the writes (see above).
    unsafe {
        put(_out, core::ptr::null_mut());
    }
    guard(PANIC, || unsupported("bugsee_report_create"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_report_submit(_report: *mut BugseeReport) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_report_submit"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_report_discard(_report: *mut BugseeReport) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_report_discard"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
///
/// # Safety
///
/// Every pointer that is not NULL must be valid for the write the header describes.
#[no_mangle]
pub unsafe extern "C" fn bugsee_report_get(
    _report: *mut BugseeReport,
    _field: i32,
    _buf: *mut c_char,
    _cap: usize,
    _out_len: *mut usize,
) -> BugseeStatus {
    // SAFETY: the caller promises that its pointers are valid for the writes (see above).
    unsafe {
        nul(_buf, _cap);
        put(_out_len, 0);
    }
    guard(PANIC, || unsupported("bugsee_report_get"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_report_set(
    _report: *mut BugseeReport,
    _field: i32,
    _value: *const c_char,
    _value_len: usize,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_report_set"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
///
/// # Safety
///
/// Every pointer that is not NULL must be valid for the write the header describes.
#[no_mangle]
pub unsafe extern "C" fn bugsee_report_get_int(
    _report: *mut BugseeReport,
    _field: i32,
    _out: *mut i64,
) -> BugseeStatus {
    // SAFETY: the caller promises that its pointers are valid for the writes (see above).
    unsafe {
        put(_out, 0);
    }
    guard(PANIC, || unsupported("bugsee_report_get_int"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_report_set_int(
    _report: *mut BugseeReport,
    _field: i32,
    _value: i64,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_report_set_int"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_report_add_label(
    _report: *mut BugseeReport,
    _label: *const c_char,
    _label_len: usize,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_report_add_label"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_report_set_attribute(
    _report: *mut BugseeReport,
    _key: *const c_char,
    _key_len: usize,
    _value: *const c_char,
    _value_len: usize,
    _value_type: i32,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_report_set_attribute"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_report_add_attachment(
    _report: *mut BugseeReport,
    _name: *const c_char,
    _name_len: usize,
    _mime: *const c_char,
    _mime_len: usize,
    _data: *const c_void,
    _data_len: usize,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_report_add_attachment"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_report_add_attachment_file(
    _report: *mut BugseeReport,
    _name: *const c_char,
    _name_len: usize,
    _mime: *const c_char,
    _mime_len: usize,
    _path: *const c_char,
    _path_len: usize,
    _flags: u32,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_report_add_attachment_file"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_report_clear_attachments(_report: *mut BugseeReport) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_report_clear_attachments"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_notify(_notice: *const c_char, _notice_len: usize) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_notify"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
///
/// # Safety
///
/// Every pointer that is not NULL must be valid for the write the header describes.
#[no_mangle]
pub unsafe extern "C" fn bugsee_span_start(
    _name: *const c_char,
    _name_len: usize,
    _operation: *const c_char,
    _operation_len: usize,
    _out: *mut *mut BugseeSpan,
) -> BugseeStatus {
    // SAFETY: the caller promises that its pointers are valid for the writes (see above).
    unsafe {
        put(_out, core::ptr::null_mut());
    }
    guard(PANIC, || unsupported("bugsee_span_start"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
///
/// # Safety
///
/// Every pointer that is not NULL must be valid for the write the header describes.
#[no_mangle]
pub unsafe extern "C" fn bugsee_span_start_child(
    _parent: *mut BugseeSpan,
    _name: *const c_char,
    _name_len: usize,
    _operation: *const c_char,
    _operation_len: usize,
    _out: *mut *mut BugseeSpan,
) -> BugseeStatus {
    // SAFETY: the caller promises that its pointers are valid for the writes (see above).
    unsafe {
        put(_out, core::ptr::null_mut());
    }
    guard(PANIC, || unsupported("bugsee_span_start_child"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_span_set(
    _span: *mut BugseeSpan,
    _field: i32,
    _value: *const c_char,
    _value_len: usize,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_span_set"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_span_set_attribute(
    _span: *mut BugseeSpan,
    _key: *const c_char,
    _key_len: usize,
    _value: *const c_char,
    _value_len: usize,
    _value_type: i32,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_span_set_attribute"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_span_finish(_span: *mut BugseeSpan, _status: i32) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_span_finish"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_set_report_handler(
    _slot: i32,
    _fn: BugseeReportHandlerFn,
    _user_data: *mut c_void,
    _mode: i32,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_set_report_handler"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_report_handler_complete(_report: *mut BugseeReport) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_report_handler_complete"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_set_entry_filter(
    _slot: i32,
    _kinds: u32,
    _fn: BugseeEntryFilterFn,
    _user_data: *mut c_void,
    _mode: i32,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_set_entry_filter"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
///
/// # Safety
///
/// Every pointer that is not NULL must be valid for the write the header describes.
#[no_mangle]
pub unsafe extern "C" fn bugsee_entry_get(
    _entry: *mut BugseeEntry,
    _buf: *mut c_char,
    _cap: usize,
    _out_len: *mut usize,
) -> BugseeStatus {
    // SAFETY: the caller promises that its pointers are valid for the writes (see above).
    unsafe {
        nul(_buf, _cap);
        put(_out_len, 0);
    }
    guard(PANIC, || unsupported("bugsee_entry_get"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_entry_set(
    _entry: *mut BugseeEntry,
    _json: *const c_char,
    _json_len: usize,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_entry_set"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_set_event_listener(
    _slot: i32,
    _fn: BugseeEventFn,
    _user_data: *mut c_void,
    _mode: i32,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_set_event_listener"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_set_diagnostic_sink(
    _fn: BugseeDiagnosticFn,
    _user_data: *mut c_void,
    _mode: i32,
    _max_level: i32,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_set_diagnostic_sink"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_set_transport(
    _fn: BugseeTransportFn,
    _user_data: *mut c_void,
    _mode: i32,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_set_transport"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_transport_upload_finished(
    _name: *const c_char,
    _name_len: usize,
    _start_id: i64,
    _http_status: i32,
    _error: *const c_char,
    _error_len: usize,
    _retry_after_s: u32,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_transport_upload_finished"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
///
/// # Safety
///
/// Every pointer that is not NULL must be valid for the write the header describes.
#[no_mangle]
pub unsafe extern "C" fn bugsee_request_get(
    _request: *mut BugseeRequest,
    _field: i32,
    _index: u32,
    _buf: *mut c_char,
    _cap: usize,
    _out_len: *mut usize,
) -> BugseeStatus {
    // SAFETY: the caller promises that its pointers are valid for the writes (see above).
    unsafe {
        nul(_buf, _cap);
        put(_out_len, 0);
    }
    guard(PANIC, || unsupported("bugsee_request_get"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
///
/// # Safety
///
/// Every pointer that is not NULL must be valid for the write the header describes.
#[no_mangle]
pub unsafe extern "C" fn bugsee_request_get_int(
    _request: *mut BugseeRequest,
    _field: i32,
    _out: *mut i64,
) -> BugseeStatus {
    // SAFETY: the caller promises that its pointers are valid for the writes (see above).
    unsafe {
        put(_out, 0);
    }
    guard(PANIC, || unsupported("bugsee_request_get_int"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
///
/// # Safety
///
/// Every pointer that is not NULL must be valid for the write the header describes.
#[no_mangle]
pub unsafe extern "C" fn bugsee_request_read(
    _request: *mut BugseeRequest,
    _offset: u64,
    _buf: *mut c_void,
    _cap: usize,
    _out_n: *mut usize,
) -> BugseeStatus {
    // SAFETY: the caller promises that its pointers are valid for the writes (see above).
    unsafe {
        put(_out_n, 0);
    }
    guard(PANIC, || unsupported("bugsee_request_read"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_request_respond(
    _request: *mut BugseeRequest,
    _http_status: i32,
    _body: *const c_void,
    _len: usize,
    _retry_after_s: u32,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_request_respond"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_request_list_add(
    _request: *mut BugseeRequest,
    _name: *const c_char,
    _name_len: usize,
) -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_request_list_add"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
///
/// # Safety
///
/// Every pointer that is not NULL must be valid for the write the header describes.
#[no_mangle]
pub unsafe extern "C" fn bugsee_dispatch(
    _timeout_ms: u32,
    _out_dispatched: *mut u32,
) -> BugseeStatus {
    // SAFETY: the caller promises that its pointers are valid for the writes (see above).
    unsafe {
        put(_out_dispatched, 0);
    }
    guard(PANIC, || unsupported("bugsee_dispatch"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
#[no_mangle]
pub extern "C" fn bugsee_dispatch_wake() -> BugseeStatus {
    guard(PANIC, || unsupported("bugsee_dispatch_wake"))
}

/// See the header. Not available yet: answers `UNSUPPORTED`.
///
/// # Safety
///
/// Every pointer that is not NULL must be valid for the write the header describes.
#[no_mangle]
pub unsafe extern "C" fn bugsee_dispatch_handle(_out: *mut isize) -> BugseeStatus {
    // SAFETY: the caller promises that its pointers are valid for the writes (see above).
    unsafe {
        put(_out, -1);
    }
    guard(PANIC, || unsupported("bugsee_dispatch_handle"))
}
