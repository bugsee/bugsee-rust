//! Starting, stopping and asking about the SDK.

use core::ffi::c_char;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bugsee::{__host, Bugsee, LifecycleError, LifecycleState, ShutdownOutcome, StopOutcome};
use bugsee_core::fork::ForkMutex;
use serde_json::{json, Map, Value};

use crate::guard::guard;
use crate::options::{Options, StartedHost};
use crate::out::{nul, put};
use crate::status::{
    Fail, ALREADY_LAUNCHED, INTERNAL, INVALID_STATE, IO, NOOP, NOT_LAUNCHED, OK, TIMEOUT,
    UNSUPPORTED,
};
use crate::text;
use crate::types::*;

const INFO_VERSION: i32 = 1;
const INFO_BUILD: i32 = 2;
const INFO_DATA_DIR: i32 = 3;
const INFO_USER_IDENTIFIER: i32 = 6;
const INFO_STATS: i32 = 10;
const INFO_HOST: i32 = 11;

const STORAGE_DISK: u32 = 1;
const STORAGE_DEGRADED: u32 = 2;
const STORAGE_CRASH_RECOVERY: u32 = 4;
const STORAGE_MAY_BE_EPHEMERAL: u32 = 8;

/// The host of the latest start that took effect, for `BUGSEE_INFO_HOST`, with
/// the turn of that start.
static HOST: ForkMutex<(u64, StartedHost)> = ForkMutex::new(Default::default);

/// Numbers the starts as they are called, so that one that is slow to get here
/// does not replace the host of a later one.
static STARTS: AtomicU64 = AtomicU64::new(0);

fn started(turn: u64, host: StartedHost) {
    let mut current = HOST.lock();
    if turn >= current.0 {
        *current = (turn, host);
    }
}

/// The body of a lifecycle call: [`crate::exports::call`], with the host's scope
/// switched on first.
fn call(function: &str, body: impl FnOnce() -> Result<BugseeStatus, Fail>) -> BugseeStatus {
    crate::exports::call(function, || {
        __host::enable();
        body()
    })
}

/// The options behind the handle a start is given.
///
/// # Safety
///
/// `options` must be NULL or a live handle no other thread is writing to.
unsafe fn given<'a>(options: *const BugseeOptions) -> Result<&'a Options, Fail> {
    // SAFETY: a handle is a boxed `Options` under another type's name.
    unsafe { options.cast::<Options>().as_ref() }
        .ok_or_else(|| Fail::invalid("options must not be NULL"))
}

fn start_failed(error: std::io::Error) -> Result<BugseeStatus, Fail> {
    match LifecycleError::of(&error) {
        Some(LifecycleError::AlreadyLaunched) => Ok(ALREADY_LAUNCHED),
        Some(LifecycleError::InvalidState) => Err(Fail::new(INVALID_STATE, error.to_string())),
        _ => {
            let status = match error.kind() {
                std::io::ErrorKind::InvalidInput => crate::status::INVALID_ARGUMENT,
                std::io::ErrorKind::OutOfMemory => INTERNAL,
                _ => IO,
            };
            Err(Fail::new(status, error.to_string()))
        }
    }
}

/// See the header.
///
/// # Safety
///
/// `options` must be NULL or a handle from `bugsee_options_new` that has not been
/// freed and that no other thread is writing to.
#[no_mangle]
pub unsafe extern "C" fn bugsee_launch(options: *const BugseeOptions) -> BugseeStatus {
    call("bugsee_launch", || {
        // SAFETY: the caller's promise.
        let options = unsafe { given(options) }?;
        options.require_token()?;
        let host = options.host();
        let turn = STARTS.fetch_add(1, Ordering::Relaxed) + 1;
        match Bugsee::launch_with(options.launch_options()) {
            Ok(guard) => {
                // `bugsee_stop` ends it, not the guard.
                std::mem::forget(guard);
                started(turn, host);
                Ok(OK)
            }
            Err(error) => start_failed(error),
        }
    })
}

/// See the header.
///
/// # Safety
///
/// As for `bugsee_launch`.
#[no_mangle]
pub unsafe extern "C" fn bugsee_start_early(options: *const BugseeOptions) -> BugseeStatus {
    call("bugsee_start_early", || {
        // SAFETY: the caller's promise.
        let options = unsafe { given(options) }?;
        options.require_token()?;
        let host = options.host();
        let turn = STARTS.fetch_add(1, Ordering::Relaxed) + 1;
        match Bugsee::start_early(&options.launch_options()) {
            Ok(guard) => {
                let owns = guard.owns_early_start();
                guard.__release();
                if !owns {
                    return Ok(NOOP);
                }
                started(turn, host);
                Ok(OK)
            }
            Err(error) => start_failed(error),
        }
    })
}

/// See the header.
#[no_mangle]
pub extern "C" fn bugsee_stop() -> BugseeStatus {
    call("bugsee_stop", || match __host::stop() {
        StopOutcome::Stopped | StopOutcome::Noted => Ok(OK),
        StopOutcome::Nothing => Ok(NOOP),
        StopOutcome::TimedOut => Err(Fail::new(
            INVALID_STATE,
            "the stop or shutdown that is running did not finish in time",
        )),
    })
}

/// See the header.
#[no_mangle]
pub extern "C" fn bugsee_shutdown(timeout_ms: u32) -> BugseeStatus {
    call("bugsee_shutdown", || {
        match Bugsee::shutdown_outcome(Duration::from_millis(timeout_ms.into())) {
            ShutdownOutcome::Delivered | ShutdownOutcome::EarlyEnded => Ok(OK),
            ShutdownOutcome::Undelivered => {
                Err(Fail::new(TIMEOUT, "ended with reports still queued"))
            }
            ShutdownOutcome::NothingToEnd => Ok(NOT_LAUNCHED),
            ShutdownOutcome::Busy => Err(Fail::new(
                INVALID_STATE,
                "a launch or a stop that is running did not finish in time",
            )),
        }
    })
}

/// See the header.
#[no_mangle]
pub extern "C" fn bugsee_flush(timeout_ms: u32) -> BugseeStatus {
    call("bugsee_flush", || {
        match __host::flush(Duration::from_millis(timeout_ms.into())) {
            Some(true) => Ok(OK),
            Some(false) => Err(Fail::new(TIMEOUT, "reports are still queued")),
            None => Ok(NOT_LAUNCHED),
        }
    })
}

/// The `BUGSEE_STATE_*` number of a state.
fn state_number(state: LifecycleState) -> i32 {
    match state {
        LifecycleState::Stopped => 0,
        LifecycleState::Launching => 1,
        LifecycleState::Launched => 2,
        LifecycleState::Stopping => 3,
        LifecycleState::Early => 4,
        LifecycleState::Ended => 5,
        // The enum may grow; the header has no number for more yet.
        _ => 0,
    }
}

/// See the header.
#[no_mangle]
pub extern "C" fn bugsee_state() -> i32 {
    guard(0, || {
        // Reading the state registers the SDK's fork handlers on first use.
        crate::pin::pin_library();
        state_number(__host::state())
    })
}

fn set_paused(function: &str, paused: bool) -> BugseeStatus {
    call(function, || {
        Ok(match __host::set_paused(paused) {
            Some(true) => OK,
            Some(false) => NOOP,
            None => NOT_LAUNCHED,
        })
    })
}

/// See the header.
#[no_mangle]
pub extern "C" fn bugsee_pause() -> BugseeStatus {
    set_paused("bugsee_pause", true)
}

/// See the header.
#[no_mangle]
pub extern "C" fn bugsee_resume() -> BugseeStatus {
    set_paused("bugsee_resume", false)
}

fn storage_flags(storage: &__host::Storage) -> u32 {
    let mut flags = 0;
    if storage.data_dir.is_some() {
        flags |= STORAGE_DISK;
        if !storage.degraded {
            flags |= STORAGE_CRASH_RECOVERY;
        }
        if storage.may_be_ephemeral {
            flags |= STORAGE_MAY_BE_EPHEMERAL;
        }
    }
    if storage.degraded {
        flags |= STORAGE_DEGRADED;
    }
    flags
}

/// See the header.
///
/// # Safety
///
/// `out_flags` must be NULL or valid for a write.
#[no_mangle]
pub unsafe extern "C" fn bugsee_storage_status(out_flags: *mut u32) -> BugseeStatus {
    // SAFETY: the caller promises that `out_flags` is valid for a write.
    unsafe {
        put(out_flags, 0);
    }
    call("bugsee_storage_status", || {
        if out_flags.is_null() {
            return Err(Fail::invalid("out_flags must not be NULL"));
        }
        let Some(storage) = __host::storage() else {
            return Ok(NOT_LAUNCHED);
        };
        // SAFETY: not NULL, checked above.
        unsafe { out_flags.write(storage_flags(&storage)) };
        Ok(OK)
    })
}

fn stats() -> String {
    json!({
        "reports_suppressed": __host::suppressed_reports(),
        "queue_size": __host::queued_reports(),
    })
    .to_string()
}

fn host_json(host: &StartedHost) -> String {
    fn object(members: &[(&str, &Option<String>)]) -> Option<Value> {
        let map: Map<String, Value> = members
            .iter()
            .filter_map(|(name, value)| Some(((*name).to_owned(), value.as_deref()?.into())))
            .collect();
        (!map.is_empty()).then_some(Value::Object(map))
    }
    let mut out = Map::new();
    let sdk = object(&[
        ("name", &host.sdk_name),
        ("version", &host.sdk_version),
        ("build", &host.sdk_build),
    ]);
    let runtime = object(&[
        ("name", &host.runtime_name),
        ("version", &host.runtime_version),
    ]);
    let wrapper = object(&[
        ("name", &host.wrapper_name),
        ("version", &host.wrapper_version),
    ]);
    if let Some(sdk) = sdk {
        out.insert("sdk".into(), sdk);
    }
    if let Some(language) = &host.language {
        out.insert("language".into(), language.as_str().into());
    }
    if let Some(runtime) = runtime {
        out.insert("runtime".into(), runtime);
    }
    if let Some(wrapper) = wrapper {
        out.insert("wrapper".into(), wrapper);
    }
    Value::Object(out).to_string()
}

/// The text of one piece of information, or the status that says why there is none.
fn info(what: i32) -> Result<String, BugseeStatus> {
    Ok(match what {
        INFO_VERSION => env!("CARGO_PKG_VERSION").to_owned(),
        // No build identifier is made for a build of this library yet.
        INFO_BUILD => String::new(),
        INFO_USER_IDENTIFIER => __host::user_identifier().unwrap_or_default(),
        INFO_STATS => stats(),
        INFO_DATA_DIR => __host::storage()
            .ok_or(NOT_LAUNCHED)?
            .data_dir
            .map(|dir| path_text(&dir))
            .unwrap_or_default(),
        INFO_HOST => {
            __host::storage().ok_or(NOT_LAUNCHED)?;
            host_json(&HOST.lock().1)
        }
        _ => return Err(UNSUPPORTED),
    })
}

/// A path as text: UTF-8, with U+FFFD for what is none.
fn path_text(path: &std::path::Path) -> String {
    path.to_string_lossy().into_owned()
}

/// See the header.
///
/// # Safety
///
/// `buf` must be NULL or valid for `cap` bytes of writes, `out_len` NULL or valid
/// for a write.
#[no_mangle]
pub unsafe extern "C" fn bugsee_get_info(
    what: i32,
    buf: *mut c_char,
    cap: usize,
    out_len: *mut usize,
) -> BugseeStatus {
    // SAFETY: the caller promises that its pointers are valid for the writes.
    unsafe {
        nul(buf, cap);
        put(out_len, 0);
    }
    call("bugsee_get_info", || {
        if out_len.is_null() {
            return Err(Fail::invalid("out_len must not be NULL"));
        }
        if buf.is_null() && cap > 0 {
            return Err(Fail::invalid("buf is NULL and cap is not 0"));
        }
        match info(what) {
            // SAFETY: the caller's promises.
            Ok(text) => unsafe { text::copy_out(&text, buf, cap, out_len) },
            Err(UNSUPPORTED) => Err(Fail::new(
                UNSUPPORTED,
                format!("the information {what} is not provided"),
            )),
            Err(status) => Ok(status),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_have_the_numbers_of_the_header() {
        use LifecycleState::*;
        for (state, number) in [
            (Stopped, 0),
            (Launching, 1),
            (Launched, 2),
            (Stopping, 3),
            (Early, 4),
            (Ended, 5),
        ] {
            assert_eq!(state_number(state), number);
        }
    }

    #[test]
    fn the_storage_bits() {
        let storage = |dir: Option<&str>, degraded, may_be_ephemeral| __host::Storage {
            data_dir: dir.map(Into::into),
            degraded,
            may_be_ephemeral,
        };
        assert_eq!(storage_flags(&storage(None, false, false)), 0);
        assert_eq!(storage_flags(&storage(Some("/d"), false, false)), 1 | 4);
        assert_eq!(storage_flags(&storage(Some("/d"), false, true)), 1 | 4 | 8);
        assert_eq!(storage_flags(&storage(Some("/d"), true, false)), 1 | 2);
    }

    #[test]
    fn the_host_is_described_by_what_was_given() {
        assert_eq!(host_json(&StartedHost::default()), "{}");
        let host = StartedHost {
            sdk_name: Some("s".into()),
            language: Some("l".into()),
            wrapper_version: Some("2".into()),
            ..StartedHost::default()
        };
        assert_eq!(
            host_json(&host),
            r#"{"language":"l","sdk":{"name":"s"},"wrapper":{"version":"2"}}"#
        );
    }
}
