//
//  lib.rs
//  bugsee-ffi
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! C ABI for the Bugsee Rust SDK.
//!
//! Every exported function runs inside a panic boundary (`catch_unwind`), so a
//! Rust panic never unwinds across the C ABI — it is contained and reported as
//! [`BugseeStatus::Panic`]. String arguments are borrowed C strings (UTF-8);
//! null or invalid arguments yield [`BugseeStatus::InvalidArgument`].
//!
//! See `include/bugsee.h` for the C declarations, `docs/ffi-audit.md` for the
//! design record, and `DESIGN.md` §7/§9/§33.

use std::cell::RefCell;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_void};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bugsee::core::errors::Cause;
use bugsee::core::model::crash::{Frame, FrameData};
use bugsee::transport::{FileUpload, HttpClient, HttpRequest, HttpResponse};
use bugsee::{Bugsee, LaunchOptions, LogLevel, StorageMode};
use serde_json::{Map, Value};

/// Result of an FFI call. Callers must treat any value they do not know as an
/// error: new codes may be added without an ABI version bump.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BugseeStatus {
    Ok = 0,
    InvalidArgument = 1,
    InternalError = 2,
    /// A Rust panic was contained at the boundary.
    Panic = 3,
    NotLaunched = 4,
    /// A `flush` or `shutdown` did not drain before its timeout (after a
    /// `shutdown` the SDK is stopped regardless).
    Timeout = 5,
    /// The ABI version the caller was built against is not the one this
    /// library implements.
    AbiMismatch = 6,
    /// The call does nothing on this platform (see
    /// `bugsee_prepare_current_thread`).
    Unsupported = 7,
}

/// The ABI version this library implements: a monotonic integer bumped on any
/// incompatible change to the C surface, independent of the crate version.
/// Until the surface is frozen, any release may bump it. Compare it with
/// `bugsee_abi_version()` at load time.
pub const BUGSEE_ABI_VERSION: u32 = 1;

/// Log level for [`bugsee_log`]: errors.
pub const BUGSEE_LEVEL_ERROR: i32 = 1;
/// Log level for [`bugsee_log`]: warnings.
pub const BUGSEE_LEVEL_WARNING: i32 = 2;
/// Log level for [`bugsee_log`]: informational messages.
pub const BUGSEE_LEVEL_INFO: i32 = 3;
/// Log level for [`bugsee_log`]: debugging output.
pub const BUGSEE_LEVEL_DEBUG: i32 = 4;
/// Log level for [`bugsee_log`]: verbose output.
pub const BUGSEE_LEVEL_VERBOSE: i32 = 5;

/// Storage flag for `bugsee_storage_status`: state is kept on disk (clear:
/// the SDK runs from memory and nothing survives the process).
pub const BUGSEE_STORAGE_DISK: u32 = 1 << 0;
/// Storage flag: a disk write has failed since launch; crash recovery can no
/// longer be relied on.
pub const BUGSEE_STORAGE_DEGRADED: u32 = 1 << 1;
/// Storage flag: a fatal crash can be recovered on the next launch.
pub const BUGSEE_STORAGE_CRASH_RECOVERY: u32 = 1 << 2;
/// Storage flag: the data directory is the temp-dir fallback and may be wiped
/// on restart.
pub const BUGSEE_STORAGE_MAY_BE_EPHEMERAL: u32 = 1 << 3;

/// Crash kind for `bugsee_options_set_crash_signals`: `SIGABRT` (`abort()`; on
/// Windows the CRT abort, invalid-parameter, purecall and heap-corruption paths).
pub const BUGSEE_CRASH_SIGNAL_ABRT: u32 = 1 << 0;
/// Crash kind: `SIGSEGV` (on Windows access violations and stack overflow).
pub const BUGSEE_CRASH_SIGNAL_SEGV: u32 = 1 << 1;
/// Crash kind: `SIGBUS`. On Apple platforms memory-protection faults arrive as
/// `SIGBUS`, so select `SEGV | BUS` together there.
pub const BUGSEE_CRASH_SIGNAL_BUS: u32 = 1 << 2;
/// Crash kind: `SIGILL`.
pub const BUGSEE_CRASH_SIGNAL_ILL: u32 = 1 << 3;
/// Crash kind: `SIGFPE`.
pub const BUGSEE_CRASH_SIGNAL_FPE: u32 = 1 << 4;
/// Crash kind: `SIGTRAP`.
pub const BUGSEE_CRASH_SIGNAL_TRAP: u32 = 1 << 5;
/// Crash kind: `SIGSYS` (Unix only; part of the default set). A system call a
/// seccomp filter traps, or a call that does not exist (Apple). Not installed over
/// another handler for the signal (a sandbox owns it), or when it is ignored;
/// Android is the exception, where the platform's crash dumper is chained to.
/// `SECCOMP_RET_KILL_*` ends the process (or thread) with no handler run and
/// cannot be seen.
pub const BUGSEE_CRASH_SIGNAL_SYS: u32 = 1 << 6;
/// Crash kind: `SIGQUIT` (Unix only; OPT IN: not part of the default set or of
/// `BUGSEE_CRASH_SIGNAL_ALL`). Runtimes use it for thread dumps: a handler already
/// installed is chained to, an ignored signal is left ignored, and the bit has no
/// effect on Android, where the runtime owns the signal.
pub const BUGSEE_CRASH_SIGNAL_QUIT: u32 = 1 << 8;
/// Crash kind: `SIGPIPE` (Unix only; OPT IN: not part of the default set or of
/// `BUGSEE_CRASH_SIGNAL_ALL`). Rust's runtime ignores `SIGPIPE`, and many hosts
/// do, so this only takes effect where the signal still has its default action.
/// An ignored signal is left ignored; an installed handler is chained to.
pub const BUGSEE_CRASH_SIGNAL_PIPE: u32 = 1 << 9;
/// Every default crash kind (everything but the opt-in `QUIT` and `PIPE`),
/// including kinds added later (0x7CFF). Add the opt-in kinds with `|`.
pub const BUGSEE_CRASH_SIGNAL_ALL: u32 = 0x7CFF;
/// "The SDK chooses": the default set. Counts only when it is the only bit set.
pub const BUGSEE_CRASH_SIGNAL_DEFAULT: u32 = 1 << 15;

/// Crash handler for `bugsee_options_set_monitor_mode`: use the out-of-process
/// monitor where it is supported and worthwhile, and fall back to the in-process
/// handler silently where it is not. The default.
pub const BUGSEE_MONITOR_AUTO: i32 = 0;
/// Crash handler: the in-process handler only; never start a monitor.
pub const BUGSEE_MONITOR_IN_PROCESS: i32 = 1;
/// Crash handler: start the separate `bugsee-monitor` executable. If it cannot be
/// found or started the SDK runs in-process; the launch does not fail.
pub const BUGSEE_MONITOR_SEPARATE_BINARY: i32 = 2;

/// Dump level for `bugsee_options_set_dump_level`: no dump of any kind.
pub const BUGSEE_DUMP_LEVEL_OFF: i32 = 0;
/// Dump level: frames, thread names, exception record and module list; no
/// memory leaves the machine. The default.
pub const BUGSEE_DUMP_LEVEL_MINIMAL: i32 = 1;
/// Dump level: a small dump with stack memory and all registers, which is
/// uploaded.
pub const BUGSEE_DUMP_LEVEL_STACKS: i32 = 2;

/// Result of `bugsee_crash_backend`: the in-process handler only.
pub const BUGSEE_CRASH_BACKEND_IN_PROCESS: i32 = 1;
/// Result of `bugsee_crash_backend`: the in-process handler and a monitor process.
pub const BUGSEE_CRASH_BACKEND_OUT_OF_PROCESS: i32 = 2;
/// Result of `bugsee_crash_backend`: no native crash handler is installed (native
/// capture is off for this launch, or could not be installed).
pub const BUGSEE_CRASH_BACKEND_NONE: i32 = 3;

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

/// Record `message` as this thread's last error (NUL bytes are dropped).
fn set_last_error(message: impl Into<Vec<u8>>) {
    let mut bytes: Vec<u8> = message.into();
    bytes.retain(|b| *b != 0);
    let msg = CString::new(bytes).unwrap_or_default();
    // `try_with`: never panic from a destructor-time call.
    let _ = LAST_ERROR.try_with(|slot| *slot.borrow_mut() = Some(msg));
}

/// Record `message` and return `status`.
fn fail(status: BugseeStatus, message: impl Into<Vec<u8>>) -> BugseeStatus {
    set_last_error(message);
    status
}

/// Record `message` and return `InvalidArgument`.
fn invalid(message: &str) -> BugseeStatus {
    fail(BugseeStatus::InvalidArgument, message)
}

/// Copy a C string into an owned `String` (UTF-8), or `None` if null / not valid
/// UTF-8. Returning an owned value avoids any borrow outliving the C pointer.
///
/// # Safety
/// `ptr` must be null or a valid, NUL-terminated C string that stays alive for
/// the duration of the call.
unsafe fn cstr(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .ok()
        .map(str::to_owned)
}

/// Read a *required* string argument, recording why on failure.
///
/// # Safety
/// Same as [`cstr`].
unsafe fn cstr_required(ptr: *const c_char, what: &str) -> Result<String, BugseeStatus> {
    if ptr.is_null() {
        return Err(invalid(&format!("{what} must not be NULL")));
    }
    unsafe { cstr(ptr) }.ok_or_else(|| invalid(&format!("{what} is not valid UTF-8")))
}

/// Read an *optional* string argument: `Ok(None)` for NULL, `Ok(Some(_))` for
/// valid UTF-8, `Err(InvalidArgument)` (recorded) for invalid UTF-8, rather
/// than silently using the default.
///
/// # Safety
/// Same as [`cstr`].
unsafe fn cstr_optional(ptr: *const c_char, what: &str) -> Result<Option<String>, BugseeStatus> {
    if ptr.is_null() {
        return Ok(None);
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map(|s| Some(s.to_owned()))
        .map_err(|_| invalid(&format!("{what} is not valid UTF-8")))
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

/// Drop a caught panic payload without letting a panicking destructor unwind
/// out of an `extern "C"` function (which would abort the process).
fn drop_payload(payload: Box<dyn std::any::Any + Send>) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(payload)));
}

/// Run `f` inside a panic boundary, mapping a contained panic to `Panic`.
fn guarded(f: impl FnOnce() -> BugseeStatus) -> BugseeStatus {
    match bugsee::guard(f) {
        Ok(status) => status,
        Err(payload) => {
            let message = panic_message(&*payload);
            drop_payload(payload);
            fail(
                BugseeStatus::Panic,
                format!("panic contained at the FFI boundary: {message}"),
            )
        }
    }
}

/// Run `f` (which records its own failure) inside the panic boundary.
fn guarded_result(f: impl FnOnce() -> Result<(), BugseeStatus>) -> BugseeStatus {
    guarded(|| match f() {
        Ok(()) => BugseeStatus::Ok,
        Err(status) => status,
    })
}

/// The ABI version this library implements (`BUGSEE_ABI_VERSION`). Compare it
/// with the value from the header you built against before calling anything
/// else. It changes only on an incompatible change to the C surface and is
/// independent of the crate version.
#[no_mangle]
pub extern "C" fn bugsee_abi_version() -> u32 {
    BUGSEE_ABI_VERSION
}

/// The crate version as a static NUL-terminated string (for diagnostics, not
/// compatibility checks: use `bugsee_abi_version` for that). The pointer is
/// valid for the life of the process and must not be freed.
#[no_mangle]
pub extern "C" fn bugsee_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

/// A static, human-readable name for a status code, as a NUL-terminated string
/// (never NULL; unknown values give "unknown status"). Takes an integer, not
/// the enum, so a value from a newer library is safe to pass. The pointer is
/// valid for the life of the process and must not be freed.
#[no_mangle]
pub extern "C" fn bugsee_status_string(status: i32) -> *const c_char {
    let s: &'static str = match status {
        0 => "ok\0",
        1 => "invalid argument\0",
        2 => "internal error\0",
        3 => "panic contained at the FFI boundary\0",
        4 => "SDK not launched\0",
        5 => "timed out\0",
        6 => "ABI version mismatch\0",
        7 => "not supported on this platform\0",
        _ => "unknown status\0",
    };
    s.as_ptr().cast()
}

/// The message for the most recent non-OK status returned to the **calling
/// thread** by any SDK function, or NULL if none has occurred on this thread.
///
/// A successful call does not clear it, so read it right after the failing
/// call. The pointer is owned by the SDK, must not be freed, and stays valid
/// only until the next SDK call on the same thread that fails (copy it if you
/// need it longer). The text is for humans, not for parsing.
#[no_mangle]
pub extern "C" fn bugsee_last_error() -> *const c_char {
    LAST_ERROR
        .try_with(|slot| {
            slot.borrow()
                .as_ref()
                .map_or(std::ptr::null(), |msg| msg.as_ptr())
        })
        .unwrap_or(std::ptr::null())
}

/// Launch options under construction: a plain bag of values the host fills with
/// the `bugsee_options_set_*` setters, then hands to
/// `bugsee_launch_with_options`. Opaque to C; created by `bugsee_options_new`,
/// released by `bugsee_options_free`.
#[derive(Debug, Clone)]
pub struct BugseeOptions {
    app_token: String,
    endpoint: Option<String>,
    data_dir: Option<PathBuf>,
    app_version: Option<String>,
    app_build: Option<String>,
    app_package_id: Option<String>,
    app_debug: Option<bool>,
    /// The crash kinds, as raw `CrashSignals` bits; set by either of the two
    /// crash setters (the last call wins).
    crash_signals: Option<u16>,
    system_telemetry: Option<bool>,
    report_panics_from_hook: Option<bool>,
    scrubbing: Option<bool>,
    rate_limiting: Option<bool>,
    release_health: Option<bool>,
    sample_rate: Option<f64>,
    launch_recovery_budget: Option<Duration>,
    flush_at_exit: Option<Duration>,
    network: Option<HostNetwork>,
    end_early_at_exit: Option<bool>,
    monitor_mode: Option<i32>,
    monitor_path: Option<PathBuf>,
    dump_level: Option<i32>,
    dump_size_cap: Option<u64>,
}

impl BugseeOptions {
    /// A bag with only the token set; every other option is left at its default.
    fn new(app_token: String) -> Self {
        BugseeOptions {
            app_token,
            endpoint: None,
            data_dir: None,
            app_version: None,
            app_build: None,
            app_package_id: None,
            app_debug: None,
            crash_signals: None,
            system_telemetry: None,
            report_panics_from_hook: None,
            scrubbing: None,
            rate_limiting: None,
            release_health: None,
            sample_rate: None,
            launch_recovery_budget: None,
            flush_at_exit: None,
            network: None,
            end_early_at_exit: None,
            monitor_mode: None,
            monitor_path: None,
            dump_level: None,
            dump_size_cap: None,
        }
    }

    /// Apply only the options the host set, leaving the rest to `LaunchOptions`.
    fn to_launch_options(&self) -> LaunchOptions {
        let mut o = LaunchOptions::new(self.app_token.clone());
        if let Some(v) = &self.endpoint {
            o = o.endpoint(v.clone());
        }
        if let Some(v) = &self.data_dir {
            o = o.data_dir(v.clone());
        }
        if let Some(v) = &self.app_version {
            o = o.app_version(v.clone());
        }
        if let Some(v) = &self.app_build {
            o = o.app_build(v.clone());
        }
        if let Some(v) = &self.app_package_id {
            o = o.app_package_id(v.clone());
        }
        if let Some(v) = self.app_debug {
            o = o.app_debug(v);
        }
        if let Some(bits) = self.crash_signals {
            o = o.crash_signals(bugsee::CrashSignals::from_bits(bits));
        }
        if let Some(v) = self.system_telemetry {
            o = o.system_telemetry(v);
        }
        if let Some(v) = self.report_panics_from_hook {
            o = o.report_panics_from_hook(v);
        }
        if self.scrubbing == Some(false) {
            o = o.disable_scrubbing();
        }
        if self.rate_limiting == Some(false) {
            o = o.disable_rate_limiting();
        }
        if let Some(v) = self.release_health {
            o = o.release_health(v);
        }
        if let Some(v) = self.sample_rate {
            o = o.sample_rate(v);
        }
        if let Some(v) = self.launch_recovery_budget {
            o = o.launch_recovery_budget(v);
        }
        if let Some(v) = self.flush_at_exit {
            o = o.flush_at_exit(v);
        }
        if let Some(network) = self.network {
            o = o.with_http_client(Arc::new(network));
        }
        if let Some(v) = self.end_early_at_exit {
            o = o.end_early_at_exit(v);
        }
        if let Some(v) = self.monitor_mode {
            o = o.monitor_mode(match v {
                BUGSEE_MONITOR_IN_PROCESS => bugsee::MonitorMode::InProcess,
                BUGSEE_MONITOR_SEPARATE_BINARY => bugsee::MonitorMode::SeparateBinary,
                _ => bugsee::MonitorMode::Auto,
            });
        }
        if let Some(v) = &self.monitor_path {
            o = o.monitor_path(v.clone());
        }
        if let Some(v) = self.dump_level {
            o = o.dump_level(match v {
                BUGSEE_DUMP_LEVEL_OFF => bugsee::DumpLevel::Off,
                BUGSEE_DUMP_LEVEL_STACKS => bugsee::DumpLevel::Stacks,
                _ => bugsee::DumpLevel::Minimal,
            });
        }
        if let Some(v) = self.dump_size_cap {
            o = o.dump_size_cap(v);
        }
        // A host that embeds the library has the monitor next to it, not next to
        // its own executable (an interpreter's).
        #[cfg(feature = "out-of-process")]
        if self.monitor_path.is_none() {
            if let Some(dir) = library_dir() {
                o = o.monitor_dir(dir);
            }
        }
        o
    }
}

/// The options of the plain launch entry points: the token, and where a C host
/// has the monitor (next to this library) when its build can run one.
fn plain_options(token: impl Into<String>) -> LaunchOptions {
    let o = LaunchOptions::new(token.into());
    #[cfg(feature = "out-of-process")]
    if let Some(dir) = library_dir() {
        return o.monitor_dir(dir);
    }
    o
}

/// Create an options handle for `app_token`, written to `*out`.
///
/// `abi_version` must be the `BUGSEE_ABI_VERSION` the caller was built against;
/// a different value fails with `BUGSEE_STATUS_ABI_MISMATCH`. `*out` is set to
/// NULL on every failure. Every other option starts at its documented default.
///
/// # Safety
/// `app_token` must be a valid NUL-terminated UTF-8 string (NULL is
/// `INVALID_ARGUMENT`); it is copied, so it need only live for the call. `out`
/// must be a valid pointer to a writable `BugseeOptions *` (NULL is
/// `INVALID_ARGUMENT`). On success the caller owns `*out` and must release it
/// with `bugsee_options_free`.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_new(
    abi_version: u32,
    app_token: *const c_char,
    out: *mut *mut BugseeOptions,
) -> BugseeStatus {
    guarded_result(|| {
        if out.is_null() {
            return Err(invalid("out must not be NULL"));
        }
        unsafe { *out = std::ptr::null_mut() };
        if abi_version != BUGSEE_ABI_VERSION {
            return Err(fail(
                BugseeStatus::AbiMismatch,
                format!(
                    "caller built against ABI version {abi_version}, library implements {BUGSEE_ABI_VERSION}"
                ),
            ));
        }
        let app_token = unsafe { cstr_required(app_token, "app_token") }?;
        unsafe { *out = Box::into_raw(Box::new(BugseeOptions::new(app_token))) };
        Ok(())
    })
}

/// Release an options handle. NULL is a no-op. Launching does not consume the
/// handle, so free it once you are done with it, whether or not the launch
/// succeeded.
///
/// # Safety
/// `options` must be NULL or a pointer returned by `bugsee_options_new` that
/// has not been freed already, and no other thread may be using it.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_free(options: *mut BugseeOptions) {
    if !options.is_null() {
        if let Err(payload) = bugsee::guard(|| drop(unsafe { Box::from_raw(options) })) {
            drop_payload(payload);
        }
    }
}

/// Borrow the handle mutably for a setter.
///
/// # Safety
/// `options` must be null or a live handle that no other thread is using.
unsafe fn options_mut<'a>(
    options: *mut BugseeOptions,
) -> Result<&'a mut BugseeOptions, BugseeStatus> {
    unsafe { options.as_mut() }.ok_or_else(|| invalid("options must not be NULL"))
}

/// Override the API endpoint (testing / self-hosting). NULL = production.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`). `value` must be NULL (reset to
/// the default) or a valid NUL-terminated UTF-8 string, which is copied;
/// invalid UTF-8 is `INVALID_ARGUMENT`.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_endpoint(
    options: *mut BugseeOptions,
    value: *const c_char,
) -> BugseeStatus {
    guarded_result(|| {
        let options = unsafe { options_mut(options) }?;
        let value = unsafe { cstr_optional(value, "endpoint") }?;
        options.endpoint = value;
        Ok(())
    })
}

/// Set the on-disk data directory. It must outlive the process for crash
/// recovery to work, and is the setting a mobile host cannot do without
/// (point it at the app's private files directory). NULL = the SDK's default
/// resolution (the `BUGSEE_DATA_DIR` environment variable, then fallbacks).
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`). `value` must be NULL (reset to
/// the default) or a valid NUL-terminated UTF-8 string, which is copied;
/// invalid UTF-8 is `INVALID_ARGUMENT`.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_data_dir(
    options: *mut BugseeOptions,
    value: *const c_char,
) -> BugseeStatus {
    guarded_result(|| {
        let options = unsafe { options_mut(options) }?;
        let value = unsafe { cstr_optional(value, "data_dir") }?;
        options.data_dir = value.map(PathBuf::from);
        Ok(())
    })
}

/// Set the application version reported with every issue. NULL = unset: the
/// SDK cannot infer it, so without it issues carry no version.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`). `value` must be NULL (reset to
/// the default) or a valid NUL-terminated UTF-8 string, which is copied;
/// invalid UTF-8 is `INVALID_ARGUMENT`.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_app_version(
    options: *mut BugseeOptions,
    value: *const c_char,
) -> BugseeStatus {
    guarded_result(|| {
        let options = unsafe { options_mut(options) }?;
        let value = unsafe { cstr_optional(value, "app_version") }?;
        options.app_version = value;
        Ok(())
    })
}

/// Set the application build reported with every issue. NULL = unset: the
/// SDK cannot infer it, so without it issues carry no build.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`). `value` must be NULL (reset to
/// the default) or a valid NUL-terminated UTF-8 string, which is copied;
/// invalid UTF-8 is `INVALID_ARGUMENT`.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_app_build(
    options: *mut BugseeOptions,
    value: *const c_char,
) -> BugseeStatus {
    guarded_result(|| {
        let options = unsafe { options_mut(options) }?;
        let value = unsafe { cstr_optional(value, "app_build") }?;
        options.app_build = value;
        Ok(())
    })
}

/// Set the application package / bundle id reported with every issue.
/// NULL = the host process's executable name, which in a managed host
/// (PHP, Python, Node, ...) is the interpreter, so pass the real app id.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`). `value` must be NULL (reset to
/// the default) or a valid NUL-terminated UTF-8 string, which is copied;
/// invalid UTF-8 is `INVALID_ARGUMENT`.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_app_package_id(
    options: *mut BugseeOptions,
    value: *const c_char,
) -> BugseeStatus {
    guarded_result(|| {
        let options = unsafe { options_mut(options) }?;
        let value = unsafe { cstr_optional(value, "app_package_id") }?;
        options.app_package_id = value;
        Ok(())
    })
}

/// Native crash capture (signal / exception handlers). Default on. A managed
/// host (JVM, V8, CLR, PHP) that owns native crash handling should turn it off.
///
/// On is the SDK's choice of kinds (`BUGSEE_CRASH_SIGNAL_DEFAULT`), off is none;
/// to choose kinds use `bugsee_options_set_crash_signals`. Whichever of the two
/// is called last wins.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`). Any non-zero `enabled` is true.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_native_crash_capture(
    options: *mut BugseeOptions,
    enabled: i32,
) -> BugseeStatus {
    guarded_result(|| {
        let bits = if enabled != 0 {
            BUGSEE_CRASH_SIGNAL_DEFAULT
        } else {
            0
        };
        unsafe { options_mut(options) }?.crash_signals = Some(bits as u16);
        Ok(())
    })
}

/// Choose which native crash kinds the SDK intercepts: a bit set of the
/// `BUGSEE_CRASH_SIGNAL_*` values. Default: `BUGSEE_CRASH_SIGNAL_DEFAULT`, which
/// is the six fault kinds (ABRT, SEGV, BUS, ILL, FPE, TRAP) and SYS.
///
/// * `0` turns native crash capture off, like
///   `bugsee_options_set_native_crash_capture(options, 0)`. Leave out the kinds a
///   host runtime handles itself (SEGV and BUS for a managed runtime), or turn
///   capture off, when the host owns native crash handling.
/// * `BUGSEE_CRASH_SIGNAL_DEFAULT` counts only when it is the only bit set.
///   `BUGSEE_CRASH_SIGNAL_ALL` is every default kind; add the opt-in kinds
///   `BUGSEE_CRASH_SIGNAL_QUIT` and `BUGSEE_CRASH_SIGNAL_PIPE` with `|`.
/// * Bits the SDK does not know are dropped; a non-zero value left with no known
///   bit means the default set, so a typo never turns capture off.
/// * Values above 0xFFFF are `INVALID_ARGUMENT`.
/// * The optional kinds (SYS, QUIT, PIPE) are skipped when the signal is ignored
///   (`SIG_IGN`) at launch, SYS also when another handler owns it (on Android it
///   chains to the platform's crash dumper instead), and QUIT and PIPE chain to an
///   existing handler (a host handler that exits the process from inside itself
///   leaves the crash marker written before it was called, so such a host should
///   not select them). They have no effect on Windows, and QUIT none on Android.
///
/// The set is fixed once the SDK has launched.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`).
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_crash_signals(
    options: *mut BugseeOptions,
    signals: u32,
) -> BugseeStatus {
    guarded_result(|| {
        let options = unsafe { options_mut(options) }?;
        let bits = u16::try_from(signals)
            .map_err(|_| invalid("crash signals must fit in 16 bits (at most 0xFFFF)"))?;
        options.crash_signals = Some(bits);
        Ok(())
    })
}

/// System telemetry sampling (battery, memory, network, ...). Default on.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`). Any non-zero `enabled` is true.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_system_telemetry(
    options: *mut BugseeOptions,
    enabled: i32,
) -> BugseeStatus {
    guarded_result(|| {
        unsafe { options_mut(options) }?.system_telemetry = Some(enabled != 0);
        Ok(())
    })
}

/// Report a main-thread Rust panic from the panic hook, outside any guarded call,
/// without waiting for the next launch. Default off. A panic on a non-main thread that
/// no guard covers is reported from the hook either way, as a non-fatal error.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`). Any non-zero `enabled` is true.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_report_panics_from_hook(
    options: *mut BugseeOptions,
    enabled: i32,
) -> BugseeStatus {
    guarded_result(|| {
        unsafe { options_mut(options) }?.report_panics_from_hook = Some(enabled != 0);
        Ok(())
    })
}

/// PII / secret scrubbing of every report. Default on; turning it off sends
/// reports exactly as captured.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`). Any non-zero `enabled` is true.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_scrubbing(
    options: *mut BugseeOptions,
    enabled: i32,
) -> BugseeStatus {
    guarded_result(|| {
        unsafe { options_mut(options) }?.scrubbing = Some(enabled != 0);
        Ok(())
    })
}

/// Report rate limiting. Default on.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`). Any non-zero `enabled` is true.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_rate_limiting(
    options: *mut BugseeOptions,
    enabled: i32,
) -> BugseeStatus {
    guarded_result(|| {
        unsafe { options_mut(options) }?.rate_limiting = Some(enabled != 0);
        Ok(())
    })
}

/// Whether the application is a debug build (`environment.app.debug`). Unset,
/// the field is omitted: only the host knows how it was built.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`). Any non-zero `debug` is true.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_app_debug(
    options: *mut BugseeOptions,
    debug: i32,
) -> BugseeStatus {
    guarded_result(|| {
        unsafe { options_mut(options) }?.app_debug = Some(debug != 0);
        Ok(())
    })
}

/// Release-health session tracking. Default off.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`). Any non-zero `enabled` is true.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_release_health(
    options: *mut BugseeOptions,
    enabled: i32,
) -> BugseeStatus {
    guarded_result(|| {
        unsafe { options_mut(options) }?.release_health = Some(enabled != 0);
        Ok(())
    })
}

/// Fraction of non-fatal reports to keep, in `[0.0, 1.0]` (default 1.0; crashes
/// are never sampled out). NaN or an out-of-range value is `INVALID_ARGUMENT`.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`).
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_sample_rate(
    options: *mut BugseeOptions,
    rate: f64,
) -> BugseeStatus {
    guarded_result(|| {
        let options = unsafe { options_mut(options) }?;
        if !(0.0..=1.0).contains(&rate) {
            return Err(invalid("sample_rate must be within [0.0, 1.0]"));
        }
        options.sample_rate = Some(rate);
        Ok(())
    })
}

/// Longest time `launch` may spend recovering a previous crash, in
/// milliseconds. Default 500 ms. 0 skips
/// the launch pass entirely: crashes are recovered in the background instead.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`).
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_launch_recovery_budget_ms(
    options: *mut BugseeOptions,
    budget_ms: u32,
) -> BugseeStatus {
    guarded_result(|| {
        unsafe { options_mut(options) }?.launch_recovery_budget =
            Some(Duration::from_millis(budget_ms as u64));
        Ok(())
    })
}

/// Flush pending reports for up to `timeout_ms` when the process exits through
/// the normal runtime exit path, then end the session cleanly. On Windows this
/// covers `exit()` and `ExitProcess` (which `std::process::exit` calls); under
/// `ExitProcess` the SDK writes the capture entries not yet on disk and ends the session
/// (a report still queued stays an abnormal exit, reported next launch)
/// (`_exit` ends the same way; a host on a different C runtime than the shared UCRT
/// also gets only that). Launching with it set pins the library in memory. The
/// `ExitProcess` step allocates, so a host with a custom allocator that uses user-mode
/// spin locks should call `bugsee_shutdown` before exiting instead.
/// 0 = off, which is the default.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`).
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_flush_at_exit_ms(
    options: *mut BugseeOptions,
    timeout_ms: u32,
) -> BugseeStatus {
    guarded_result(|| {
        unsafe { options_mut(options) }?.flush_at_exit =
            (timeout_ms > 0).then(|| Duration::from_millis(timeout_ms as u64));
        Ok(())
    })
}

/// End an early start (`bugsee_start_early`) cleanly when the process exits, so
/// a clean exit that no launch followed is not reported as an abnormal exit by
/// the next launch. Read by `bugsee_start_early` only; default off, any non-zero
/// `enabled` is true.
///
/// Covers `exit()` / return from `main` on Unix and, on Windows, `exit()` and
/// `ExitProcess` (so a Windows `_exit`, which ends there, counts too); not Unix
/// `_exit`, `exec` or a signal. The hook only ends the early
/// session: it never waits or spawns a thread and takes the SDK's lock with a
/// try-lock, giving up (an abnormal exit, the safe side) if it is held. It does
/// nothing after a launch has taken the early start over (the launched SDK has
/// its own exit handling, `bugsee_options_set_flush_at_exit_ms`), after
/// `bugsee_stop` or `bugsee_shutdown`, when a fault left crash evidence, or in a
/// forked child for its parent's session, so it is safe to run before or after the host's own exit
/// handlers, and runs at most once. The native handlers stay installed until
/// the process is gone, so a fault after the hook ran (in an exit handler that
/// runs later, such as a C++ static destructor or an interpreter finalizer, or
/// on a thread still running, or one still inside the native handler on another
/// thread when the hook runs) is not recovered, and a
/// host signal handler installed after the early start that ends the process
/// with `exit` looks like a clean exit. Call `bugsee_stop` before unloading the library
/// (`dlclose`). On Windows, an early start with it on pins the library in memory, and the
/// `ExitProcess` step allocates, so a host with a custom allocator that uses
/// user-mode spin locks should call `bugsee_stop` before exiting instead. The
/// hook allocates, so do not call `exit` from a signal handler with it on. On
/// Windows the default Ctrl+C, close and logoff handling of a console process
/// ends in `ExitProcess` and so counts as a deliberate exit; on Unix other than
/// macOS a raw exit system call (`exit_group` on Linux, as Go's `os.Exit` makes)
/// skips the hook, like a Unix `_exit`.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`).
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_end_early_at_exit(
    options: *mut BugseeOptions,
    enabled: i32,
) -> BugseeStatus {
    guarded_result(|| {
        unsafe { options_mut(options) }?.end_early_at_exit = Some(enabled != 0);
        Ok(())
    })
}

/// Choose the crash handler (default `BUGSEE_MONITOR_AUTO`): one of
/// `BUGSEE_MONITOR_AUTO`, `BUGSEE_MONITOR_IN_PROCESS` or
/// `BUGSEE_MONITOR_SEPARATE_BINARY`.
///
/// The out-of-process monitor is a small companion process that outlives the
/// host, so a crash that leaves the host unable to write anything can still be
/// recorded. It exists only in a library built with the cargo feature
/// `out-of-process` (off by default) and only runs on Linux, macOS and Windows.
/// The in-process handler is installed in every mode and stays the safety net: a
/// monitor adds to it and never replaces it. A host that is a C or interpreter
/// process cannot re-execute itself, so a monitor is always the separate
/// `bugsee-monitor` executable of the same version as the library. It is looked
/// for at the path from `bugsee_options_set_monitor_path`, else in the directory
/// of this library (not when the library was loaded by a relative path: the loader
/// then reports no absolute directory, and such a host sets the path or
/// `BUGSEE_MONITOR`), else next to the host's executable, else at the path in the
/// `BUGSEE_MONITOR` environment variable; never on `PATH`, and never in the current
/// directory unless a relative path you gave is read against it. Not found, or any failure to start it, means the in-process handler
/// alone (`SEPARATE_BINARY` logs that once; `AUTO` says nothing); `bugsee_launch*`
/// does not fail for it. The executable runs with the host's permissions and before
/// it can say which version it is: install it where only your installer can write,
/// as for the library itself. `bugsee_crash_backend` says which one a launch got. With a
/// monitor, `bugsee_launch*` waits for it to start: normally a few tens of
/// milliseconds, at worst about seven seconds (nine if a monitor that fails resists
/// being ended) before it gives up and runs in-process. The crash handler is
/// already installed during that wait. A relaunch first ends the previous launch's
/// monitor, up to about five seconds more.
///
/// `AUTO` starts the monitor only when the dump level is not `OFF` and the monitor
/// has an engine that writes real dumps, which this release does not: until one
/// ships, `AUTO` is the in-process handler and `SEPARATE_BINARY` runs the monitor.
/// A monitor is one extra process per launch, which a short-lived host (a command
/// line tool, a request-per-process script) pays every time.
///
/// Returns `UNSUPPORTED` for `SEPARATE_BINARY` in a library built without the
/// feature, and `INVALID_ARGUMENT` for any other value.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`).
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_monitor_mode(
    options: *mut BugseeOptions,
    mode: i32,
) -> BugseeStatus {
    guarded_result(|| {
        let options = unsafe { options_mut(options) }?;
        match mode {
            BUGSEE_MONITOR_AUTO | BUGSEE_MONITOR_IN_PROCESS => {}
            BUGSEE_MONITOR_SEPARATE_BINARY => {
                if !cfg!(feature = "out-of-process") {
                    return Err(fail(
                        BugseeStatus::Unsupported,
                        "this library was built without the out-of-process monitor",
                    ));
                }
            }
            _ => return Err(invalid("unknown monitor mode")),
        }
        options.monitor_mode = Some(mode);
        Ok(())
    })
}

/// The path of the `bugsee-monitor` executable. When set it is the only place
/// looked at (a wrong path means no monitor, never a search elsewhere). NULL =
/// look in the default places (see `bugsee_options_set_monitor_mode`). The path
/// is copied.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`). `value` must be NULL or a valid
/// NUL-terminated UTF-8 string; invalid UTF-8 is `INVALID_ARGUMENT`.
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_monitor_path(
    options: *mut BugseeOptions,
    value: *const c_char,
) -> BugseeStatus {
    guarded_result(|| {
        let options = unsafe { options_mut(options) }?;
        let value = unsafe { cstr_optional(value, "monitor_path") }?;
        options.monitor_path = value.map(PathBuf::from);
        Ok(())
    })
}

/// The crash dump level (default `BUGSEE_DUMP_LEVEL_MINIMAL`): `OFF`, `MINIMAL`
/// or `STACKS`. `OFF` is today's evidence only; `MINIMAL` is meant to add every
/// thread's frames, thread names, the exception record, the module list and the
/// crashed thread's registers, with nothing from memory uploaded; `STACKS` a small
/// dump with stack memory and all registers, capped at 2 MiB (see
/// `bugsee_options_set_dump_size_cap`), which is uploaded and cannot be redacted.
/// A full-memory dump is never offered. **Nothing writes either of those yet**:
/// the in-process handler writes a marker and the monitor has only a no-op dump
/// engine, so for now the level decides only what a dump that a crash-writer
/// process left is attached to the report (at `STACKS`), and is handed to the
/// monitor, which runs no engine at `OFF`. `INVALID_ARGUMENT` for any other value.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`).
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_dump_level(
    options: *mut BugseeOptions,
    level: i32,
) -> BugseeStatus {
    guarded_result(|| {
        let options = unsafe { options_mut(options) }?;
        if !matches!(
            level,
            BUGSEE_DUMP_LEVEL_OFF | BUGSEE_DUMP_LEVEL_MINIMAL | BUGSEE_DUMP_LEVEL_STACKS
        ) {
            return Err(invalid("unknown dump level"));
        }
        options.dump_level = Some(level);
        Ok(())
    })
}

/// The largest size of one crash dump the monitor writes, in bytes (default
/// 2 MiB). A dump over the cap is dropped and the rest of the crash evidence is
/// kept. Read only when a monitor runs.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`).
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_dump_size_cap(
    options: *mut BugseeOptions,
    bytes: u64,
) -> BugseeStatus {
    guarded_result(|| {
        unsafe { options_mut(options) }?.dump_size_cap = Some(bytes);
        Ok(())
    })
}

/// Which crash handler the launch runs, written to `*out_backend` as
/// `BUGSEE_CRASH_BACKEND_IN_PROCESS`, `BUGSEE_CRASH_BACKEND_OUT_OF_PROCESS` or
/// `BUGSEE_CRASH_BACKEND_NONE` (the in-process handler is installed in the first
/// two; the second also has a monitor process, which may have died since: crashes
/// are then recorded by the in-process handler alone; the third has no native
/// handler at all, and `bugsee_crash_backend_reason` says why). `NOT_LAUNCHED`
/// (and `*out_backend` = 0) before launch. Unknown values must be treated as "not
/// out-of-process".
///
/// # Safety
/// `out_backend` must be a valid pointer to a writable `int32_t` (NULL is
/// `INVALID_ARGUMENT`).
#[no_mangle]
pub unsafe extern "C" fn bugsee_crash_backend(out_backend: *mut i32) -> BugseeStatus {
    guarded_result(|| {
        if out_backend.is_null() {
            return Err(invalid("out_backend must not be NULL"));
        }
        unsafe { *out_backend = 0 };
        let Some(status) = Bugsee::crash_backend() else {
            return Err(fail(BugseeStatus::NotLaunched, "the SDK is not launched"));
        };
        unsafe {
            *out_backend = match status.backend {
                bugsee::CrashBackend::OutOfProcess => BUGSEE_CRASH_BACKEND_OUT_OF_PROCESS,
                bugsee::CrashBackend::NotInstalled => BUGSEE_CRASH_BACKEND_NONE,
                _ => BUGSEE_CRASH_BACKEND_IN_PROCESS,
            }
        };
        Ok(())
    })
}

/// Why no monitor runs, as a UTF-8 string written to `buf` (at most `cap - 1` bytes
/// and a terminating NUL), for hosts that asked for one and want to know why they
/// did not get it (the monitor executable was not found, is of another version,
/// the target cannot run it, and so on). The text is for logs, not for display, and
/// its wording may change. Returns the length of the whole text in bytes, not
/// counting the NUL, so a result of `cap` or more means it was cut: call again with
/// a larger buffer, or with `buf` NULL and `cap` 0 to ask for the length alone.
/// Returns 0, and writes an empty string, when the SDK is not launched, when a
/// monitor runs, or when none was asked for (`BUGSEE_MONITOR_IN_PROCESS`); the
/// exceptions are a launch with no native crash handler at all, a forked child, and
/// a relaunch whose handler could not be installed: they say that they have the
/// in-process handler only (or none).
///
/// # Safety
/// `buf` must be NULL or valid for writes of `cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn bugsee_crash_backend_reason(buf: *mut c_char, cap: usize) -> usize {
    let text = bugsee::guard(|| {
        Bugsee::crash_backend()
            .and_then(|s| s.fallback_reason)
            .unwrap_or_default()
    })
    .map(|mut t| {
        t.retain(|c| c != '\0');
        t
    })
    .unwrap_or_default();
    let bytes = text.as_bytes();
    if !buf.is_null() && cap > 0 {
        // Cut at a character boundary, so the host never gets half a character.
        let mut n = bytes.len().min(cap - 1);
        while n > 0 && !text.is_char_boundary(n) {
            n -= 1;
        }
        // SAFETY: `n + 1 <= cap`, and the caller promised `cap` writable bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf.cast::<u8>(), n);
            *buf.add(n) = 0;
        }
    }
    bytes.len()
}

/// Whether `addr` lies in the main program rather than in a shared library. For
/// the main program the loader reports a name the process was started with
/// (`argv[0]` on glibc, which whoever started it chose; a path of the loader's own
/// on musl), so that answer is not used for it. The main program is the object
/// whose program headers are the ones the kernel gave the process (`AT_PHDR`),
/// whatever its name.
#[cfg(all(feature = "out-of-process", target_os = "linux"))]
fn address_is_in_main_program(addr: usize) -> bool {
    struct Search {
        addr: usize,
        in_main: bool,
    }
    unsafe extern "C" fn visit(
        info: *mut libc::dl_phdr_info,
        _size: libc::size_t,
        data: *mut libc::c_void,
    ) -> libc::c_int {
        // SAFETY: the loader passes a valid `dl_phdr_info` and our own `Search`.
        let (info, search) = unsafe { (&*info, &mut *(data as *mut Search)) };
        for i in 0..info.dlpi_phnum as usize {
            // SAFETY: `i` is below the number of program headers the loader reports.
            let ph = unsafe { &*info.dlpi_phdr.add(i) };
            if ph.p_type != libc::PT_LOAD {
                continue;
            }
            let start = (info.dlpi_addr as usize).wrapping_add(ph.p_vaddr as usize);
            if search.addr >= start && search.addr - start < ph.p_memsz as usize {
                // SAFETY: `getauxval` only reads the process's auxiliary vector.
                let main_phdr = unsafe { libc::getauxval(libc::AT_PHDR) } as usize;
                search.in_main = info.dlpi_phdr as usize == main_phdr;
                return 1;
            }
        }
        0
    }
    let mut search = Search {
        addr,
        in_main: false,
    };
    // SAFETY: the callback only reads what the loader passes and writes `search`.
    unsafe {
        libc::dl_iterate_phdr(Some(visit), (&mut search as *mut Search).cast());
    }
    search.in_main
}

/// The directory of the loaded library, where a packager puts `bugsee-monitor`.
/// `None` when this code is in the main program (the host's own directory is
/// looked at anyway), when the loader reports a relative name, or when it names
/// no existing file.
#[cfg(all(feature = "out-of-process", unix))]
fn library_dir() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    #[cfg(target_os = "linux")]
    if address_is_in_main_program(library_dir as *const () as usize) {
        return None;
    }
    // SAFETY: `dladdr` reads the address of a function of this library and fills
    // a plain struct; `dli_fname` is a NUL-terminated string owned by the loader,
    // copied before anything else runs.
    let path = unsafe {
        let mut info: libc::Dl_info = std::mem::zeroed();
        let here = library_dir as *const () as *const libc::c_void;
        if libc::dladdr(here, &mut info) == 0 || info.dli_fname.is_null() {
            return None;
        }
        std::ffi::OsStr::from_bytes(CStr::from_ptr(info.dli_fname).to_bytes()).to_owned()
    };
    let path = PathBuf::from(path);
    // A relative name (the loader reports the name it was given) is read against
    // the current directory, which is not to be trusted.
    // Where the loader still reports a name it was not given by a shared object
    // (a statically linked host elsewhere than Linux's glibc and musl), it is used
    // only when it names a file that exists.
    (path.is_absolute() && path.is_file()).then(|| path.parent().map(PathBuf::from))?
}

/// A target with neither: nowhere to look.
#[cfg(all(feature = "out-of-process", not(any(unix, windows))))]
fn library_dir() -> Option<PathBuf> {
    None
}

#[cfg(all(feature = "out-of-process", windows))]
fn library_dir() -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleFileNameW, GetModuleHandleExW, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    };
    // SAFETY: the flags make the address a pointer into this module, and the buffer
    // is as long as the length passed.
    let path = unsafe {
        let mut module = std::ptr::null_mut();
        if GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            library_dir as *const () as *const u16,
            &mut module,
        ) == 0
        {
            return None;
        }
        let mut buf = vec![0u16; 32768];
        let n = GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) as usize;
        if n == 0 || n >= buf.len() {
            return None;
        }
        std::ffi::OsString::from_wide(&buf[..n])
    };
    PathBuf::from(path).parent().map(PathBuf::from)
}

/// Launch the SDK with the settings in `options`. The handle is only read, not
/// consumed: free it with `bugsee_options_free` afterwards. Launching while
/// already launched replaces the running SDK.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is modifying during the call (NULL is `INVALID_ARGUMENT`).
#[no_mangle]
pub unsafe extern "C" fn bugsee_launch_with_options(options: *const BugseeOptions) -> BugseeStatus {
    guarded(|| {
        let Some(options) = (unsafe { options.as_ref() }) else {
            return invalid("options must not be NULL");
        };
        launch_with_options(options.to_launch_options())
    })
}

/// Arm crash capture before `bugsee_launch_with_options`, from the same
/// `options` handle. Call it first thing in the host process (an interpreter
/// calls it as it loads the extension), ahead of anything that can crash before
/// the host is ready to launch.
///
/// It arms only what writes local evidence: the native crash handlers and, for a
/// Rust host, the panic observer. Nothing else starts; there is no network
/// activity, no capture and no buffering of events logged before the launch. Only
/// the options that decide where and how a crash is recorded are read: the data
/// directory (and the app token that names the default one), the application
/// identity and the crash signal set. Everything else takes effect at launch.
///
/// A crash between this call and the launch is reported by the next launch, as
/// the release described here. Launch with the same data directory: the launch
/// takes the early session over. On Unix the handlers stay armed across the
/// handover; on Windows the early native handler is removed first, so a fault
/// during that swap has no native handler.
/// If the launch never comes, call `bugsee_stop` on every clean exit path, an
/// early return or an error exit included: it disarms the early start, and a
/// process that ends without it is reported once as an abnormal exit by the next
/// launch. `flush_at_exit` does not apply to an early start; opt in to
/// `bugsee_options_set_end_early_at_exit` to have a clean process exit end it.
/// Calling it again, or after the launch, is a no-op that returns `OK`. It
/// returns `INTERNAL_ERROR` when there is no writable data directory or the
/// session or the handlers cannot be set up. A forked
/// child does not inherit the early start.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is modifying during the call (NULL is `INVALID_ARGUMENT`).
#[no_mangle]
pub unsafe extern "C" fn bugsee_start_early(options: *const BugseeOptions) -> BugseeStatus {
    guarded(|| {
        let Some(options) = (unsafe { options.as_ref() }) else {
            return invalid("options must not be NULL");
        };
        match Bugsee::start_early(&options.to_launch_options()) {
            Ok(guard) => {
                // Ended by `bugsee_stop` (or taken over by the launch), not by a
                // guard that would drop here.
                std::mem::forget(guard);
                BugseeStatus::Ok
            }
            Err(e) => fail(
                BugseeStatus::InternalError,
                format!("early start failed: {e}"),
            ),
        }
    })
}

/// Launch the SDK with default options for `app_token`.
///
/// # Safety
/// `app_token` must be a valid NUL-terminated UTF-8 string (NULL is
/// `INVALID_ARGUMENT`); it is copied, so it need only live for the call.
#[no_mangle]
pub unsafe extern "C" fn bugsee_launch(app_token: *const c_char) -> BugseeStatus {
    guarded(|| {
        let token = match unsafe { cstr_required(app_token, "app_token") } {
            Ok(t) => t,
            Err(status) => return status,
        };
        launch_with_options(plain_options(token))
    })
}

/// Launch with an explicit API endpoint override (for testing / self-hosting).
///
/// # Safety
/// `app_token` must be a valid NUL-terminated UTF-8 string (NULL is
/// `INVALID_ARGUMENT`). `endpoint` may be NULL (the default endpoint) or a valid
/// NUL-terminated UTF-8 string; invalid UTF-8 is `INVALID_ARGUMENT`. Both are
/// copied, so they need only live for the call.
#[no_mangle]
pub unsafe extern "C" fn bugsee_launch_with_endpoint(
    app_token: *const c_char,
    endpoint: *const c_char,
) -> BugseeStatus {
    guarded(|| {
        let token = match unsafe { cstr_required(app_token, "app_token") } {
            Ok(t) => t,
            Err(status) => return status,
        };
        let mut options = plain_options(token);
        let endpoint = match unsafe { cstr_optional(endpoint, "endpoint") } {
            Ok(e) => e,
            Err(status) => return status,
        };
        if let Some(ep) = endpoint {
            options = options.endpoint(ep);
        }
        launch_with_options(options)
    })
}

fn launch_with_options(options: LaunchOptions) -> BugseeStatus {
    match Bugsee::launch_with(options) {
        Ok(guard) => {
            // The SDK lifetime is controlled explicitly via bugsee_stop, so the
            // guard must not drop here (which would stop the SDK immediately).
            std::mem::forget(guard);
            BugseeStatus::Ok
        }
        Err(e) => fail(BugseeStatus::InternalError, format!("launch failed: {e}")),
    }
}

/// Stop the SDK, flushing pending work. Also ends an early start
/// (`bugsee_start_early`) that no launch has taken over.
#[no_mangle]
pub extern "C" fn bugsee_stop() -> BugseeStatus {
    guarded(|| {
        Bugsee::stop();
        BugseeStatus::Ok
    })
}

/// Whether the SDK is launched and not paused (1 = yes, 0 = no).
#[no_mangle]
pub extern "C" fn bugsee_is_active() -> i32 {
    match bugsee::guard(Bugsee::is_active) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(payload) => {
            drop_payload(payload);
            0
        }
    }
}

/// Pause capture.
#[no_mangle]
pub extern "C" fn bugsee_pause() -> BugseeStatus {
    guarded(|| {
        Bugsee::pause();
        BugseeStatus::Ok
    })
}

/// Resume capture.
#[no_mangle]
pub extern "C" fn bugsee_resume() -> BugseeStatus {
    guarded(|| {
        Bugsee::resume();
        BugseeStatus::Ok
    })
}

/// Log a message at `level` (1=Error … 5=Verbose; anything else is
/// `INVALID_ARGUMENT`).
///
/// # Safety
/// `message` must be a valid NUL-terminated UTF-8 string (NULL is
/// `INVALID_ARGUMENT`); it is copied.
#[no_mangle]
pub unsafe extern "C" fn bugsee_log(level: i32, message: *const c_char) -> BugseeStatus {
    guarded(|| {
        let Some(level) = level_from_int(level) else {
            return invalid("log level must be 1 (error) to 5 (verbose)");
        };
        let msg = match unsafe { cstr_required(message, "message") } {
            Ok(m) => m,
            Err(status) => return status,
        };
        Bugsee::log(level, msg);
        BugseeStatus::Ok
    })
}

/// Record a developer event.
///
/// # Safety
/// `name` must be a valid NUL-terminated UTF-8 string (NULL is
/// `INVALID_ARGUMENT`); it is copied.
#[no_mangle]
pub unsafe extern "C" fn bugsee_event(name: *const c_char) -> BugseeStatus {
    guarded(|| {
        let name = match unsafe { cstr_required(name, "name") } {
            Ok(n) => n,
            Err(status) => return status,
        };
        Bugsee::event(name);
        BugseeStatus::Ok
    })
}

/// Record a developer event with a JSON object of parameters.
///
/// # Safety
/// `name` must be a valid NUL-terminated UTF-8 string (NULL is
/// `INVALID_ARGUMENT`). `params_json` may be NULL (no parameters) or a valid
/// NUL-terminated UTF-8 JSON object; anything else is `INVALID_ARGUMENT`. Both are
/// copied.
#[no_mangle]
pub unsafe extern "C" fn bugsee_event_with_params(
    name: *const c_char,
    params_json: *const c_char,
) -> BugseeStatus {
    guarded(|| {
        let name = match unsafe { cstr_required(name, "name") } {
            Ok(n) => n,
            Err(status) => return status,
        };
        let params_json = match unsafe { cstr_optional(params_json, "params_json") } {
            Ok(p) => p,
            Err(status) => return status,
        };
        let params = match params_json {
            Some(json) => match serde_json::from_str::<Map<String, Value>>(&json) {
                Ok(m) => m,
                Err(e) => return invalid(&format!("params_json is not a JSON object: {e}")),
            },
            None => Map::new(),
        };
        Bugsee::event_with(name, params);
        BugseeStatus::Ok
    })
}

/// Record a named value trace (value is a JSON scalar/array/object).
///
/// # Safety
/// Both pointers must be valid NUL-terminated UTF-8 strings (NULL is
/// `INVALID_ARGUMENT`); they are copied. `value_json` must be valid JSON.
#[no_mangle]
pub unsafe extern "C" fn bugsee_trace(
    name: *const c_char,
    value_json: *const c_char,
) -> BugseeStatus {
    guarded(|| {
        let name = match unsafe { cstr_required(name, "name") } {
            Ok(n) => n,
            Err(status) => return status,
        };
        let json = match unsafe { cstr_required(value_json, "value_json") } {
            Ok(j) => j,
            Err(status) => return status,
        };
        match serde_json::from_str::<Value>(&json) {
            Ok(value) => {
                Bugsee::trace(name, value);
                BugseeStatus::Ok
            }
            Err(e) => invalid(&format!("value_json is not valid JSON: {e}")),
        }
    })
}

/// Set the user identifier.
///
/// # Safety
/// `email` must be a valid NUL-terminated UTF-8 string (NULL is
/// `INVALID_ARGUMENT`); it is copied.
#[no_mangle]
pub unsafe extern "C" fn bugsee_set_email(email: *const c_char) -> BugseeStatus {
    guarded(|| {
        let email = match unsafe { cstr_required(email, "email") } {
            Ok(e) => e,
            Err(status) => return status,
        };
        Bugsee::set_email(email);
        BugseeStatus::Ok
    })
}

/// Set a report-level attribute (value is a JSON value).
///
/// # Safety
/// Both pointers must be valid NUL-terminated UTF-8 strings (NULL is
/// `INVALID_ARGUMENT`); they are copied. `value_json` must be valid JSON.
#[no_mangle]
pub unsafe extern "C" fn bugsee_set_attribute(
    key: *const c_char,
    value_json: *const c_char,
) -> BugseeStatus {
    guarded(|| {
        let key = match unsafe { cstr_required(key, "key") } {
            Ok(k) => k,
            Err(status) => return status,
        };
        let json = match unsafe { cstr_required(value_json, "value_json") } {
            Ok(j) => j,
            Err(status) => return status,
        };
        match serde_json::from_str::<Value>(&json) {
            Ok(value) => {
                Bugsee::set_attribute(key, value);
                BugseeStatus::Ok
            }
            Err(e) => invalid(&format!("value_json is not valid JSON: {e}")),
        }
    })
}

/// Report a handled exception (name + reason) from the host language. This is
/// lossy: it records a message issue with the Rust backtrace of the call site,
/// not the host's stack. Prefer `bugsee_report_error`.
///
/// # Safety
/// Both pointers may be NULL (`name` defaults to "Exception", `reason` to "") or
/// valid NUL-terminated UTF-8 strings; invalid UTF-8 is `INVALID_ARGUMENT`. Both
/// are copied.
#[no_mangle]
pub unsafe extern "C" fn bugsee_capture_exception(
    name: *const c_char,
    reason: *const c_char,
) -> BugseeStatus {
    guarded(|| {
        let name = match unsafe { cstr_optional(name, "name") } {
            Ok(n) => n,
            Err(status) => return status,
        };
        let reason = match unsafe { cstr_optional(reason, "reason") } {
            Ok(r) => r,
            Err(status) => return status,
        };
        let name = name.unwrap_or_else(|| "Exception".to_string());
        let reason = reason.unwrap_or_default();
        Bugsee::capture_message(LogLevel::Error, format!("{name}: {reason}"));
        BugseeStatus::Ok
    })
}

/// Trigger an immediate manual report.
#[no_mangle]
pub extern "C" fn bugsee_upload() -> BugseeStatus {
    guarded(|| {
        Bugsee::upload();
        BugseeStatus::Ok
    })
}

/// Block until pending work drains, or `timeout_ms` elapses. Returns `Ok` when nothing
/// is left for this process to send (an upload that the host has taken over, see
/// `bugsee_options_set_network`, is not waited for), `Timeout` if the SDK is launched but the queue did not drain in
/// time, or `NotLaunched` if the SDK is not launched (never launched, or
/// stopped).
#[no_mangle]
pub extern "C" fn bugsee_flush(timeout_ms: u32) -> BugseeStatus {
    guarded(|| {
        if !Bugsee::is_launched() {
            return fail(BugseeStatus::NotLaunched, "the SDK is not launched");
        }
        if Bugsee::flush(Duration::from_millis(timeout_ms as u64)) {
            BugseeStatus::Ok
        } else {
            fail(
                BugseeStatus::Timeout,
                "flush did not drain before the timeout",
            )
        }
    })
}

/// Flush, then stop: the call to make before a deliberate exit. Waits up to
/// `timeout_ms` for captured work to be persisted and the queue to drain, then
/// stops the SDK whatever the outcome. Returns `OK` if everything was delivered,
/// `TIMEOUT` if not (undelivered reports stay in the durable queue for the next
/// launch in disk mode; the SDK is stopped either way), or `NOT_LAUNCHED` (an
/// early start (`bugsee_start_early`) that no launch took over is ended too).
/// Worst-case blocking time is `timeout_ms` plus about 4 seconds, and up to about
/// 5 seconds more while an out-of-process monitor is ended.
#[no_mangle]
pub extern "C" fn bugsee_shutdown(timeout_ms: u32) -> BugseeStatus {
    guarded(|| {
        if !Bugsee::is_launched() {
            // An early start that no launch took over ends here too: this is the
            // call a host makes on its way out.
            Bugsee::stop_early();
            return fail(BugseeStatus::NotLaunched, "the SDK is not launched");
        }
        if Bugsee::shutdown(Duration::from_millis(timeout_ms as u64)) {
            BugseeStatus::Ok
        } else {
            fail(
                BugseeStatus::Timeout,
                "shutdown flush did not drain before the timeout; the SDK is stopped",
            )
        }
    })
}

/// Give the **calling thread** an alternate signal stack, so a stack overflow on
/// it still reaches the crash handler. Call it early in every thread that the
/// host (not the SDK) creates and that may overflow its stack: interpreter
/// threads, C or C++ worker threads. Threads the SDK starts itself are prepared
/// automatically while native crash capture is enabled (the one helper thread
/// that lives for the whole process only if the first launch had capture on).
///
/// * Returns `OK` when the thread has an alternate stack on return: made by this
///   call, made by an earlier one, or already present (one the thread already
///   had is never replaced, and may be too small to unwind on: on macOS a
///   host-made stack smaller than the SDK's own gives no guarantee of capture,
///   and the call cannot tell).
///   `UNSUPPORTED` when there is nothing to set up on this platform (Windows,
///   iOS and any other target without native capture);
///   the call is then a harmless no-op, so treat it as success.
///   `INTERNAL_ERROR` when the stack could not be set up (out of memory or
///   address space, or refused by the kernel). Like every non-OK status, both
///   record a `bugsee_last_error` message, replacing the thread's previous one
///   (a pointer from an earlier `bugsee_last_error` call is then invalid), so a
///   host that calls this on every thread and tolerates `UNSUPPORTED` should not
///   hold such a pointer across it.
/// * Valid before `bugsee_launch*`, after it, and after `bugsee_stop`; it does
///   not need the SDK to be launched and never returns `NOT_LAUNCHED`.
/// * Idempotent and cheap to repeat. Acts only on the calling thread, so call it
///   from each thread that needs it. Thread-safe.
/// * The SDK owns the 128 KiB stack and releases it when the thread exits. There
///   is no release function, and the host must not free it. A host that sets
///   its own alternate stack on the thread should do so before this call (it is
///   then kept); one set afterwards simply replaces ours, which is then given
///   back at thread exit.
/// * Allocates, so never call it from a signal handler.
#[no_mangle]
pub extern "C" fn bugsee_prepare_current_thread() -> BugseeStatus {
    guarded(|| match Bugsee::prepare_current_thread() {
        bugsee::ThreadStack::Ready => BugseeStatus::Ok,
        bugsee::ThreadStack::Unsupported => fail(
            BugseeStatus::Unsupported,
            "nothing to prepare on this platform (no alternate signal stack is used)",
        ),
        bugsee::ThreadStack::Failed => fail(
            BugseeStatus::InternalError,
            "could not set up an alternate signal stack for this thread",
        ),
        // `ThreadStack` is non-exhaustive.
        _ => fail(
            BugseeStatus::InternalError,
            "unexpected thread preparation outcome",
        ),
    })
}

/// Opt in to a flush on `SIGTERM` / `SIGINT` (unix) or console control events
/// (Windows), waiting up to `timeout_ms`. Never on by default and it never
/// takes the signal from the host: the previous handler still runs. Idempotent
/// (a second call only updates the timeout) and valid before launch. Choose a
/// timeout below the orchestrator's grace period by at least 4 seconds (about 9
/// with an out-of-process monitor).
#[no_mangle]
pub extern "C" fn bugsee_install_termination_flush(timeout_ms: u32) -> BugseeStatus {
    guarded(
        || match Bugsee::install_termination_flush(Duration::from_millis(timeout_ms as u64)) {
            Ok(()) => BugseeStatus::Ok,
            Err(e) => fail(
                BugseeStatus::InternalError,
                format!("installing the termination flush failed: {e}"),
            ),
        },
    )
}

/// Bring the module list of the native crash handler up to date now. Call it
/// right after loading a library the process may crash inside at once (an
/// interpreter importing an extension module, a plugin host); the handler
/// keeps the list current by itself, but on Linux and Android only twice a
/// second, so a crash in the first half second after a load could not be
/// attributed to that library. Does nothing on Apple and Windows (the loader
/// reports every load and unload) and while no native handler is installed.
/// Call it from ordinary code, never from a signal handler. Valid at any time.
#[no_mangle]
pub extern "C" fn bugsee_refresh_modules() -> BugseeStatus {
    guarded(|| {
        Bugsee::refresh_native_modules();
        BugseeStatus::Ok
    })
}

/// Where the SDK keeps its state, as a bit set of `BUGSEE_STORAGE_*` flags
/// written to `*out_flags`; `NOT_LAUNCHED` (and `*out_flags` = 0) before launch.
/// Use it to confirm a deployment can recover from a crash: it needs
/// `BUGSEE_STORAGE_CRASH_RECOVERY`, and on a container
/// `BUGSEE_STORAGE_MAY_BE_EPHEMERAL` clear. Unknown bits must be ignored.
///
/// # Safety
/// `out_flags` must be a valid pointer to a writable `uint32_t` (NULL is
/// `INVALID_ARGUMENT`).
#[no_mangle]
pub unsafe extern "C" fn bugsee_storage_status(out_flags: *mut u32) -> BugseeStatus {
    guarded_result(|| {
        if out_flags.is_null() {
            return Err(invalid("out_flags must not be NULL"));
        }
        unsafe { *out_flags = 0 };
        let Some(status) = Bugsee::storage_status() else {
            return Err(fail(BugseeStatus::NotLaunched, "the SDK is not launched"));
        };
        let mut flags = 0;
        if status.mode == StorageMode::Disk {
            flags |= BUGSEE_STORAGE_DISK;
        }
        if status.degraded {
            flags |= BUGSEE_STORAGE_DEGRADED;
        }
        if status.crash_recovery_available() {
            flags |= BUGSEE_STORAGE_CRASH_RECOVERY;
        }
        if status.may_be_ephemeral() {
            flags |= BUGSEE_STORAGE_MAY_BE_EPHEMERAL;
        }
        unsafe { *out_flags = flags };
        Ok(())
    })
}

/// Largest `bugsee_report_error` document accepted, in bytes.
const MAX_ERROR_JSON: usize = 1 << 20;
/// Frames kept from a host error (the innermost are kept).
const MAX_HOST_FRAMES: usize = 512;
/// Cause-chain links kept from a host error.
const MAX_HOST_CAUSES: usize = 32;

/// An optional string field: `None` when absent or null, an error when mistyped.
fn str_field(obj: &Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("`{key}` must be a string")),
    }
}

/// Map one host frame object to a core `Frame`.
fn parse_frame(value: &Value, index: usize) -> Result<Frame, String> {
    let ctx = |e: String| format!("frames[{index}]: {e}");
    let obj = value
        .as_object()
        .ok_or_else(|| format!("frames[{index}] must be an object"))?;
    let function = str_field(obj, "function")
        .map_err(ctx)?
        .ok_or_else(|| format!("frames[{index}] needs a `function`"))?;
    let module = str_field(obj, "module").map_err(ctx)?;
    let file = str_field(obj, "file").map_err(ctx)?;
    let line = match obj.get("line") {
        None | Some(Value::Null) => -1,
        Some(v) => v
            .as_i64()
            .ok_or_else(|| format!("frames[{index}]: `line` must be an integer"))?,
    };
    // The model reserves -1 (unknown) and -2 (native); anything lower is unknown.
    let line = if line < -2 { -1 } else { line };
    let in_app = match obj.get("in_app") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(format!("frames[{index}]: `in_app` must be a boolean")),
    };
    let qualified = match &module {
        Some(m) if !m.is_empty() => format!("{m}::{function}"),
        _ => function.clone(),
    };
    let trace = match (&file, line) {
        (Some(f), l) if l >= 0 => format!("{qualified} ({f}:{l})"),
        (Some(f), _) => format!("{qualified} ({f})"),
        (None, _) => qualified,
    };
    Ok(Frame {
        trace,
        // Frames the host marks as not application code are hidden, so grouping
        // and the displayed crash site use the first in-app frame.
        hidden: !in_app,
        data: FrameData {
            source: file,
            member_class: module,
            member: Some(function),
            line,
        },
    })
}

/// A parsed `bugsee_report_error` document.
struct HostError {
    name: String,
    reason: String,
    causes: Vec<Cause>,
    frames: Vec<Frame>,
}

/// Parse and validate a `bugsee_report_error` document.
fn parse_host_error(json: &str) -> Result<HostError, String> {
    let value: Value = serde_json::from_str(json).map_err(|e| format!("not valid JSON: {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "the document must be a JSON object".to_string())?;
    match obj.get("handled") {
        None | Some(Value::Null) | Some(Value::Bool(true)) => {}
        Some(Value::Bool(false)) => return Err(
            "`handled: false` (an unhandled exception) is not supported by this entry point yet"
                .to_string(),
        ),
        Some(_) => return Err("`handled` must be a boolean".to_string()),
    }
    let name = str_field(obj, "name")?.unwrap_or_else(|| "Exception".to_string());
    let reason = str_field(obj, "reason")?.unwrap_or_default();

    let mut causes = Vec::new();
    match obj.get("causes") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for (i, item) in items.iter().enumerate() {
                let c = item
                    .as_object()
                    .ok_or_else(|| format!("causes[{i}] must be an object"))?;
                let ctx = |e: String| format!("causes[{i}]: {e}");
                let name = str_field(c, "name")
                    .map_err(ctx)?
                    .unwrap_or_else(|| "Error".to_string());
                let reason = str_field(c, "reason").map_err(ctx)?.unwrap_or_default();
                if causes.len() < MAX_HOST_CAUSES {
                    causes.push(Cause { name, reason });
                }
            }
        }
        Some(_) => return Err("`causes` must be an array".to_string()),
    }

    let mut frames = Vec::new();
    match obj.get("frames") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for (i, item) in items.iter().enumerate() {
                let frame = parse_frame(item, i)?;
                if frames.len() < MAX_HOST_FRAMES {
                    frames.push(frame);
                }
            }
        }
        Some(_) => return Err("`frames` must be an array".to_string()),
    }
    Ok(HostError {
        name,
        reason,
        causes,
        frames,
    })
}

/// Report a **handled** error caught by the host language, with the host's own
/// stack, as a non-fatal `error` issue. Unlike `bugsee_capture_exception`, no
/// Rust backtrace of the binding's glue is attached.
///
/// `json` points at `len` bytes of a UTF-8 JSON object (no NUL terminator is
/// needed; up to 1 MiB):
///
/// `{"name": "RuntimeError", "reason": "boom",
///   "causes": [{"name": "IOError", "reason": "disk full"}],
///   "frames": [{"function": "run", "module": "App.Job", "file": "job.php",
///               "line": 42, "in_app": true}]}`
///
/// `name` defaults to "Exception", `reason` to "". `frames` run innermost call
/// first (at most 512 are kept); `function` is required per frame, and a frame
/// with `"in_app": false` is hidden from grouping (an error with no in-app
/// frames groups by name and reason alone, so send them). `causes` runs outermost first
/// (at most 32 are kept). `handled` may be omitted or `true`; `false` (an
/// uncaught exception needing a synchronous, durable path) is rejected as
/// `INVALID_ARGUMENT` because that path is not implemented. Other unknown
/// fields are ignored. Does nothing (and returns
/// `OK`) before launch, like the other capture calls.
///
/// # Safety
/// `json` must point at `len` readable bytes that stay valid for the call (NULL
/// or a `len` of 0 is `INVALID_ARGUMENT`). Invalid UTF-8, malformed JSON, a
/// wrongly typed field or more than 1 MiB is `INVALID_ARGUMENT`; see
/// `bugsee_last_error`.
#[no_mangle]
pub unsafe extern "C" fn bugsee_report_error(json: *const c_char, len: usize) -> BugseeStatus {
    guarded_result(|| {
        if json.is_null() || len == 0 {
            return Err(invalid("json must be non-NULL with a non-zero length"));
        }
        if len > MAX_ERROR_JSON {
            return Err(invalid("json exceeds the 1 MiB limit"));
        }
        let bytes = unsafe { std::slice::from_raw_parts(json.cast::<u8>(), len) };
        let text = std::str::from_utf8(bytes).map_err(|_| invalid("json is not valid UTF-8"))?;
        let error = parse_host_error(text).map_err(|e| invalid(&format!("json: {e}")))?;
        Bugsee::capture_host_error(&error.name, &error.reason, &error.causes, error.frames);
        Ok(())
    })
}

/// `None` for a level outside 1..=5: the caller gets `INVALID_ARGUMENT`.
fn level_from_int(level: i32) -> Option<LogLevel> {
    match level {
        BUGSEE_LEVEL_ERROR => Some(LogLevel::Error),
        BUGSEE_LEVEL_WARNING => Some(LogLevel::Warning),
        BUGSEE_LEVEL_INFO => Some(LogLevel::Info),
        BUGSEE_LEVEL_DEBUG => Some(LogLevel::Debug),
        BUGSEE_LEVEL_VERBOSE => Some(LogLevel::Verbose),
        _ => None,
    }
}

/// A header of a `BugseeHttpRequest`.
#[repr(C)]
pub struct BugseeHttpHeader {
    pub name: *const c_char,
    pub value: *const c_char,
}

/// A request for the host to do. Everything in it is valid for the call only.
#[repr(C)]
pub struct BugseeHttpRequest {
    /// "POST" or "PUT".
    pub method: *const c_char,
    pub url: *const c_char,
    /// `Content-Length` is not among them.
    pub headers: *const BugseeHttpHeader,
    pub header_count: usize,
    pub body: *const u8,
    pub body_len: usize,
}

/// The answer to a `BugseeHttpRequest`; valid only inside the callback.
pub struct BugseeHttpResponse {
    answer: Result<HttpResponse, String>,
}

/// Give the server's answer, whatever its status. `body` is copied; it may be NULL if
/// `body_len` is 0.
///
/// # Safety
/// `response` must be the pointer the callback got; `body` must point at `body_len`
/// readable bytes.
#[no_mangle]
pub unsafe extern "C" fn bugsee_http_response_set(
    response: *mut BugseeHttpResponse,
    status: i32,
    body: *const u8,
    body_len: usize,
) -> BugseeStatus {
    guarded_result(|| {
        let response =
            unsafe { response.as_mut() }.ok_or_else(|| invalid("response must not be NULL"))?;
        let status = http_status(status)?;
        let body = match (body.is_null(), body_len) {
            (_, 0) => Vec::new(),
            (true, _) => return Err(invalid("body must not be NULL")),
            (false, len) => unsafe { std::slice::from_raw_parts(body, len) }.to_vec(),
        };
        response.answer = Ok(HttpResponse { status, body });
        Ok(())
    })
}

const NO_ANSWER: &str = "the host got no answer";

fn http_status(status: i32) -> Result<u16, BugseeStatus> {
    match u16::try_from(status) {
        Ok(status @ 100..=599) => Ok(status),
        _ => Err(invalid("not an HTTP status")),
    }
}

/// The uploads that are in progress; valid only inside the callback.
pub struct BugseeUploadList {
    names: Vec<String>,
}

/// Add an upload to the list, by the `name` that `BugseeUploadFileCallback` got.
///
/// # Safety
/// `list` must be the pointer the callback got; `name` must be a valid NUL-terminated
/// UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn bugsee_upload_list_add(
    list: *mut BugseeUploadList,
    name: *const c_char,
) -> BugseeStatus {
    guarded_result(|| {
        let list = unsafe { list.as_mut() }.ok_or_else(|| invalid("list must not be NULL"))?;
        list.names.push(unsafe { cstr_required(name, "name") }?);
        Ok(())
    })
}

/// Do `request`, wait for the answer and give it with `bugsee_http_response_set`. Without
/// that call there was no answer, and the request is tried again later.
///
/// These are the short requests of the report API, and a report's bundle if there was
/// no disk to keep it on. Needs a time limit of its own. `bugsee_stop` waits for it up
/// to 2 seconds: a host that stops the SDK while it shuts down should cut it short.
pub type BugseeSendCallback = Option<
    unsafe extern "C" fn(
        request: *const BugseeHttpRequest,
        response: *mut BugseeHttpResponse,
        user_data: *mut c_void,
    ),
>;

/// Start to upload the file at `path` to `url` with a PUT, and return 1 without
/// waiting for it, or 0 if it cannot be started now (it is tried again later). Tell
/// `bugsee_upload_finished` the outcome once it is known; calling that from in here is
/// fine, for a host that does wait.
///
/// The upload may outlive the process. The outcome can then be told after the next
/// launch, by `name`, which is unique. Until it is, the file stays where it is,
/// and nothing else is done about the report, so give up on an upload at some time.
/// `bugsee_flush` and `bugsee_shutdown` do not wait for it. Strings are valid for the call
/// only.
pub type BugseeUploadFileCallback = Option<
    unsafe extern "C" fn(
        name: *const c_char,
        path: *const c_char,
        url: *const c_char,
        user_data: *mut c_void,
    ) -> i32,
>;

/// Add the names of all uploads in progress to `list`, also of those that an earlier
/// process started, and return 1. Return 0 if that is not known now.
///
/// Asked about reports whose outcome is missing. One that is not in the list is sent
/// again, so an upload that is over must be told to `bugsee_upload_finished` before it
/// stops being listed.
pub type BugseeUploadsInProgressCallback =
    Option<unsafe extern "C" fn(list: *mut BugseeUploadList, user_data: *mut c_void) -> i32>;

#[derive(Debug, Clone, Copy)]
struct HostNetwork {
    send: unsafe extern "C" fn(*const BugseeHttpRequest, *mut BugseeHttpResponse, *mut c_void),
    upload_file:
        unsafe extern "C" fn(*const c_char, *const c_char, *const c_char, *mut c_void) -> i32,
    uploads_in_progress: unsafe extern "C" fn(*mut BugseeUploadList, *mut c_void) -> i32,
    user_data: *mut c_void,
}

// The header tells the host that the callbacks run on an SDK thread.
unsafe impl Send for HostNetwork {}
unsafe impl Sync for HostNetwork {}

impl HttpClient for HostNetwork {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, String> {
        let text = |s: &str| CString::new(s).map_err(|e| e.to_string());
        let (method, url) = (text(request.method)?, text(request.url)?);
        let headers = request
            .headers
            .iter()
            .map(|(name, value)| Ok((text(name)?, text(value)?)))
            .collect::<Result<Vec<_>, String>>()?;
        let headers: Vec<_> = headers
            .iter()
            .map(|(name, value)| BugseeHttpHeader {
                name: name.as_ptr(),
                value: value.as_ptr(),
            })
            .collect();
        let request = BugseeHttpRequest {
            method: method.as_ptr(),
            url: url.as_ptr(),
            headers: headers.as_ptr(),
            header_count: headers.len(),
            body: request.body.as_ptr(),
            body_len: request.body.len(),
        };
        let mut response = BugseeHttpResponse {
            answer: Err(NO_ANSWER.to_string()),
        };
        unsafe { (self.send)(&request, &mut response, self.user_data) };
        response.answer
    }

    fn upload_file(&self, url: &str, file: &Path) -> Result<FileUpload, String> {
        let text = |s: Option<&str>| {
            let s = s.ok_or("the path is not valid UTF-8")?;
            CString::new(s).map_err(|e| e.to_string())
        };
        let name = text(file.file_name().and_then(|name| name.to_str()))?;
        let (path, url) = (text(file.to_str())?, text(Some(url))?);
        let started = unsafe {
            (self.upload_file)(name.as_ptr(), path.as_ptr(), url.as_ptr(), self.user_data)
        };
        match started {
            0 => Err("the host could not start the upload".to_string()),
            _ => Ok(FileUpload::Started),
        }
    }

    fn uploads_in_progress(&self) -> Option<Vec<String>> {
        let mut list = BugseeUploadList { names: Vec::new() };
        let known = unsafe { (self.uploads_in_progress)(&mut list, self.user_data) };
        (known != 0).then_some(list.names)
    }
}

/// Let the host do the HTTP requests, with the network stack of its platform. The SDK
/// keeps everything else: what to send, when to try again, what an answer means. All
/// three callbacks, or NULL for all three: the built-in client, if the library has it.
///
/// They run on an SDK thread, one at a time per launch, must not throw, and must not call
/// the SDK except for the functions named with them. That thread can outlive
/// `bugsee_stop`: `user_data` must stay valid until the process ends, and after a relaunch
/// a callback of the launch before may run at the same time as one of the new launch.
///
/// # Safety
/// `options` must be a live handle from `bugsee_options_new` that no other
/// thread is using (NULL is `INVALID_ARGUMENT`).
#[no_mangle]
pub unsafe extern "C" fn bugsee_options_set_network(
    options: *mut BugseeOptions,
    send: BugseeSendCallback,
    upload_file: BugseeUploadFileCallback,
    uploads_in_progress: BugseeUploadsInProgressCallback,
    user_data: *mut c_void,
) -> BugseeStatus {
    guarded_result(|| {
        let options = unsafe { options_mut(options) }?;
        options.network = match (send, upload_file, uploads_in_progress) {
            (None, None, None) => None,
            (Some(send), Some(upload_file), Some(uploads_in_progress)) => Some(HostNetwork {
                send,
                upload_file,
                uploads_in_progress,
                user_data,
            }),
            _ => return Err(invalid("all three callbacks are needed")),
        };
        Ok(())
    })
}

/// Tell how an upload went that `BugseeUploadFileCallback` started, in this process or
/// an earlier one. `http_status` is the status of the answer, whatever it was; 0 if
/// there was none, then `error` says why (a short text, or NULL; for diagnostics, not used
/// yet).
///
/// From any thread and at any time, also before a launch and after a stop: it is kept
/// until the next launch in this process. Does not block.
///
/// It is kept in memory only, so a process that ends right after this call may send the
/// report again. One that the system has woken just for its uploads should launch the SDK,
/// and call `bugsee_flush` before it lets the system suspend or end it. For the same reason
/// the process that gets the outcomes has to be the one that uses the data directory.
///
/// # Safety
/// `name` must be a valid NUL-terminated UTF-8 string (NULL is `INVALID_ARGUMENT`);
/// `error` must be NULL or one.
#[no_mangle]
pub unsafe extern "C" fn bugsee_upload_finished(
    name: *const c_char,
    http_status: i32,
    error: *const c_char,
) -> BugseeStatus {
    guarded_result(|| {
        let name = unsafe { cstr_required(name, "name") }?;
        let error = unsafe { cstr_optional(error, "error") }?;
        let answer = match http_status {
            0 => Err(error.unwrap_or_else(|| NO_ANSWER.to_string())),
            status => Ok(self::http_status(status)?),
        };
        Bugsee::upload_finished(&name, answer);
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn last_error() -> Option<String> {
        let p = bugsee_last_error();
        (!p.is_null()).then(|| unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned())
    }

    /// Borrow a handle the test knows is live (a null-checked `as_ref`).
    fn opts<'a>(handle: *mut BugseeOptions) -> &'a BugseeOptions {
        unsafe { handle.as_ref() }.expect("handle is non-null")
    }

    fn new_options(token: &CStr) -> *mut BugseeOptions {
        let mut out = std::ptr::null_mut();
        let status = unsafe { bugsee_options_new(BUGSEE_ABI_VERSION, token.as_ptr(), &mut out) };
        assert_eq!(status, BugseeStatus::Ok);
        assert!(!out.is_null());
        out
    }

    #[test]
    fn guarded_contains_panics() {
        let status = guarded(|| panic!("boom across the FFI boundary"));
        assert_eq!(
            status,
            BugseeStatus::Panic,
            "panic must not unwind across FFI"
        );
        assert!(last_error()
            .unwrap()
            .contains("boom across the FFI boundary"));
    }

    #[test]
    fn guarded_passes_status_through() {
        assert_eq!(guarded(|| BugseeStatus::Ok), BugseeStatus::Ok);
    }

    #[test]
    fn null_arguments_are_rejected() {
        let status = unsafe { bugsee_log(3, std::ptr::null()) };
        assert_eq!(status, BugseeStatus::InvalidArgument);
        assert!(last_error().unwrap().contains("message must not be NULL"));
        let status = unsafe { bugsee_event(std::ptr::null()) };
        assert_eq!(status, BugseeStatus::InvalidArgument);
        assert!(last_error().unwrap().contains("name must not be NULL"));
    }

    #[test]
    fn out_of_range_log_level_is_rejected() {
        for level in [0, -3, 6, 99] {
            assert_eq!(
                unsafe { bugsee_log(level, c"x".as_ptr()) },
                BugseeStatus::InvalidArgument,
                "level {level}"
            );
        }
        for level in 1..=5 {
            assert_eq!(
                unsafe { bugsee_log(level, c"x".as_ptr()) },
                BugseeStatus::Ok
            );
        }
    }

    #[test]
    fn invalid_utf8_on_optional_args_is_rejected() {
        let bad = c"\xff\xfe".as_ptr();
        let ok = c"x".as_ptr();
        unsafe {
            assert_eq!(
                bugsee_launch_with_endpoint(ok, bad),
                BugseeStatus::InvalidArgument
            );
            assert_eq!(
                bugsee_event_with_params(ok, bad),
                BugseeStatus::InvalidArgument
            );
            assert_eq!(
                bugsee_capture_exception(bad, ok),
                BugseeStatus::InvalidArgument
            );
            assert_eq!(
                bugsee_capture_exception(ok, bad),
                BugseeStatus::InvalidArgument
            );
            // NULL stays legal on optional args.
            assert_eq!(
                bugsee_capture_exception(std::ptr::null(), std::ptr::null()),
                BugseeStatus::Ok
            );
            assert_eq!(
                bugsee_event_with_params(ok, std::ptr::null()),
                BugseeStatus::Ok
            );
        }
    }

    #[test]
    fn last_error_is_per_thread_and_sticky() {
        // A fresh thread has no error.
        std::thread::spawn(|| assert!(bugsee_last_error().is_null()))
            .join()
            .unwrap();
        assert_eq!(
            unsafe { bugsee_event(std::ptr::null()) },
            BugseeStatus::InvalidArgument
        );
        let msg = last_error().unwrap();
        // A success does not clear it.
        assert_eq!(unsafe { bugsee_event(c"ok".as_ptr()) }, BugseeStatus::Ok);
        assert_eq!(last_error().as_deref(), Some(msg.as_str()));
        // Another thread's failure is not visible here.
        std::thread::spawn(|| {
            let _ = unsafe { bugsee_log(99, c"x".as_ptr()) };
            assert!(last_error().unwrap().contains("log level"));
        })
        .join()
        .unwrap();
        assert_eq!(last_error().as_deref(), Some(msg.as_str()));
    }

    #[test]
    fn last_error_describes_the_first_bad_argument() {
        assert_eq!(
            unsafe { bugsee_trace(std::ptr::null(), std::ptr::null()) },
            BugseeStatus::InvalidArgument
        );
        assert!(last_error().unwrap().contains("name must not be NULL"));
        assert_eq!(
            unsafe { bugsee_set_attribute(std::ptr::null(), std::ptr::null()) },
            BugseeStatus::InvalidArgument
        );
        assert!(last_error().unwrap().contains("key must not be NULL"));
        assert_eq!(
            unsafe { bugsee_capture_exception(c"\xff".as_ptr(), c"\xfe".as_ptr()) },
            BugseeStatus::InvalidArgument
        );
        assert!(last_error().unwrap().contains("name is not valid UTF-8"));
    }

    #[test]
    fn panicking_payload_destructor_is_contained() {
        struct Bomb;
        impl Drop for Bomb {
            fn drop(&mut self) {
                if !std::thread::panicking() {
                    panic!("drop bomb");
                }
            }
        }
        let status = guarded(|| std::panic::panic_any(Bomb));
        assert_eq!(status, BugseeStatus::Panic);
    }

    #[test]
    fn abi_and_version_queries() {
        assert_eq!(bugsee_abi_version(), BUGSEE_ABI_VERSION);
        let v = unsafe { CStr::from_ptr(bugsee_version()) }
            .to_str()
            .unwrap();
        assert_eq!(v, env!("CARGO_PKG_VERSION"));
        for (code, text) in [
            (0, "ok"),
            (1, "invalid argument"),
            (2, "internal error"),
            (3, "panic contained at the FFI boundary"),
            (4, "SDK not launched"),
            (5, "timed out"),
            (6, "ABI version mismatch"),
            (7, "not supported on this platform"),
        ] {
            let s = unsafe { CStr::from_ptr(bugsee_status_string(code)) };
            assert_eq!(s.to_str().unwrap(), text);
        }
        for code in [-1, 8, i32::MAX] {
            let s = unsafe { CStr::from_ptr(bugsee_status_string(code)) };
            assert_eq!(s.to_str().unwrap(), "unknown status");
        }
    }

    #[test]
    fn options_new_checks_abi_and_arguments() {
        let mut out = std::ptr::dangling_mut::<BugseeOptions>();
        let status = unsafe { bugsee_options_new(BUGSEE_ABI_VERSION + 1, c"t".as_ptr(), &mut out) };
        assert_eq!(status, BugseeStatus::AbiMismatch);
        assert!(out.is_null(), "*out is cleared on failure");
        assert!(last_error().unwrap().contains("ABI version"));

        let status = unsafe { bugsee_options_new(BUGSEE_ABI_VERSION, std::ptr::null(), &mut out) };
        assert_eq!(status, BugseeStatus::InvalidArgument);
        assert!(out.is_null());
        let status =
            unsafe { bugsee_options_new(BUGSEE_ABI_VERSION, c"t".as_ptr(), std::ptr::null_mut()) };
        assert_eq!(status, BugseeStatus::InvalidArgument);
        let status = unsafe { bugsee_options_new(BUGSEE_ABI_VERSION, c"\xff".as_ptr(), &mut out) };
        assert_eq!(status, BugseeStatus::InvalidArgument);
        assert!(out.is_null());
    }

    #[test]
    fn options_setters_round_trip_into_launch_options() {
        let handle = new_options(c"tok");
        unsafe {
            assert_eq!(
                bugsee_options_set_data_dir(handle, c"/data/x".as_ptr()),
                BugseeStatus::Ok
            );
            assert_eq!(
                bugsee_options_set_endpoint(handle, c"http://e".as_ptr()),
                BugseeStatus::Ok
            );
            assert_eq!(bugsee_options_set_scrubbing(handle, 0), BugseeStatus::Ok);
            assert_eq!(bugsee_options_set_app_debug(handle, 1), BugseeStatus::Ok);
            assert_eq!(
                bugsee_options_set_rate_limiting(handle, 0),
                BugseeStatus::Ok
            );
            assert_eq!(
                bugsee_options_set_release_health(handle, 1),
                BugseeStatus::Ok
            );
            assert_eq!(
                bugsee_options_set_native_crash_capture(handle, 0),
                BugseeStatus::Ok
            );
            assert_eq!(
                bugsee_options_set_sample_rate(handle, 0.25),
                BugseeStatus::Ok
            );
            assert_eq!(
                bugsee_options_set_launch_recovery_budget_ms(handle, 1500),
                BugseeStatus::Ok
            );
            assert_eq!(
                bugsee_options_set_flush_at_exit_ms(handle, 2000),
                BugseeStatus::Ok
            );
            let o = opts(handle);
            assert_eq!(o.data_dir.as_deref(), Some(std::path::Path::new("/data/x")));
            assert_eq!(o.endpoint.as_deref(), Some("http://e"));
            assert_eq!(o.scrubbing, Some(false));
            assert_eq!(o.rate_limiting, Some(false));
            assert_eq!(o.release_health, Some(true));
            assert_eq!(o.app_debug, Some(true));
            assert_eq!(o.crash_signals, Some(0));
            assert_eq!(o.sample_rate, Some(0.25));
            assert_eq!(o.launch_recovery_budget, Some(Duration::from_millis(1500)));
            assert_eq!(o.flush_at_exit, Some(Duration::from_millis(2000)));
            let _ = o.to_launch_options();
            assert_eq!(o.end_early_at_exit, None);
            assert_eq!(
                bugsee_options_set_end_early_at_exit(handle, 1),
                BugseeStatus::Ok
            );
            assert_eq!(opts(handle).end_early_at_exit, Some(true));
            assert_eq!(
                bugsee_options_set_end_early_at_exit(handle, 0),
                BugseeStatus::Ok
            );
            assert_eq!(opts(handle).end_early_at_exit, Some(false));
            assert_eq!(
                bugsee_options_set_end_early_at_exit(std::ptr::null_mut(), 1),
                BugseeStatus::InvalidArgument
            );

            // NULL resets a string; 0 disables flush-at-exit.
            assert_eq!(
                bugsee_options_set_data_dir(handle, std::ptr::null()),
                BugseeStatus::Ok
            );
            assert_eq!(
                bugsee_options_set_flush_at_exit_ms(handle, 0),
                BugseeStatus::Ok
            );
            assert!(opts(handle).data_dir.is_none());
            assert!(opts(handle).flush_at_exit.is_none());

            bugsee_options_free(handle);
            bugsee_options_free(std::ptr::null_mut());
        }
    }

    /// The C constants are the bits of the Rust type, and the two crash setters
    /// write one setting (the last call wins).
    #[test]
    fn crash_signal_constants_and_setters() {
        use bugsee::CrashSignals as C;
        for (c, set) in [
            (BUGSEE_CRASH_SIGNAL_ABRT, C::ABRT),
            (BUGSEE_CRASH_SIGNAL_SEGV, C::SEGV),
            (BUGSEE_CRASH_SIGNAL_BUS, C::BUS),
            (BUGSEE_CRASH_SIGNAL_ILL, C::ILL),
            (BUGSEE_CRASH_SIGNAL_FPE, C::FPE),
            (BUGSEE_CRASH_SIGNAL_TRAP, C::TRAP),
            (BUGSEE_CRASH_SIGNAL_SYS, C::SYS),
            (BUGSEE_CRASH_SIGNAL_QUIT, C::QUIT),
            (BUGSEE_CRASH_SIGNAL_PIPE, C::PIPE),
            (BUGSEE_CRASH_SIGNAL_ALL, C::ALL),
            (BUGSEE_CRASH_SIGNAL_DEFAULT, C::DEFAULT),
        ] {
            assert_eq!(c, u32::from(set.bits()));
        }
        let handle = new_options(c"tok");
        unsafe {
            let launch = |h| opts(h).to_launch_options();
            assert_eq!(
                bugsee_options_set_crash_signals(
                    handle,
                    BUGSEE_CRASH_SIGNAL_ALL | BUGSEE_CRASH_SIGNAL_PIPE
                ),
                BugseeStatus::Ok
            );
            assert_eq!(opts(handle).crash_signals, Some(0x7EFF));
            let _ = launch(handle);
            // The switch after it wins, in both directions.
            assert_eq!(
                bugsee_options_set_native_crash_capture(handle, 0),
                BugseeStatus::Ok
            );
            assert_eq!(opts(handle).crash_signals, Some(0));
            assert_eq!(
                bugsee_options_set_native_crash_capture(handle, 1),
                BugseeStatus::Ok
            );
            assert_eq!(opts(handle).crash_signals, Some(0x8000));
            assert_eq!(
                bugsee_options_set_crash_signals(handle, BUGSEE_CRASH_SIGNAL_QUIT),
                BugseeStatus::Ok
            );
            assert_eq!(opts(handle).crash_signals, Some(0x100));
            bugsee_options_free(handle);
        }
    }

    #[cfg(feature = "out-of-process")]
    #[test]
    fn the_default_monitor_directory_is_where_this_code_was_loaded_from() {
        // A C host that sets no path gets the directory of the library. In a test
        // binary the code is in the main program: on Linux that is told apart from
        // a shared library and gives no directory (the host's own is looked at
        // anyway); elsewhere the loader reports the binary's real path.
        #[cfg(target_os = "linux")]
        {
            assert!(address_is_in_main_program(
                the_default_monitor_directory_is_where_this_code_was_loaded_from as *const ()
                    as usize
            ));
            assert_eq!(library_dir(), None);
            assert_eq!(plain_options("t").__monitor_dir(), None);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let dir = library_dir().expect("a directory");
            assert!(dir.is_absolute(), "{dir:?}");
            let exe = std::env::current_exe().unwrap();
            assert_eq!(
                dir.canonicalize().unwrap(),
                exe.parent().unwrap().canonicalize().unwrap()
            );
            // The plain entry points carry it into the options too.
            assert_eq!(plain_options("t").__monitor_dir(), Some(dir.as_path()));
        }
    }

    #[test]
    fn monitor_and_dump_setters_store_and_validate() {
        let handle = new_options(c"tok");
        unsafe {
            assert_eq!(
                bugsee_options_set_monitor_mode(handle, BUGSEE_MONITOR_IN_PROCESS),
                BugseeStatus::Ok
            );
            assert_eq!(opts(handle).monitor_mode, Some(BUGSEE_MONITOR_IN_PROCESS));
            assert_eq!(
                bugsee_options_set_monitor_mode(handle, BUGSEE_MONITOR_AUTO),
                BugseeStatus::Ok
            );
            // A mode the library does not know, in either direction.
            for bad in [-1, 3, i32::MAX] {
                assert_eq!(
                    bugsee_options_set_monitor_mode(handle, bad),
                    BugseeStatus::InvalidArgument,
                    "mode {bad}"
                );
            }
            // The separate binary needs a library built with the feature; without
            // it the host is told at the call, not left guessing at launch.
            let separate = bugsee_options_set_monitor_mode(handle, BUGSEE_MONITOR_SEPARATE_BINARY);
            if cfg!(feature = "out-of-process") {
                assert_eq!(separate, BugseeStatus::Ok);
                assert_eq!(
                    opts(handle).monitor_mode,
                    Some(BUGSEE_MONITOR_SEPARATE_BINARY)
                );
            } else {
                assert_eq!(separate, BugseeStatus::Unsupported);
                assert_eq!(opts(handle).monitor_mode, Some(BUGSEE_MONITOR_AUTO));
                assert!(last_error().unwrap().contains("out-of-process"));
            }

            assert_eq!(
                bugsee_options_set_monitor_path(handle, c"/opt/bugsee/bugsee-monitor".as_ptr()),
                BugseeStatus::Ok
            );
            assert_eq!(
                opts(handle).monitor_path.as_deref(),
                Some(std::path::Path::new("/opt/bugsee/bugsee-monitor"))
            );
            assert_eq!(
                bugsee_options_set_monitor_path(handle, c"\xff".as_ptr()),
                BugseeStatus::InvalidArgument
            );
            assert_eq!(
                bugsee_options_set_monitor_path(handle, std::ptr::null()),
                BugseeStatus::Ok
            );
            assert!(opts(handle).monitor_path.is_none());

            for c in [
                BUGSEE_DUMP_LEVEL_OFF,
                BUGSEE_DUMP_LEVEL_MINIMAL,
                BUGSEE_DUMP_LEVEL_STACKS,
            ] {
                assert_eq!(bugsee_options_set_dump_level(handle, c), BugseeStatus::Ok);
                assert_eq!(opts(handle).dump_level, Some(c));
            }
            for bad in [-1, 3] {
                assert_eq!(
                    bugsee_options_set_dump_level(handle, bad),
                    BugseeStatus::InvalidArgument
                );
            }
            assert_eq!(opts(handle).dump_level, Some(BUGSEE_DUMP_LEVEL_STACKS));
            assert_eq!(
                bugsee_options_set_dump_size_cap(handle, 4096),
                BugseeStatus::Ok
            );
            assert_eq!(opts(handle).dump_size_cap, Some(4096));
            // Null handles.
            assert_eq!(
                bugsee_options_set_monitor_mode(std::ptr::null_mut(), 0),
                BugseeStatus::InvalidArgument
            );
            assert_eq!(
                bugsee_options_set_dump_level(std::ptr::null_mut(), 1),
                BugseeStatus::InvalidArgument
            );
            // The values reach the Rust options the monitor is started from.
            assert_eq!(
                bugsee_options_set_monitor_path(handle, c"/opt/m/bugsee-monitor".as_ptr()),
                BugseeStatus::Ok
            );
            assert_eq!(
                bugsee_options_set_dump_level(handle, BUGSEE_DUMP_LEVEL_STACKS),
                BugseeStatus::Ok
            );
            let launch = opts(handle).to_launch_options();
            let (_mode, path, level, cap) = launch.__monitor_settings();
            assert_eq!(path, Some(std::path::Path::new("/opt/m/bugsee-monitor")));
            assert_eq!(level, bugsee::DumpLevel::Stacks);
            assert_eq!(cap, Some(4096));
            for (c, want) in [
                (BUGSEE_DUMP_LEVEL_OFF, bugsee::DumpLevel::Off),
                (BUGSEE_DUMP_LEVEL_MINIMAL, bugsee::DumpLevel::Minimal),
                (BUGSEE_DUMP_LEVEL_STACKS, bugsee::DumpLevel::Stacks),
            ] {
                assert_eq!(bugsee_options_set_dump_level(handle, c), BugseeStatus::Ok);
                assert_eq!(
                    opts(handle).to_launch_options().__monitor_settings().2,
                    want
                );
            }
            assert_eq!(
                bugsee_options_set_monitor_mode(handle, BUGSEE_MONITOR_IN_PROCESS),
                BugseeStatus::Ok
            );
            assert_eq!(
                opts(handle).to_launch_options().__monitor_settings().0,
                bugsee::MonitorMode::InProcess
            );
            bugsee_options_free(handle);
        }
        // The constants are part of the ABI: pin them.
        assert_eq!(
            [
                BUGSEE_MONITOR_AUTO,
                BUGSEE_MONITOR_IN_PROCESS,
                BUGSEE_MONITOR_SEPARATE_BINARY
            ],
            [0, 1, 2]
        );
        assert_eq!(
            [
                BUGSEE_DUMP_LEVEL_OFF,
                BUGSEE_DUMP_LEVEL_MINIMAL,
                BUGSEE_DUMP_LEVEL_STACKS
            ],
            [0, 1, 2]
        );
        assert_eq!(
            [
                BUGSEE_CRASH_BACKEND_IN_PROCESS,
                BUGSEE_CRASH_BACKEND_OUT_OF_PROCESS,
                BUGSEE_CRASH_BACKEND_NONE
            ],
            [1, 2, 3]
        );
        // `bugsee_crash_backend` before launch.
        let mut backend = 77;
        assert_eq!(
            unsafe { bugsee_crash_backend(&mut backend) },
            BugseeStatus::NotLaunched
        );
        assert_eq!(backend, 0);
        assert_eq!(
            unsafe { bugsee_crash_backend(std::ptr::null_mut()) },
            BugseeStatus::InvalidArgument
        );
        // No reason before launch: length 0, an empty string, NULL tolerated.
        let mut buf = [0x7fu8; 8];
        assert_eq!(
            unsafe { bugsee_crash_backend_reason(buf.as_mut_ptr().cast(), buf.len()) },
            0
        );
        assert_eq!(buf[0], 0);
        assert_eq!(
            unsafe { bugsee_crash_backend_reason(std::ptr::null_mut(), 0) },
            0
        );
    }

    #[test]
    fn options_setters_reject_bad_input() {
        let handle = new_options(c"tok");
        unsafe {
            assert_eq!(
                bugsee_options_set_data_dir(handle, c"\xff".as_ptr()),
                BugseeStatus::InvalidArgument
            );
            assert!(opts(handle).data_dir.is_none());
            for rate in [-0.1, 1.1, f64::NAN, f64::INFINITY] {
                assert_eq!(
                    bugsee_options_set_sample_rate(handle, rate),
                    BugseeStatus::InvalidArgument,
                    "rate {rate}"
                );
            }
            assert_eq!(
                bugsee_options_set_crash_signals(handle, 0x1_0000),
                BugseeStatus::InvalidArgument
            );
            assert!(opts(handle).crash_signals.is_none());
            assert_eq!(
                bugsee_options_set_crash_signals(std::ptr::null_mut(), 1),
                BugseeStatus::InvalidArgument
            );
            assert_eq!(
                bugsee_options_set_scrubbing(std::ptr::null_mut(), 1),
                BugseeStatus::InvalidArgument
            );
            assert_eq!(
                bugsee_launch_with_options(std::ptr::null()),
                BugseeStatus::InvalidArgument
            );
            bugsee_options_free(handle);
        }
    }

    #[test]
    fn report_error_validates_documents() {
        let send = |s: &[u8]| unsafe { bugsee_report_error(s.as_ptr().cast(), s.len()) };
        assert_eq!(
            unsafe { bugsee_report_error(std::ptr::null(), 4) },
            BugseeStatus::InvalidArgument
        );
        assert_eq!(send(b""), BugseeStatus::InvalidArgument);
        assert_eq!(send(b"not json"), BugseeStatus::InvalidArgument);
        assert_eq!(send(b"[]"), BugseeStatus::InvalidArgument);
        assert_eq!(send(b"\xff\xfe"), BugseeStatus::InvalidArgument);
        assert_eq!(send(br#"{"name": 5}"#), BugseeStatus::InvalidArgument);
        assert_eq!(
            send(br#"{"frames": [{"line": 1}]}"#),
            BugseeStatus::InvalidArgument
        );
        assert_eq!(
            send(br#"{"frames": [{"function": "f", "line": "x"}]}"#),
            BugseeStatus::InvalidArgument
        );
        assert!(last_error().unwrap().contains("frames[0]"));
        assert_eq!(send(br#"{"causes": {}}"#), BugseeStatus::InvalidArgument);
        assert_eq!(
            send(br#"{"handled": false}"#),
            BugseeStatus::InvalidArgument
        );
        assert!(last_error().unwrap().contains("not supported"));
        assert_eq!(send(br#"{"handled": "no"}"#), BugseeStatus::InvalidArgument);
        assert_eq!(send(br#"{"handled": true}"#), BugseeStatus::Ok);
        // Entries past the caps are still validated.
        let mut late_bad = String::from(r#"{"frames":["#);
        for _ in 0..MAX_HOST_FRAMES {
            late_bad.push_str(r#"{"function":"f"},"#);
        }
        late_bad.push_str(r#"{"line":1}]}"#);
        assert_eq!(send(late_bad.as_bytes()), BugseeStatus::InvalidArgument);
        // Length is honoured: a NUL-free slice shorter than the buffer is fine.
        assert_eq!(
            send(br#"{"name":"E"} trailing"#),
            BugseeStatus::InvalidArgument
        );
        let big = vec![b' '; MAX_ERROR_JSON + 1];
        assert_eq!(send(&big), BugseeStatus::InvalidArgument);
        // Valid, with defaults and unknown fields. Not launched here: a no-op.
        assert_eq!(send(br#"{"extra": true}"#), BugseeStatus::Ok);
    }

    #[test]
    fn host_error_maps_frames_and_causes() {
        let e = parse_host_error(
            r#"{"name":"RuntimeError","reason":"boom",
                "causes":[{"name":"IOError","reason":"disk full"},{}],
                "frames":[
                  {"function":"run","module":"App.Job","file":"job.php","line":42},
                  {"function":"vendor_call","in_app":false},
                  {"function":"main","file":"main.php"}]}"#,
        )
        .unwrap();
        assert_eq!(e.name, "RuntimeError");
        assert_eq!(e.causes.len(), 2);
        assert_eq!(e.causes[1].name, "Error");
        assert_eq!(e.frames.len(), 3);
        assert_eq!(e.frames[0].trace, "App.Job::run (job.php:42)");
        assert!(!e.frames[0].hidden);
        assert_eq!(e.frames[0].data.line, 42);
        assert_eq!(e.frames[0].data.member_class.as_deref(), Some("App.Job"));
        assert!(e.frames[1].hidden);
        assert_eq!(e.frames[1].trace, "vendor_call");
        assert_eq!(e.frames[1].data.line, -1);
        assert_eq!(e.frames[2].trace, "main (main.php)");
    }

    #[test]
    fn host_error_caps_frames_and_causes() {
        let frames: Vec<String> = (0..600)
            .map(|i| format!(r#"{{"function":"f{i}"}}"#))
            .collect();
        let causes: Vec<&str> = (0..40).map(|_| "{}").collect();
        let json = format!(
            r#"{{"frames":[{}],"causes":[{}]}}"#,
            frames.join(","),
            causes.join(",")
        );
        let e = parse_host_error(&json).unwrap();
        assert_eq!(e.frames.len(), MAX_HOST_FRAMES);
        assert_eq!(e.causes.len(), MAX_HOST_CAUSES);
        assert_eq!(e.frames[0].data.member.as_deref(), Some("f0"));
    }
}
