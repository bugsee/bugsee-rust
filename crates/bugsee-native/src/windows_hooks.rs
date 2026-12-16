//
//  windows_hooks.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The Windows fault hooks: the unhandled-exception filter, a first-position
//! vectored handler (heap corruption only), the CRT invalid-parameter and
//! purecall handlers, and the CRT `SIGABRT` disposition.
//!
//! These used to come from the `crash-handler` crate. Two of its behaviours were
//! wrong for a host that survives an event, so the hooks are our own:
//!
//! * `crash-handler` removed its vectored handler and its `SIGABRT` hook while
//!   it handled the first event and never put them back, so a process that
//!   survived (the host recovered) was no longer covered for heap corruption or
//!   CRT aborts. The hooks here stay armed until [`uninstall`]; the one
//!   disposition the CRT itself resets (`SIGABRT`, to `SIG_DFL`, before every
//!   delivery) is re-armed on entry.
//! * `crash-handler` ended an invalid-parameter event with `exit(0)` after the
//!   host's handler returned, turning a host that deliberately ignores such calls
//!   (a no-op handler, so the CRT call just fails with an error code) into a
//!   silent exit. Here the host's handler is called and its return is final.
//!
//! The hooks only ever *observe*: the callback never claims an event. Every path
//! then continues exactly as it would without the SDK - the previous filter, the
//! previous CRT handler, the previous `SIGABRT` function, or the default action.
//!
//! The file is self-contained (the marker writing lives in `lib.rs` and is passed
//! in as plain function pointers) and uses only `core` plus the Win32/CRT symbols
//! declared below.
#![allow(non_snake_case, non_camel_case_types)]

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

/// `EXCEPTION_RECORD`. The layout is identical on every Windows architecture.
#[repr(C)]
pub(crate) struct ExceptionRecord {
    pub ExceptionCode: i32,
    pub ExceptionFlags: u32,
    pub ExceptionRecord: *mut ExceptionRecord,
    pub ExceptionAddress: *mut c_void,
    pub NumberParameters: u32,
    pub ExceptionInformation: [usize; 15],
}

/// `EXCEPTION_POINTERS`. The context record is never read.
#[repr(C)]
pub(crate) struct ExceptionPointers {
    pub ExceptionRecord: *mut ExceptionRecord,
    pub ContextRecord: *mut c_void,
}

/// What the callback is told about an event.
pub(crate) struct CrashContext {
    /// Null never occurs for events raised here; the record of a CRT-reported
    /// event (invalid parameter, purecall, abort) is synthetic: only
    /// `ExceptionCode` is set.
    pub exception_pointers: *const ExceptionPointers,
    pub exception_code: i32,
}

/// Called for every event, on the faulting thread, one event at a time.
pub(crate) type OnEvent = fn(&CrashContext);
/// Called when the host's own handler returned from an invalid-parameter event,
/// i.e. the process is going on: the report written by [`OnEvent`] is moot.
pub(crate) type OnRecovered = fn();

const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
const STATUS_HEAP_CORRUPTION: i32 = 0xC000_0374_u32 as i32;
/// `STATUS_FATAL_APP_EXIT`: what a CRT `abort()` is reported as.
const STATUS_FATAL_APP_EXIT: i32 = 0x4000_0015;
/// `STATUS_INVALID_PARAMETER`.
const STATUS_INVALID_PARAMETER: i32 = 0xC000_000D_u32 as i32;
/// `STATUS_NONCONTINUABLE_EXCEPTION`: what a pure virtual call is reported as.
const STATUS_PURECALL: i32 = 0xC000_0025_u32 as i32;

/// The CRT's `SIGABRT` and its dispositions.
const SIGABRT: i32 = 22;
const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;
const SIG_ERR: usize = usize::MAX;

type ExceptionFilter = unsafe extern "system" fn(*const ExceptionPointers) -> i32;
type InvalidParameterHandler = unsafe extern "C" fn(*const u16, *const u16, *const u16, u32, usize);
type PurecallHandler = unsafe extern "C" fn();

unsafe extern "system" {
    fn GetCurrentThreadId() -> u32;
    fn Sleep(millis: u32);
    fn SetUnhandledExceptionFilter(filter: Option<ExceptionFilter>) -> Option<ExceptionFilter>;
    fn AddVectoredExceptionHandler(first: u32, handler: Option<ExceptionFilter>) -> *mut c_void;
    fn RemoveVectoredExceptionHandler(handle: *mut c_void) -> u32;
}

unsafe extern "C" {
    fn _set_invalid_parameter_handler(
        new: Option<InvalidParameterHandler>,
    ) -> Option<InvalidParameterHandler>;
    fn _set_purecall_handler(new: Option<PurecallHandler>) -> Option<PurecallHandler>;
    fn _invoke_watson() -> !;
    fn signal(sig: i32, handler: usize) -> usize;
}

// ---------------------------------------------------------------------------
// State. All atomics: the hooks run in an exception context where a lock that a
// faulting thread may already hold (or a lazily initialised static) is a hazard.
// ---------------------------------------------------------------------------

/// Set by [`install`], cleared by [`uninstall`]. A hook that is still reachable
/// after `uninstall` (a host handler that captured ours as its "previous")
/// degrades to a plain pass-through.
static ENABLED: AtomicBool = AtomicBool::new(false);
static ON_EVENT: AtomicUsize = AtomicUsize::new(0);
static ON_RECOVERED: AtomicUsize = AtomicUsize::new(0);

/// What was in force when we installed (0 = none). Kept after [`uninstall`] so a
/// hook that is still reachable keeps chaining to the right place.
static PREV_FILTER: AtomicUsize = AtomicUsize::new(0);
static PREV_IPH: AtomicUsize = AtomicUsize::new(0);
static PREV_PURECALL: AtomicUsize = AtomicUsize::new(0);
static PREV_ABORT: AtomicUsize = AtomicUsize::new(0);

/// The vectored handler's registration, or 0 when it is not installed.
static VEH_HANDLE: AtomicUsize = AtomicUsize::new(0);

/// The thread currently inside the callback (0 = none). One event is handled at a
/// time: a second thread that faults meanwhile waits for the first (which must
/// finish or be ended by the watchdog), and a fault INSIDE the callback finds its
/// own thread here and passes through instead of recursing.
static OWNER: AtomicU32 = AtomicU32::new(0);
/// Counts events; lets a recovered invalid-parameter event tell whether another
/// event has been reported since, so it never discards someone else's report.
static EVENT_SEQ: AtomicU32 = AtomicU32::new(0);

/// Run the callback for one event. Returns the event's sequence number, or `None`
/// if it was not reported (hooks disabled, or this thread is already inside the
/// callback).
fn dispatch(ptrs: *const ExceptionPointers, code: i32) -> Option<u32> {
    if !ENABLED.load(Ordering::Acquire) {
        return None;
    }
    let cb = ON_EVENT.load(Ordering::Acquire);
    if cb == 0 {
        return None;
    }
    // SAFETY: plain Win32 call with no arguments.
    let me = unsafe { GetCurrentThreadId() };
    if OWNER.load(Ordering::Acquire) == me {
        return None;
    }
    while OWNER
        .compare_exchange(0, me, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        // SAFETY: plain Win32 call; yields so the owner can finish.
        unsafe { Sleep(1) };
    }
    let seq = EVENT_SEQ.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
    let cc = CrashContext {
        exception_pointers: ptrs,
        exception_code: code,
    };
    // SAFETY: only ever stored from an `OnEvent` in `install`.
    let cb: OnEvent = unsafe { core::mem::transmute::<usize, OnEvent>(cb) };
    cb(&cc);
    OWNER.store(0, Ordering::Release);
    Some(seq)
}

/// Report an event the CRT delivered without an exception record.
fn dispatch_synthetic(code: i32) -> Option<u32> {
    // SAFETY: an all-zero record is valid (null pointers, zero counts).
    let mut record: ExceptionRecord = unsafe { core::mem::zeroed() };
    record.ExceptionCode = code;
    let ptrs = ExceptionPointers {
        ExceptionRecord: &mut record,
        ContextRecord: core::ptr::null_mut(),
    };
    dispatch(&ptrs, code)
}

fn code_of(info: *const ExceptionPointers) -> i32 {
    if info.is_null() {
        return 0;
    }
    // SAFETY: the OS passes valid exception pointers.
    unsafe {
        let record = (*info).ExceptionRecord;
        if record.is_null() {
            0
        } else {
            (*record).ExceptionCode
        }
    }
}

// ---------------------------------------------------------------------------
// The hooks.
// ---------------------------------------------------------------------------

unsafe extern "system" fn unhandled_filter(info: *const ExceptionPointers) -> i32 {
    // Heap corruption is reported by the vectored handler, which runs first for
    // every exception; reporting it again here would repeat the flush wait. Only
    // when that handler could not be installed does the filter report it.
    let seen_by_veh =
        code_of(info) == STATUS_HEAP_CORRUPTION && VEH_HANDLE.load(Ordering::Acquire) != 0;
    if !seen_by_veh {
        dispatch(info, code_of(info));
    }
    match PREV_FILTER.load(Ordering::Acquire) {
        0 => EXCEPTION_CONTINUE_SEARCH,
        // SAFETY: only ever stored from a filter the OS returned.
        prev => unsafe { core::mem::transmute::<usize, ExceptionFilter>(prev)(info) },
    }
}

unsafe extern "system" fn vectored_filter(info: *const ExceptionPointers) -> i32 {
    if code_of(info) == STATUS_HEAP_CORRUPTION {
        dispatch(info, STATUS_HEAP_CORRUPTION);
    }
    EXCEPTION_CONTINUE_SEARCH
}

unsafe extern "C" fn invalid_parameter(
    expression: *const u16,
    function: *const u16,
    file: *const u16,
    line: u32,
    reserved: usize,
) {
    let seq = dispatch_synthetic(STATUS_INVALID_PARAMETER);
    match PREV_IPH.load(Ordering::Acquire) {
        // No host handler: the CRT default is to fail fast. We are the registered
        // handler, so take that path ourselves.
        // SAFETY: CRT entry point with no arguments.
        0 => unsafe { _invoke_watson() },
        prev => {
            // The host chose a handler; what it does is final. A handler that
            // returns means the process carries on (the CRT call fails with an
            // error code), so the report we just wrote is moot - unless another
            // event has been reported meanwhile, whose report is not ours to drop.
            // SAFETY: only ever stored from a handler the CRT returned.
            unsafe {
                core::mem::transmute::<usize, InvalidParameterHandler>(prev)(
                    expression, function, file, line, reserved,
                );
            }
            let still_ours = seq.is_some_and(|s| EVENT_SEQ.load(Ordering::Acquire) == s);
            let cb = ON_RECOVERED.load(Ordering::Acquire);
            if still_ours && cb != 0 && ENABLED.load(Ordering::Acquire) {
                // SAFETY: only ever stored from an `OnRecovered`.
                unsafe { core::mem::transmute::<usize, OnRecovered>(cb)() };
            }
        }
    }
}

unsafe extern "C" fn pure_virtual_call() {
    dispatch_synthetic(STATUS_PURECALL);
    let prev = PREV_PURECALL.load(Ordering::Acquire);
    if prev != 0 {
        // SAFETY: only ever stored from a handler the CRT returned. If it
        // returns, the CRT's own `_purecall` carries on to abort.
        unsafe { core::mem::transmute::<usize, PurecallHandler>(prev)() };
    }
}

unsafe extern "C" fn abort_signal(sig: i32) {
    if ENABLED.load(Ordering::Acquire) {
        // The CRT resets a `signal` disposition to `SIG_DFL` before delivering, so
        // without this the hook would serve one event and then vanish: a host
        // that handles `raise(SIGABRT)` and carries on would lose it.
        // SAFETY: CRT call with a valid handler.
        unsafe { signal(SIGABRT, abort_signal as *const () as usize) };
        dispatch_synthetic(STATUS_FATAL_APP_EXIT);
    }
    let prev = PREV_ABORT.load(Ordering::Acquire);
    if prev != SIG_DFL
        && prev != SIG_IGN
        && prev != SIG_ERR
        && prev != abort_signal as *const () as usize
    {
        // SAFETY: a function pointer the CRT returned from `signal`.
        unsafe { core::mem::transmute::<usize, unsafe extern "C" fn(i32)>(prev)(sig) };
    }
}

// ---------------------------------------------------------------------------
// Install / uninstall.
// ---------------------------------------------------------------------------

static INSTALLED: AtomicBool = AtomicBool::new(false);

fn as_usize<T>(f: Option<T>) -> usize
where
    T: Copy,
{
    debug_assert_eq!(core::mem::size_of::<T>(), core::mem::size_of::<usize>());
    match f {
        // SAFETY: `T` is a function pointer, the same size as `usize`.
        Some(f) => unsafe { core::mem::transmute_copy::<T, usize>(&f) },
        None => 0,
    }
}

/// Remember `prev` as the thing to chain to, unless it is our own hook (a host
/// that captured ours as its "previous" and handed it back after an uninstall).
fn remember(slot: &AtomicUsize, prev: usize, ours: usize) {
    if prev != ours {
        slot.store(prev, Ordering::Release);
    }
}

/// Install every hook. Fails if hooks are already installed (one set per process).
pub(crate) fn install(on_event: OnEvent, on_recovered: OnRecovered) -> std::io::Result<()> {
    if INSTALLED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "native crash hooks are already installed",
        ));
    }
    ON_EVENT.store(on_event as usize, Ordering::Release);
    ON_RECOVERED.store(on_recovered as usize, Ordering::Release);
    ENABLED.store(true, Ordering::Release);

    // SAFETY: documented Win32/CRT registration calls with valid handlers.
    unsafe {
        let ours = unhandled_filter as ExceptionFilter as usize;
        remember(
            &PREV_FILTER,
            as_usize(SetUnhandledExceptionFilter(Some(unhandled_filter))),
            ours,
        );
        let ours = invalid_parameter as InvalidParameterHandler as usize;
        remember(
            &PREV_IPH,
            as_usize(_set_invalid_parameter_handler(Some(invalid_parameter))),
            ours,
        );
        let ours = pure_virtual_call as PurecallHandler as usize;
        remember(
            &PREV_PURECALL,
            as_usize(_set_purecall_handler(Some(pure_virtual_call))),
            ours,
        );
        let ours = abort_signal as *const () as usize;
        let prev = signal(SIGABRT, ours);
        if prev != SIG_ERR {
            remember(&PREV_ABORT, prev, ours);
        }
        // Position 1: ahead of every handler that was already there, so heap
        // corruption is seen before a host handler can swallow it.
        VEH_HANDLE.store(
            AddVectoredExceptionHandler(1, Some(vectored_filter)) as usize,
            Ordering::Release,
        );
    }
    Ok(())
}

/// Put back what was there before [`install`]. A slot a host has since replaced is
/// left alone (taking the host's handler out from under it would be worse than
/// leaving ours reachable), and our hook, still reachable through the host's
/// chain, passes through.
pub(crate) fn uninstall() {
    if !INSTALLED.load(Ordering::Acquire) {
        return;
    }
    ENABLED.store(false, Ordering::Release);

    // SAFETY: documented Win32/CRT registration calls; each restores a value the
    // same call returned at install time, and puts the current one back if it was
    // not ours.
    unsafe {
        let veh = VEH_HANDLE.swap(0, Ordering::AcqRel);
        if veh != 0 {
            RemoveVectoredExceptionHandler(veh as *mut c_void);
        }

        let ours = unhandled_filter as ExceptionFilter as usize;
        let prev = PREV_FILTER.load(Ordering::Acquire);
        let current = as_usize(SetUnhandledExceptionFilter(if prev == 0 {
            None
        } else {
            Some(core::mem::transmute::<usize, ExceptionFilter>(prev))
        }));
        if current != ours {
            SetUnhandledExceptionFilter(if current == 0 {
                None
            } else {
                Some(core::mem::transmute::<usize, ExceptionFilter>(current))
            });
        }

        let ours = invalid_parameter as InvalidParameterHandler as usize;
        let prev = PREV_IPH.load(Ordering::Acquire);
        let current = as_usize(_set_invalid_parameter_handler(if prev == 0 {
            None
        } else {
            Some(core::mem::transmute::<usize, InvalidParameterHandler>(prev))
        }));
        if current != ours {
            _set_invalid_parameter_handler(if current == 0 {
                None
            } else {
                Some(core::mem::transmute::<usize, InvalidParameterHandler>(
                    current,
                ))
            });
        }

        let ours = pure_virtual_call as PurecallHandler as usize;
        let prev = PREV_PURECALL.load(Ordering::Acquire);
        let current = as_usize(_set_purecall_handler(if prev == 0 {
            None
        } else {
            Some(core::mem::transmute::<usize, PurecallHandler>(prev))
        }));
        if current != ours {
            _set_purecall_handler(if current == 0 {
                None
            } else {
                Some(core::mem::transmute::<usize, PurecallHandler>(current))
            });
        }

        let ours = abort_signal as *const () as usize;
        let current = signal(SIGABRT, PREV_ABORT.load(Ordering::Acquire));
        if current != ours && current != SIG_ERR {
            signal(SIGABRT, current);
        }
    }
    INSTALLED.store(false, Ordering::Release);
}
