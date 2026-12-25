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
//!   delivery) is put back once the event is served.
//! * `crash-handler` ended an invalid-parameter event with `exit(0)` after the
//!   host's handler returned, turning a host that deliberately ignores such calls
//!   (a no-op handler, so the CRT call just fails with an error code) into a
//!   silent exit. Here the host's handler is called and its return is final.
//!
//! The hooks only ever *observe*: the callback never claims an event. Every path
//! then continues exactly as it would without the SDK - the previous filter, the
//! previous CRT handler, the previous `SIGABRT` function, or the default action.
//!
//! The file keeps the dispatch (owner lock, `FATAL_REPORTED`, `ABORT_PENDING`,
//! `RecoveredIph`) and owns no evidence writing: the marker writing lives behind
//! the [`SinkSet`] it is given at [`install`]. Besides that it uses the contract
//! types of `bugsee-native-api`, `core`, `std::io` for the error type, and the
//! Win32/CRT symbols declared below.
#![allow(non_snake_case, non_camel_case_types)]

use crate::sinks::SinkSet;
use bugsee_native_api::{EventKind, Origin, SetTicket, Ticket};
use core::ffi::c_void;
use core::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};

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
    /// The host may still handle this event and carry on (a host `SIGABRT`
    /// function, a host invalid-parameter handler), so the callback must not do
    /// what only a dying process may - the in-flight flush marks the runtime as
    /// dying for good.
    pub may_recover: bool,
    /// What the hook that reported it detected.
    pub kind: EventKind,
    /// How it reached the hook.
    pub origin: Origin,
    /// The event's sequence number (see `EVENT_SEQ`).
    pub seq: u32,
}

/// Which events the hooks take, chosen at install time.
pub(crate) struct Selection {
    /// Install the CRT hooks and the heap-corruption handler (the `ABRT` kind).
    /// Clear, the process's CRT handlers are not touched at all.
    pub crt_hooks: bool,
    /// Is an event with this exception code of a selected kind? An event that is
    /// not passes on (`EXCEPTION_CONTINUE_SEARCH`) with nothing recorded.
    pub accepts: fn(i32, u16) -> bool,
    /// The resolved `CrashSignals` bits, handed back to `accepts`.
    pub bits: u16,
}

/// Called for every admitted event, on the faulting thread, one event at a time:
/// runs the event through the sink set and records the faulting thread and the
/// event's whole ticket with [`record_ticket`], which the settle point hands back
/// to the sinks if the host recovers. (Recorded by the callback, not returned, so the dispatching frame
/// holds no ticket across the deep call.)
pub(crate) type OnEvent = fn(&'static SinkSet, &CrashContext);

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
type InvalidParameterHandler =
    unsafe extern "C-unwind" fn(*const u16, *const u16, *const u16, u32, usize);
type PurecallHandler = unsafe extern "C-unwind" fn();

unsafe extern "system" {
    fn GetCurrentThreadId() -> u32;
    fn Sleep(millis: u32);
    fn GetTickCount64() -> u64;
    fn SetUnhandledExceptionFilter(filter: Option<ExceptionFilter>) -> Option<ExceptionFilter>;
    fn AddVectoredExceptionHandler(first: u32, handler: Option<ExceptionFilter>) -> *mut c_void;
    fn RemoveVectoredExceptionHandler(handle: *mut c_void) -> u32;
}

unsafe extern "C" {
    fn _set_invalid_parameter_handler(
        new: Option<InvalidParameterHandler>,
    ) -> Option<InvalidParameterHandler>;
    fn _set_purecall_handler(new: Option<PurecallHandler>) -> Option<PurecallHandler>;
    fn _invoke_watson(
        expression: *const u16,
        function: *const u16,
        file: *const u16,
        line: u32,
        reserved: usize,
    ) -> !;
    fn signal(sig: i32, handler: usize) -> usize;
    fn abort() -> !;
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
/// The set of the last event the host may still recover from (an invalid-parameter
/// event whose host handler is running), kept counted in flight from the event to
/// its settle point, so a relaunch cannot close its sinks before a late `retract`.
/// Swapped under the owner lock by events and the settle point, and without it by
/// install and uninstall; every access is a swap, so each held set is left once.
static HELD: AtomicPtr<SinkSet> = AtomicPtr::new(core::ptr::null_mut());

/// Stop holding the set kept in [`HELD`], if any.
fn release_held() {
    let held = HELD.swap(core::ptr::null_mut(), Ordering::SeqCst);
    // SAFETY: only ever a leaked set, never freed.
    if let Some(set) = unsafe { held.as_ref() } {
        set.leave();
    }
}

/// A set entered for the length of one event, left again when dropped (however the
/// callback ends) unless it is [`keep`](Self::keep)t.
struct Entered(Option<&'static SinkSet>);

impl Entered {
    fn keep(mut self) -> Option<&'static SinkSet> {
        self.0.take()
    }
}

impl Drop for Entered {
    fn drop(&mut self) {
        if let Some(set) = self.0 {
            set.leave();
        }
    }
}
/// The whole ticket of the last admitted event, one atomic per sink, for the
/// settle point of a recovered invalid-parameter event. Written under the owner
/// lock after the event's callback (and reset by [`install`], before any event
/// can be admitted), read under the lock by [`RecoveredIph`].
static LAST_TICKET: [AtomicU64; SetTicket::LEN] =
    [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

/// The faulting thread of that event: the `tid` of its `CrashEvent`. The settle
/// point may run on another thread (the last host handler to return), and the
/// sinks' `retract` names the event's thread, not the settling one. Stored with
/// [`LAST_TICKET`], under the same lock.
static LAST_TID: AtomicU32 = AtomicU32::new(0);

/// Record the faulting thread and the whole ticket of the event being handled.
/// Called by the callback, on the thread that holds the owner lock.
pub(crate) fn record_ticket(tid: u32, t: &SetTicket) {
    LAST_TID.store(tid, Ordering::Release);
    for (i, slot) in LAST_TICKET.iter().enumerate() {
        slot.store(t.get(i).raw(), Ordering::Release);
    }
}

fn load_last_ticket() -> SetTicket {
    let mut t = SetTicket::NONE;
    for (i, slot) in LAST_TICKET.iter().enumerate() {
        t.set(i, Ticket::from_raw(slot.load(Ordering::Acquire)));
    }
    t
}
/// The installed `Selection::accepts` (0 = none installed: accept nothing).
static ACCEPTS: AtomicUsize = AtomicUsize::new(0);
/// The installed `Selection::bits`.
static SELECTED_BITS: AtomicU16 = AtomicU16::new(0);
/// Whether the CRT hooks and the heap-corruption handler were installed.
static CRT_INSTALLED: AtomicBool = AtomicBool::new(false);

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
/// The thread whose pure virtual call was just reported: the CRT calls `abort()`
/// right after the purecall handler returns, and that `SIGABRT` is the same event.
static ABORT_PENDING: AtomicU32 = AtomicU32::new(0);
/// Per hook: the host's handler [`uninstall`] left on top of ours (0 = none). It
/// may still chain to ours, so while it is still on top at the next [`install`]
/// the slot is left alone (taking it would drop the host's handler) and the
/// previous handler stored for that hook is kept (taking the host's as "previous"
/// would loop ours -> host -> ours).
static LEFT_FILTER: AtomicUsize = AtomicUsize::new(0);
static LEFT_IPH: AtomicUsize = AtomicUsize::new(0);
static LEFT_PURECALL: AtomicUsize = AtomicUsize::new(0);
static LEFT_ABORT: AtomicUsize = AtomicUsize::new(0);

/// Invalid-parameter events a host handler has returned from, and how many of them
/// are reported before the rest are only chained.
static RECOVERED_IPH: AtomicU32 = AtomicU32::new(0);
const RECOVERED_IPH_REPORT_LIMIT: u32 = 4;
/// Invalid-parameter events reported whose host handler has not yet returned or
/// unwound, and the newest sequence number among them. The marker is shared, so
/// it may only be removed once the last of them has recovered and no other kind
/// of event has been reported since.
static IPH_PENDING: AtomicU32 = AtomicU32::new(0);
static IPH_LAST_SEQ: AtomicU32 = AtomicU32::new(0);
/// A fatal-looking event (anything the process is not expected to survive, or a
/// `SIGABRT`) has been reported: its marker is evidence a later recovered event
/// must neither overwrite nor remove. Cleared by [`install`].
static FATAL_REPORTED: AtomicBool = AtomicBool::new(false);
/// The thread that reported an exception the process is not expected to survive.
/// A host filter further down the chain may end in `abort()`; that `SIGABRT` is the
/// same event, and must not replace the exception's report.
static FATAL_EXC_THREAD: AtomicU32 = AtomicU32::new(0);
/// Set while [`install`] is registering hooks: a hook that fires in that window
/// has not yet been told what to chain to, so it waits (bounded) for it.
static INSTALLING: AtomicBool = AtomicBool::new(false);

fn wait_installed() {
    let mut waited = 0;
    while INSTALLING.load(Ordering::Acquire) && waited < 1_000 {
        // SAFETY: plain Win32 call.
        unsafe { Sleep(1) };
        waited += 1;
    }
}

/// Runs when a host invalid-parameter handler is done, by returning or by leaving
/// through an exception: the event is then the host's to have settled.
struct RecoveredIph {
    /// The event was admitted by `dispatch`; only those count against the limit.
    admitted: bool,
}

impl Drop for RecoveredIph {
    fn drop(&mut self) {
        if self.admitted {
            RECOVERED_IPH.fetch_add(1, Ordering::Relaxed);
        }
        if IPH_PENDING.fetch_sub(1, Ordering::AcqRel) != 1 {
            // Another host handler is still running; its event may yet be fatal.
            return;
        }
        if !ENABLED.load(Ordering::Acquire) {
            return;
        }
        // Hold the lock across the check and the removal, so no other event can
        // start writing in between.
        // SAFETY: plain Win32 call with no arguments.
        let me = unsafe { GetCurrentThreadId() };
        if acquire_owner(me).is_some() {
            // Only if nothing but invalid-parameter events was reported since, no
            // other host handler has started meanwhile (it raises the count before
            // it writes), and no fatal-looking event owns the marker.
            if IPH_PENDING.load(Ordering::Acquire) == 0
                && !FATAL_REPORTED.load(Ordering::Acquire)
                && EVENT_SEQ.load(Ordering::Acquire) == IPH_LAST_SEQ.load(Ordering::Acquire)
            {
                // The set the event began with.
                let held = HELD.swap(core::ptr::null_mut(), Ordering::AcqRel);
                // SAFETY: only ever a leaked set, never freed (see `HELD`).
                if let Some(set) = unsafe { held.as_ref() } {
                    set.retract(LAST_TID.load(Ordering::Acquire), &load_last_ticket());
                    set.leave();
                }
            }
            OWNER.store(0, Ordering::Release);
        }
    }
}

/// How long to wait for another thread's event to finish: a little over the
/// handler budget (the watchdog ends a fatal event's handler at that point), so an
/// owner that died inside the callback cannot hold a later event forever. A
/// recoverable event arms no watchdog: one that wedges holds the lock, and later
/// events on other threads wait this long and then go unreported.
const OWNER_WAIT_MS: u64 = 6_000;

/// Take the one-event-at-a-time lock for this thread. `None`: this thread already
/// holds it (a fault inside the callback) or the wait ran out.
fn acquire_owner(me: u32) -> Option<()> {
    if OWNER.load(Ordering::Acquire) == me {
        return None;
    }
    // SAFETY: plain Win32 call with no arguments.
    let start = unsafe { GetTickCount64() };
    while OWNER
        .compare_exchange(0, me, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        // SAFETY: plain Win32 calls; `Sleep` yields so the owner can finish.
        unsafe {
            if GetTickCount64().wrapping_sub(start) >= OWNER_WAIT_MS {
                return None;
            }
            Sleep(1);
        }
    }
    Some(())
}

struct OwnerRelease;

impl Drop for OwnerRelease {
    fn drop(&mut self) {
        OWNER.store(0, Ordering::Release);
    }
}

/// Run the callback for one event. Returns the event's sequence number, or `None`
/// if it was not reported (hooks disabled, or this thread is already inside the
/// callback).
fn dispatch(
    ptrs: *const ExceptionPointers,
    code: i32,
    may_recover: bool,
    kind: EventKind,
    origin: Origin,
) -> Option<u32> {
    if !ENABLED.load(Ordering::Acquire) {
        return None;
    }
    let cb = ON_EVENT.load(Ordering::Acquire);
    if cb == 0 {
        return None;
    }
    let entered = Entered(crate::sinks::enter());
    let sinks = entered.0?;
    let accepts = ACCEPTS.load(Ordering::Acquire);
    if accepts == 0 {
        return None;
    }
    // SAFETY: only ever stored from a `fn(i32, u16) -> bool` in `install`.
    let accepts = unsafe { core::mem::transmute::<usize, fn(i32, u16) -> bool>(accepts) };
    if !accepts(code, SELECTED_BITS.load(Ordering::Acquire)) {
        return None;
    }
    // SAFETY: plain Win32 call with no arguments.
    let me = unsafe { GetCurrentThreadId() };
    acquire_owner(me)?;
    // A `SIGABRT` is itself fatal-looking and may replace an earlier one.
    if may_recover && code != STATUS_FATAL_APP_EXIT && FATAL_REPORTED.load(Ordering::Acquire) {
        // The marker already belongs to a fatal-looking event; keep it.
        OWNER.store(0, Ordering::Release);
        return None;
    }
    let seq = EVENT_SEQ.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
    let cc = CrashContext {
        exception_pointers: ptrs,
        exception_code: code,
        may_recover,
        kind,
        origin,
        seq,
    };
    // SAFETY: only ever stored from an `OnEvent` in `install`.
    let cb: OnEvent = unsafe { core::mem::transmute::<usize, OnEvent>(cb) };
    // Released however the callback ends (it may unwind through a `C-unwind` hook).
    let _release = OwnerRelease;
    cb(sinks, &cc);
    if !may_recover || code == STATUS_FATAL_APP_EXIT {
        FATAL_REPORTED.store(true, Ordering::Release);
    }
    if may_recover {
        // The host may recover, and the settle point then retracts through this
        // very set: keep it counted until then.
        if let Some(held) = entered.keep() {
            let prev = HELD.swap(held as *const SinkSet as *mut SinkSet, Ordering::SeqCst);
            // SAFETY: only ever a leaked set, never freed (see `HELD`).
            if let Some(prev) = unsafe { prev.as_ref() } {
                prev.leave();
            }
        }
        // Uninstalled while the callback ran: nothing will settle this event.
        if !ENABLED.load(Ordering::SeqCst) {
            release_held();
        }
    }
    Some(seq)
}

/// Report an event the CRT delivered without an exception record.
fn dispatch_synthetic(code: i32, may_recover: bool) -> Option<u32> {
    // SAFETY: an all-zero record is valid (null pointers, zero counts).
    let mut record: ExceptionRecord = unsafe { core::mem::zeroed() };
    record.ExceptionCode = code;
    let ptrs = ExceptionPointers {
        ExceptionRecord: &mut record,
        ContextRecord: core::ptr::null_mut(),
    };
    let kind = match code {
        STATUS_FATAL_APP_EXIT => EventKind::CrtAbort,
        STATUS_INVALID_PARAMETER => EventKind::InvalidParameter,
        STATUS_PURECALL => EventKind::PureCall,
        _ => EventKind::Exception,
    };
    dispatch(&ptrs, code, may_recover, kind, Origin::CrtSynthetic)
}

/// The kind of an event that arrived with a real exception record.
fn exception_kind(code: i32) -> EventKind {
    if code == STATUS_HEAP_CORRUPTION {
        EventKind::HeapCorruption
    } else {
        EventKind::Exception
    }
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
    wait_installed();
    // Heap corruption is reported by the vectored handler, which runs first for
    // every exception; reporting it again here would repeat the flush wait. Only
    // when that handler could not be installed does the filter report it.
    let seen_by_veh =
        code_of(info) == STATUS_HEAP_CORRUPTION && VEH_HANDLE.load(Ordering::Acquire) != 0;
    if !seen_by_veh {
        dispatch(
            info,
            code_of(info),
            false,
            exception_kind(code_of(info)),
            Origin::Fault,
        );
    }
    // Reaching this filter means nobody handled the exception: whatever ends the
    // process from here on (a host filter further down that aborts) is the same
    // event. Not recorded by the vectored handler, which sees exceptions that
    // frame-based handlers may still handle.
    // SAFETY: plain Win32 call with no arguments.
    FATAL_EXC_THREAD.store(unsafe { GetCurrentThreadId() }, Ordering::Release);
    let result = match PREV_FILTER.load(Ordering::Acquire) {
        0 => EXCEPTION_CONTINUE_SEARCH,
        // SAFETY: only ever stored from a filter the OS returned.
        prev => unsafe { core::mem::transmute::<usize, ExceptionFilter>(prev)(info) },
    };
    // The host filter returned, so nothing in it aborted: whatever follows is not
    // this event's `abort()`, and a later unrelated one on this thread (the host
    // may have recovered, `EXCEPTION_CONTINUE_EXECUTION`) must be reported.
    FATAL_EXC_THREAD.store(0, Ordering::Release);
    result
}

unsafe extern "system" fn vectored_filter(info: *const ExceptionPointers) -> i32 {
    if code_of(info) == STATUS_HEAP_CORRUPTION {
        dispatch(
            info,
            STATUS_HEAP_CORRUPTION,
            false,
            EventKind::HeapCorruption,
            Origin::Fault,
        );
    }
    EXCEPTION_CONTINUE_SEARCH
}

unsafe extern "C-unwind" fn invalid_parameter(
    expression: *const u16,
    function: *const u16,
    file: *const u16,
    line: u32,
    reserved: usize,
) {
    wait_installed();
    let host = PREV_IPH.load(Ordering::Acquire);
    // With a host handler the event is the host's to settle: report it (the host
    // may end the process from its handler) but do not claim the process is dying.
    // A host that keeps surviving these events evidently treats them as ordinary
    // errors, and each report costs a file create, write and delete plus a stack
    // walk, serialised process-wide. After a few, stop reporting and just chain.
    // Nothing is reported (and no recovery guard made, which would delete a marker
    // this event never wrote) by a hook left over from an install whose CRT hooks
    // are not the current ones (`ABRT` clear).
    let report = CRT_INSTALLED.load(Ordering::Acquire)
        && (host == 0 || RECOVERED_IPH.load(Ordering::Relaxed) < RECOVERED_IPH_REPORT_LIMIT);
    let mut guard = if report && host != 0 {
        IPH_PENDING.fetch_add(1, Ordering::AcqRel);
        Some(RecoveredIph { admitted: false })
    } else {
        None
    };
    if report {
        if let Some(seq) = dispatch_synthetic(STATUS_INVALID_PARAMETER, host != 0) {
            if let Some(g) = guard.as_mut() {
                g.admitted = true;
            }
            // Not ordered with other threads' stores, so keep the newest.
            IPH_LAST_SEQ.fetch_max(seq, Ordering::AcqRel);
        }
    }
    if host == 0 {
        // No host handler: the CRT default is to fail fast. We are the registered
        // handler, so take that path ourselves - unless we were uninstalled and are
        // only reachable because a host handler chained to us as its "previous".
        // Also inert when the CRT hooks were not installed by the current install
        // (`ABRT` clear): then this one is a leftover of an earlier install.
        if !ENABLED.load(Ordering::Acquire) || !CRT_INSTALLED.load(Ordering::Acquire) {
            return;
        }
        // SAFETY: CRT entry point.
        unsafe { _invoke_watson(expression, function, file, line, reserved) }
    }
    // The host chose a handler; what it does is final. A handler that returns (or
    // leaves by an exception) means the process carries on, so the report we just
    // wrote is moot - once no other host handler is still pending and no other
    // event has been reported meanwhile; `RecoveredIph` settles that.
    // SAFETY: only ever stored from a handler the CRT returned.
    unsafe {
        core::mem::transmute::<usize, InvalidParameterHandler>(host)(
            expression, function, file, line, reserved,
        );
    }
    drop(guard);
}

unsafe extern "C-unwind" fn pure_virtual_call() {
    wait_installed();
    let reported = dispatch_synthetic(STATUS_PURECALL, false).is_some();
    let prev = PREV_PURECALL.load(Ordering::Acquire);
    if prev != 0 {
        // SAFETY: only ever stored from a handler the CRT returned.
        unsafe { core::mem::transmute::<usize, PurecallHandler>(prev)() };
    }
    // The CRT calls `abort()` only after the handler returns, so the `SIGABRT` it
    // raises is the same event. Marked only now: a host handler that leaves by an
    // exception or `longjmp` means the process lives on, and a later, unrelated
    // abort on this thread must still be reported.
    if reported {
        // SAFETY: plain Win32 call with no arguments.
        ABORT_PENDING.store(unsafe { GetCurrentThreadId() }, Ordering::Release);
    }
}

unsafe extern "C-unwind" fn abort_signal(sig: i32) {
    wait_installed();
    let ours = abort_signal as *const () as usize;
    // Hooked only when the CRT hooks were installed (`ABRT` selected): a hook left
    // reachable through a host's chain by an earlier install must stay inert.
    let enabled = ENABLED.load(Ordering::Acquire) && CRT_INSTALLED.load(Ordering::Acquire);
    let prev = PREV_ABORT.load(Ordering::Acquire);
    let host_fn = prev != SIG_DFL && prev != SIG_IGN && prev != SIG_ERR && prev != ours;

    // A pure virtual call was already reported; the `abort()` the CRT makes right
    // after its handler returns is the same event.
    // SAFETY: plain Win32 call with no arguments.
    let me = unsafe { GetCurrentThreadId() };
    let pending = ABORT_PENDING
        .compare_exchange(me, 0, Ordering::AcqRel, Ordering::Relaxed)
        .is_ok();
    let after_fatal = FATAL_EXC_THREAD.load(Ordering::Acquire) == me;
    if enabled && !pending && !after_fatal {
        // A host function may return and let the process live (`raise` from the
        // host's own code), so only a default disposition means "dying".
        dispatch_synthetic(STATUS_FATAL_APP_EXIT, prev != SIG_DFL);
    }

    // The process may live on (including when the host's function leaves by an
    // exception): put the hook back when this call ends, however it ends.
    let rearm = Rearm {
        enabled,
        host_fn,
        prev,
        ours,
    };

    // The CRT has reset the disposition to the default for the duration of this
    // call, and the host's function runs under that, exactly as without the SDK.
    if host_fn {
        // SAFETY: a function pointer the CRT returned from `signal`.
        unsafe { core::mem::transmute::<usize, unsafe extern "C-unwind" fn(i32)>(prev)(sig) };
    } else if prev == SIG_DFL && enabled {
        // The default action ends the process the way the CRT's `abort()` does
        // (fast-fail, so Windows Error Reporting still sees it) - but only if the
        // default is what is in force. Returning instead would let a bare
        // `raise(SIGABRT)` carry on.
        // SAFETY: CRT calls.
        unsafe {
            signal(SIGABRT, SIG_DFL);
            abort();
        }
    }

    drop(rearm);
}

/// Puts the `SIGABRT` hook back after an event the process lived through.
struct Rearm {
    enabled: bool,
    host_fn: bool,
    prev: usize,
    ours: usize,
}

impl Drop for Rearm {
    fn drop(&mut self) {
        // The CRT reset our disposition before delivery, so put it back - unless the
        // host's function installed something of its own, which is then the host's
        // to keep (taking its place could make the two call each other).
        if self.enabled && ENABLED.load(Ordering::Acquire) {
            // SAFETY: CRT call with a valid handler.
            let current = unsafe { signal(SIGABRT, self.ours) };
            if current == SIG_DFL {
                if self.host_fn {
                    // A host function that did not re-install itself was one-shot,
                    // as without the SDK.
                    PREV_ABORT.store(SIG_DFL, Ordering::Release);
                }
            } else if current != self.ours && current != self.prev && current != SIG_ERR {
                // SAFETY: CRT call restoring what the host put there.
                unsafe { signal(SIGABRT, current) };
            }
        }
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

/// The inverse of [`as_usize`]: 0 is `None`.
///
/// # Safety
/// `v` must be 0 or a function pointer of type `T`.
unsafe fn from_usize<T: Copy>(v: usize) -> Option<T> {
    debug_assert_eq!(core::mem::size_of::<T>(), core::mem::size_of::<usize>());
    if v == 0 {
        None
    } else {
        // SAFETY: per the contract; `T` is a function pointer, the size of `usize`.
        Some(unsafe { core::mem::transmute_copy::<usize, T>(&v) })
    }
}

/// Decide what [`install`] does with a slot whose registration just returned
/// `current`. `true`: a host handler left behind by [`uninstall`] is still on top,
/// so put it back and keep what was stored. Otherwise note `current` as the thing
/// to chain to (unless it is our own hook, handed back by a host that captured it).
fn settle(slot: &AtomicUsize, left: &AtomicUsize, current: usize, ours: usize) -> bool {
    let l = left.load(Ordering::Acquire);
    if l != 0 && current == l {
        return true;
    }
    left.store(0, Ordering::Release);
    if current != ours {
        slot.store(current, Ordering::Release);
    }
    false
}

/// Install every hook. Fails if hooks are already installed (one set per process).
pub(crate) fn install(
    sinks: &'static SinkSet,
    on_event: OnEvent,
    selection: Selection,
) -> std::io::Result<()> {
    if INSTALLED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "native crash hooks are already installed",
        ));
    }
    INSTALLING.store(true, Ordering::Release);
    FATAL_REPORTED.store(false, Ordering::Release);
    FATAL_EXC_THREAD.store(0, Ordering::Release);
    ON_EVENT.store(on_event as usize, Ordering::Release);
    release_held();
    crate::sinks::publish(sinks);
    record_ticket(0, &SetTicket::NONE);
    SELECTED_BITS.store(selection.bits, Ordering::Release);
    ACCEPTS.store(selection.accepts as usize, Ordering::Release);
    CRT_INSTALLED.store(selection.crt_hooks, Ordering::Release);
    ENABLED.store(true, Ordering::Release);

    // SAFETY: documented Win32/CRT registration calls with valid handlers.
    unsafe {
        let ours = unhandled_filter as ExceptionFilter as usize;
        let current = as_usize(SetUnhandledExceptionFilter(Some(unhandled_filter)));
        if settle(&PREV_FILTER, &LEFT_FILTER, current, ours) {
            SetUnhandledExceptionFilter(from_usize::<ExceptionFilter>(current));
        }
        if selection.crt_hooks {
            let ours = invalid_parameter as InvalidParameterHandler as usize;
            let current = as_usize(_set_invalid_parameter_handler(Some(invalid_parameter)));
            if settle(&PREV_IPH, &LEFT_IPH, current, ours) {
                _set_invalid_parameter_handler(from_usize::<InvalidParameterHandler>(current));
            }
            let ours = pure_virtual_call as PurecallHandler as usize;
            let current = as_usize(_set_purecall_handler(Some(pure_virtual_call)));
            if settle(&PREV_PURECALL, &LEFT_PURECALL, current, ours) {
                _set_purecall_handler(from_usize::<PurecallHandler>(current));
            }
            let ours = abort_signal as *const () as usize;
            let current = signal(SIGABRT, ours);
            if current != SIG_ERR && settle(&PREV_ABORT, &LEFT_ABORT, current, ours) {
                signal(SIGABRT, current);
            }
            // Position 1: ahead of every handler that was already there, so heap
            // corruption is seen before a host handler can swallow it.
            VEH_HANDLE.store(
                AddVectoredExceptionHandler(1, Some(vectored_filter)) as usize,
                Ordering::Release,
            );
        }
    }
    INSTALLING.store(false, Ordering::Release);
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
    ENABLED.store(false, Ordering::SeqCst);
    // No event is waiting for a settle point any more, and no new event can enter
    // the set; it is released as soon as the events already running are done.
    release_held();
    crate::sinks::unpublish();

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
            LEFT_FILTER.store(current, Ordering::Release);
            SetUnhandledExceptionFilter(if current == 0 {
                None
            } else {
                Some(core::mem::transmute::<usize, ExceptionFilter>(current))
            });
        }

        // Only if they were installed: with `ABRT` clear the CRT was never touched.
        if CRT_INSTALLED.swap(false, Ordering::AcqRel) {
            let ours = invalid_parameter as InvalidParameterHandler as usize;
            let prev = PREV_IPH.load(Ordering::Acquire);
            let current = as_usize(_set_invalid_parameter_handler(if prev == 0 {
                None
            } else {
                Some(core::mem::transmute::<usize, InvalidParameterHandler>(prev))
            }));
            if current != ours {
                LEFT_IPH.store(current, Ordering::Release);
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
                LEFT_PURECALL.store(current, Ordering::Release);
                _set_purecall_handler(if current == 0 {
                    None
                } else {
                    Some(core::mem::transmute::<usize, PurecallHandler>(current))
                });
            }

            let ours = abort_signal as *const () as usize;
            let current = signal(SIGABRT, PREV_ABORT.load(Ordering::Acquire));
            if current != ours && current != SIG_ERR {
                LEFT_ABORT.store(current, Ordering::Release);
                signal(SIGABRT, current);
            }
        }
    }
    INSTALLED.store(false, Ordering::Release);
}
