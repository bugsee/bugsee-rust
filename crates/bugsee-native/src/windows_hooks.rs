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
use core::cell::Cell;
use core::ffi::c_void;
use core::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};
use std::sync::{Mutex, MutexGuard, PoisonError};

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
    fn VirtualQuery(
        address: *const c_void,
        buffer: *mut MemoryBasicInformation,
        length: usize,
    ) -> usize;
    fn GetModuleHandleExW(flags: u32, address: *const c_void, module: *mut *mut c_void) -> i32;
}

/// `GetModuleHandleExW` flags: keep the module loaded for the life of the process
/// (the reference count is not changed), looked up by an address inside it.
const MODULE_PIN: u32 = 0x1;
const MODULE_FROM_ADDRESS: u32 = 0x4;

/// Keep the module that holds the code at `addr` loaded for good. False when the
/// address is in no module (generated code) or the call failed.
fn pin_module_of(addr: usize) -> bool {
    let mut module: *mut c_void = core::ptr::null_mut();
    // SAFETY: documented Win32 call; the address is only looked up.
    unsafe {
        GetModuleHandleExW(
            MODULE_PIN | MODULE_FROM_ADDRESS,
            addr as *const c_void,
            &mut module,
        ) != 0
    }
}

/// `MEMORY_BASIC_INFORMATION`.
#[repr(C)]
struct MemoryBasicInformation {
    BaseAddress: *mut c_void,
    AllocationBase: *mut c_void,
    AllocationProtect: u32,
    #[cfg(target_pointer_width = "64")]
    PartitionId: u16,
    RegionSize: usize,
    State: u32,
    Protect: u32,
    Type: u32,
}

const MEM_COMMIT: u32 = 0x1000;
/// `PAGE_EXECUTE`, `_READ`, `_READWRITE` and `_WRITECOPY`.
const PAGE_EXECUTE_ANY: u32 = 0xF0;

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

/// How many handlers a hook remembers behind its own: what was in force at install
/// and up to three replacements adopted since.
const SLOT_CAP: usize = 4;

/// What is behind our hook, oldest first. Index 0 is what was in force when we
/// installed (0 = none): what the hook chains to when nothing has replaced it, and
/// where the chain ends. Each later entry is a replacement a re-assert found on top
/// of ours (see [`reassert`]) and put behind ours, newest last. Kept after
/// [`uninstall`] so a hook that is still reachable keeps chaining to the right
/// place.
///
/// Written only by [`install`], [`uninstall`] and [`reassert`] (under
/// [`lifecycle`]), and by the `SIGABRT` hook when a one-shot host function is spent;
/// read by the hooks, which wait for a re-assert in progress.
struct Slot {
    chain: [AtomicUsize; SLOT_CAP],
    len: AtomicUsize,
}

impl Slot {
    const fn new() -> Slot {
        Slot {
            chain: [const { AtomicUsize::new(0) }; SLOT_CAP],
            len: AtomicUsize::new(1),
        }
    }

    fn len(&self) -> usize {
        self.len.load(Ordering::Acquire).clamp(1, SLOT_CAP)
    }

    fn get(&self, i: usize) -> usize {
        self.chain[i].load(Ordering::Acquire)
    }

    fn base(&self) -> usize {
        self.get(0)
    }

    /// Forget every replacement: `base` is all that is behind ours.
    fn reset(&self, base: usize) {
        self.chain[0].store(base, Ordering::Release);
        self.len.store(1, Ordering::Release);
    }

    /// A host handler that was adopted and has since put itself on top again was
    /// left there by a stop: ours, reached through it, continues with what was
    /// adopted before it, as it was already called.
    fn cut_at(&self, handler: usize) {
        if let Some(at) = (1..self.len()).find(|&i| self.get(i) == handler) {
            self.truncate(at);
        }
    }

    /// Forget the entries from `len` on (the handler at `len` and those after it).
    fn truncate(&self, len: usize) {
        self.len.store(len.clamp(1, SLOT_CAP), Ordering::Release);
    }

    /// Put a replacement behind ours, in front of what was adopted before. A handler
    /// adopted before moves to the front (a host that installs the same one again);
    /// the install-time one is adopted like any other (a host that put it back, or
    /// installed it again with ours as its previous, is then guarded against too);
    /// when the list is full the oldest replacement is dropped.
    fn adopt(&self, handler: usize) {
        let len = self.len();
        let mut items = [0usize; SLOT_CAP + 1];
        let mut n = 0;
        for i in 0..len {
            let v = self.get(i);
            if i == 0 || v != handler {
                items[n] = v;
                n += 1;
            }
        }
        items[n] = handler;
        n += 1;
        let skip = usize::from(n > SLOT_CAP);
        for (i, v) in items[..n].iter().enumerate().skip(1 + skip) {
            self.chain[i - skip].store(*v, Ordering::Release);
        }
        self.len.store(n - skip, Ordering::Release);
    }
}

static FILTER: Slot = Slot::new();
static IPH: Slot = Slot::new();
static PURECALL: Slot = Slot::new();
static ABORT: Slot = Slot::new();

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

/// Serialises [`install`], [`uninstall`] and [`reassert`], which all swap hook
/// slots: a re-assert must never put our hook back over the host's after an
/// uninstall restored it, and two swaps of one slot must not interleave. Taken only
/// by those entry points, never by a hook (a hook runs in an exception context).
static LIFECYCLE: Mutex<()> = Mutex::new(());

fn lifecycle() -> MutexGuard<'static, ()> {
    LIFECYCLE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How many `SIGABRT` deliveries are inside [`abort_signal`]. The CRT resets the
/// disposition to the default for each, so a swap then would read that reset as
/// the host's doing.
static IN_ABORT: AtomicU32 = AtomicU32::new(0);

/// A check found the `SIGABRT` disposition ignored (`SIG_IGN`). Reading the
/// disposition by setting it to ignore and putting it back is a common idiom (a
/// scripting runtime does it for every signal when it starts up), so an ignore is
/// adopted only if the check after it finds it again.
static ABORT_IGN_SEEN: AtomicBool = AtomicBool::new(false);

/// How many [`found_above`] probes are between their two swaps. [`uninstall`] waits
/// for them, so that a probe's second swap cannot land after the restore and take
/// the host's handler off the top.
static PROBES: AtomicU32 = AtomicU32::new(0);

/// Counts a probe for its length.
struct Probing;

impl Probing {
    fn begin() -> Probing {
        PROBES.fetch_add(1, Ordering::SeqCst);
        Probing
    }
}

impl Drop for Probing {
    fn drop(&mut self) {
        PROBES.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Consecutive checks that found something replaced, and how many of the next
/// periodic checks are skipped (see [`tick`]).
static STREAK: AtomicU32 = AtomicU32::new(0);
static SKIP: AtomicU32 = AtomicU32::new(0);

/// A hook's own chain. The CRT hooks and the filter each have a slot.
#[derive(Clone, Copy)]
enum Hook {
    Filter = 0,
    InvalidParameter = 1,
    Purecall = 2,
    Abort = 3,
}

/// How many nested passes of one hook a thread can have at once.
const ACTIVE_CAP: usize = 6;
/// An `ACTIVE` entry that is a handler this pass called.
const CALLED: usize = 1;
/// An `ACTIVE` entry that is a handler found on top of ours: it is what called us.
const ABOVE: usize = 2;

thread_local! {
    /// Per hook, per thread: the handlers that are running above this point of the
    /// stack, as `[handler, stack position of the pass that noted it, kind]`.
    /// Const-initialised with no destructor, so reading it in an exception context
    /// allocates nothing and cannot fail on a thread that is going away.
    static ACTIVE: [Cell<[[usize; 3]; ACTIVE_CAP]>; 4] =
        const { [const { Cell::new([[0; 3]; ACTIVE_CAP]) }; 4] };
}

/// What a hook does after reporting.
enum Next {
    /// Run this handler (a function, or for `SIGABRT` a disposition value).
    Call(usize),
    /// Nothing was installed behind ours: the default action.
    Default,
    /// Everything behind ours is already running above this call: end it here.
    Stop,
}

/// The stack position of the caller, for telling a nested call from a stale
/// record: the stack grows down, so a call nested inside another is lower.
#[inline(always)]
fn stack_position() -> usize {
    let marker = 0u8;
    core::hint::black_box(&marker) as *const u8 as usize
}

fn is_function(addr: usize) -> bool {
    addr > SIG_IGN && addr != SIG_ERR
}

/// Whether `addr` is committed, executable memory: a handler a host installed from
/// a module that has since been unloaded is not.
fn callable(addr: usize) -> bool {
    // SAFETY: an all-zero record is valid; `VirtualQuery` only reads the address.
    unsafe {
        let mut info: MemoryBasicInformation = core::mem::zeroed();
        let got = VirtualQuery(
            addr as *const c_void,
            &mut info,
            core::mem::size_of::<MemoryBasicInformation>(),
        );
        got != 0 && info.State == MEM_COMMIT && info.Protect & PAGE_EXECUTE_ANY != 0
    }
}

/// Whatever is on top of the hook's slot, when that is not our hook. Windows can
/// only swap, so this puts ours in and the other back (a hook that is already on top
/// is left as it is). Never called once the hooks are uninstalled, and never for
/// `SIGABRT`, whose disposition the CRT has already reset by the time it calls us.
fn found_above(hook: Hook) -> usize {
    let _probing = Probing::begin();
    if !ENABLED.load(Ordering::SeqCst) {
        return 0;
    }
    if !matches!(hook, Hook::Filter) && !CRT_INSTALLED.load(Ordering::Acquire) {
        // Not installed by this launch (the selection left them out): not touched.
        return 0;
    }
    // SAFETY: documented Win32/CRT registration calls with valid handlers; each puts
    // back the value it displaced.
    unsafe {
        match hook {
            Hook::Filter => {
                let ours = unhandled_filter as ExceptionFilter as usize;
                let cur = as_usize(SetUnhandledExceptionFilter(Some(unhandled_filter)));
                if cur == ours {
                    return 0;
                }
                let back = as_usize(SetUnhandledExceptionFilter(from_usize::<ExceptionFilter>(
                    cur,
                )));
                if back != ours {
                    // A host installed its own between the two swaps: leave it on
                    // top (the next check adopts it).
                    SetUnhandledExceptionFilter(from_usize::<ExceptionFilter>(back));
                }
                cur
            }
            Hook::InvalidParameter => {
                let ours = invalid_parameter as InvalidParameterHandler as usize;
                let cur = as_usize(_set_invalid_parameter_handler(Some(invalid_parameter)));
                if cur == ours {
                    return 0;
                }
                let back = as_usize(_set_invalid_parameter_handler(from_usize::<
                    InvalidParameterHandler,
                >(cur)));
                if back != ours {
                    _set_invalid_parameter_handler(from_usize::<InvalidParameterHandler>(back));
                }
                cur
            }
            Hook::Purecall => {
                let ours = pure_virtual_call as PurecallHandler as usize;
                let cur = as_usize(_set_purecall_handler(Some(pure_virtual_call)));
                if cur == ours {
                    return 0;
                }
                let back = as_usize(_set_purecall_handler(from_usize::<PurecallHandler>(cur)));
                if back != ours {
                    _set_purecall_handler(from_usize::<PurecallHandler>(back));
                }
                cur
            }
            Hook::Abort => 0,
        }
    }
}

/// One pass of a hook through its chain, with the loop guard.
///
/// After [`reassert`] put a host's replacement behind ours, a replacement that
/// chains to "its previous" calls our hook again from inside the call we made to it
/// (or, when the host installed it again, it calls ours first). Calling the same
/// handler again would loop for ever, and the report was already made by the outer
/// pass. So a pass notes, per thread, which handlers are running above it - the one
/// it is about to call, and the one it found on top of ours if that is not us (that
/// one called us) - and continues with the newest handler behind ours that is not
/// among them, down to what was behind ours at install, and ends there. With
/// nothing behind ours at install and nothing adopted, the hook takes none of this
/// (it has no handler to call). With only the install-time handler it does the
/// bookkeeping but no probe, and the handler is called as it always was (unless its
/// module has been unloaded, see `callable`), except that a call that reaches the
/// hook from inside that handler, on the same thread, is a nested pass: it is not
/// reported again and does not call the handler again.
///
/// The notes carry the stack position of their pass, so a host handler that leaves
/// by `longjmp` without unwinding (x86) cannot leave a thread marked for good: a
/// later call at the same depth or shallower sees them as stale. Until then a call
/// that is deeper than the abandoned pass is taken for a nested one (its event is
/// not reported and its handler is skipped). A thread that switches stacks (fibers,
/// green threads) can fool that comparison the same way. An event raised inside a
/// replacement the SDK called (an invalid parameter in a host's own handler) is
/// taken for a nested pass of the same event.
///
/// Limits: the `SIGABRT` disposition cannot be read, so a host `SIGABRT` function
/// put back over ours after a check may run twice until the next check; the probe
/// is two swaps, so a pass that enters between them does not see a host handler on
/// top (an invalid-parameter or pure-call event on another thread in that window
/// goes to the handler behind ours, not to one a host installed after the last
/// check; and a host installing between the two swaps leaves the handler found on
/// top out of every chain, for good, unless an earlier check had adopted it); a check that runs while a
/// host handler that is already handling an event is yet to call ours adopts it,
/// after which that handler runs a second time when it does; a replacement the
/// host later removes by putting back what it displaced (which is ours, after
/// adoption) stays in the chain. A handler a host sets only for a moment and that a
/// check catches meanwhile stays in the chain (until three later replacements push
/// it out, and a stop puts the newest back on top, pinning its module), which for
/// one that ignores invalid parameters means they no longer fail fast. Two copies of the SDK in one
/// process adopt each other's handlers and are not guarded against. A stop after a
/// host put an older adopted handler back on top drops the replacements adopted
/// after it from the chain. A host
/// filter that leaves by `longjmp` without unwinding, through the SDK's filter
/// frame, is outside what that frame can cope with. A handler that
/// was in force at install and that its owner sets again afterwards (so it calls
/// ours) runs twice for an event until the first check adopts it, as nothing is
/// probed while the slot holds only the install-time handler.
struct Chain {
    hook: Hook,
    /// The `ACTIVE` entries this pass made, cleared when it ends.
    marks: [Option<usize>; 2],
    next: Next,
    /// This entry is nested inside another pass of the same hook on this thread: the
    /// event was reported by the outer one.
    reentered: bool,
}

impl Chain {
    /// `sp` is the caller's [`stack_position`].
    fn enter(hook: Hook, slot: &Slot, sp: usize) -> Chain {
        let len = slot.len();
        if len <= 1 && slot.base() == 0 {
            return Chain {
                hook,
                marks: [None, None],
                next: Next::Default,
                reentered: false,
            };
        }
        let mut table = ACTIVE
            .try_with(|a| a[hook as usize].get())
            .unwrap_or([[0; 3]; ACTIVE_CAP]);
        // A pass that is still running is above this one on the stack. What is not
        // was left behind by a handler that did not return.
        for e in table.iter_mut() {
            if sp >= e[1] {
                *e = [0; 3];
            }
        }
        let reentered = table.iter().any(|e| e[0] != 0 && e[2] == CALLED);
        let put = |table: &mut [[usize; 3]; ACTIVE_CAP], v: usize, kind: usize| {
            let idx = table.iter().position(|e| e[0] == 0)?;
            table[idx] = [v, sp, kind];
            Some(idx)
        };
        let mut marks = [None, None];
        // Probing swaps handlers: only once something was adopted, which is when a
        // host can be above ours. A nested pass has the outer pass's note already.
        let above = if len > 1 && !reentered {
            found_above(hook)
        } else {
            0
        };
        if above != 0 && !table.iter().any(|e| e[0] == above) {
            marks[0] = put(&mut table, above, ABOVE);
        }
        let mut next = Next::Stop;
        for i in (0..len).rev() {
            let v = slot.get(i);
            if v == 0 {
                next = Next::Default;
                break;
            }
            let running = table.iter().any(|e| e[0] == v);
            if running {
                continue;
            }
            if is_function(v) && !callable(v) {
                // Gone from memory. What was behind ours at install ends the chain:
                // there is nothing further back to call.
                if i == 0 {
                    next = Next::Default;
                    break;
                }
                continue;
            }
            // With the table full the handler still runs (a guard that cannot be
            // kept is better than a lost event); only the loop protection is gone.
            marks[1] = put(&mut table, v, CALLED);
            next = Next::Call(v);
            break;
        }
        let _ = ACTIVE.try_with(|a| a[hook as usize].set(table));
        Chain {
            hook,
            marks,
            next,
            reentered,
        }
    }
}

impl Drop for Chain {
    fn drop(&mut self) {
        if self.marks.iter().all(Option::is_none) {
            return;
        }
        let _ = ACTIVE.try_with(|a| {
            let cell = &a[self.hook as usize];
            let mut table = cell.get();
            for idx in self.marks.iter().flatten() {
                table[*idx] = [0; 3];
            }
            cell.set(table);
        });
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
    let chain = Chain::enter(Hook::Filter, &FILTER, stack_position());
    // A replacement that chains back to us has the event already reported by the
    // outer pass; this one only hands it on (see `Chain`).
    // Heap corruption is reported by the vectored handler, which runs first for
    // every exception; reporting it again here would repeat the flush wait. Only
    // when that handler could not be installed does the filter report it.
    let seen_by_veh =
        code_of(info) == STATUS_HEAP_CORRUPTION && VEH_HANDLE.load(Ordering::Acquire) != 0;
    if !seen_by_veh && !chain.reentered {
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
    if !chain.reentered {
        // SAFETY: plain Win32 call with no arguments.
        FATAL_EXC_THREAD.store(unsafe { GetCurrentThreadId() }, Ordering::Release);
    }
    let result = match chain.next {
        Next::Default | Next::Stop => EXCEPTION_CONTINUE_SEARCH,
        // SAFETY: only ever stored from a filter the OS returned.
        Next::Call(prev) => unsafe { core::mem::transmute::<usize, ExceptionFilter>(prev)(info) },
    };
    // The host filter returned, so nothing in it aborted: whatever follows is not
    // this event's `abort()`, and a later unrelated one on this thread (the host
    // may have recovered, `EXCEPTION_CONTINUE_EXECUTION`) must be reported. The
    // outer pass of a nested one is still running the host's filter.
    if !chain.reentered {
        FATAL_EXC_THREAD.store(0, Ordering::Release);
    }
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
    let chain = Chain::enter(Hook::InvalidParameter, &IPH, stack_position());
    // Every handler that could be called is already running above this call (a host
    // handler that sits on top of ours and called ours as its "previous", or a pass
    // that came back to us from inside the chain): nothing is reported here. Whatever
    // runs above decides what happens, and nothing of ours runs when it returns, so
    // a report written now could not be settled if it survives (the marker would be a
    // false crash at the next launch) nor kept if it ends the process.
    let host = match chain.next {
        Next::Call(h) => h,
        Next::Default => 0,
        Next::Stop => return,
    };
    // With a host handler the event is the host's to settle: report it (the host
    // may end the process from its handler) but do not claim the process is dying.
    // A host that keeps surviving these events evidently treats them as ordinary
    // errors, and each report costs a file create, write and delete plus a stack
    // walk, serialised process-wide. After a few, stop reporting and just chain.
    // Nothing is reported (and no recovery guard made, which would delete a marker
    // this event never wrote) by a hook left over from an install whose CRT hooks
    // are not the current ones (`ABRT` clear).
    // A nested pass that ends the process (nothing is left to call: a host handler
    // that chained to us was the last) reports it as the fatal event it now is; the
    // outer pass reported it as one a host may recover, and the later report wins.
    let report = CRT_INSTALLED.load(Ordering::Acquire)
        && if chain.reentered {
            host == 0
        } else {
            host == 0 || RECOVERED_IPH.load(Ordering::Relaxed) < RECOVERED_IPH_REPORT_LIMIT
        };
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
    let chain = Chain::enter(Hook::Purecall, &PURECALL, stack_position());
    let reported = !chain.reentered && dispatch_synthetic(STATUS_PURECALL, false).is_some();
    let prev = match chain.next {
        Next::Call(p) => p,
        Next::Default | Next::Stop => 0,
    };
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
    // Before anything that can wait: a re-assert must see a delivery that has begun.
    IN_ABORT.fetch_add(1, Ordering::AcqRel);
    let _in_abort = InAbort;
    wait_installed();
    let chain = Chain::enter(Hook::Abort, &ABORT, stack_position());
    let ours = abort_signal as *const () as usize;
    // Hooked only when the CRT hooks were installed (`ABRT` selected): a hook left
    // reachable through a host's chain by an earlier install must stay inert.
    let enabled = ENABLED.load(Ordering::Acquire) && CRT_INSTALLED.load(Ordering::Acquire);
    let prev = match chain.next {
        Next::Call(p) => p,
        Next::Default => SIG_DFL,
        // Reached again from inside the chain: nothing more to do.
        Next::Stop => SIG_IGN,
    };
    let host_fn = prev != SIG_DFL && prev != SIG_IGN && prev != SIG_ERR && prev != ours;

    // A pure virtual call was already reported; the `abort()` the CRT makes right
    // after its handler returns is the same event.
    // SAFETY: plain Win32 call with no arguments.
    let me = unsafe { GetCurrentThreadId() };
    let pending = ABORT_PENDING
        .compare_exchange(me, 0, Ordering::AcqRel, Ordering::Relaxed)
        .is_ok();
    let after_fatal = FATAL_EXC_THREAD.load(Ordering::Acquire) == me;
    // A nested pass reports only when it ends the process (the default action),
    // for the reason the same pass of the invalid-parameter hook does.
    if enabled && !pending && !after_fatal && (!chain.reentered || prev == SIG_DFL) {
        // A host function may return and let the process live (`raise` from the
        // host's own code), so only a default disposition means "dying".
        dispatch_synthetic(STATUS_FATAL_APP_EXIT, prev != SIG_DFL);
    }

    // The process may live on (including when the host's function leaves by an
    // exception): put the hook back when this call ends, however it ends.
    let rearm = Rearm {
        // A nested pass leaves the disposition to the outer one.
        enabled: enabled && !chain.reentered,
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

struct InAbort;

impl Drop for InAbort {
    fn drop(&mut self) {
        IN_ABORT.fetch_sub(1, Ordering::AcqRel);
    }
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
                    ABORT.reset(SIG_DFL);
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
fn settle(slot: &Slot, left: &AtomicUsize, current: usize, ours: usize) -> bool {
    let l = left.load(Ordering::Acquire);
    if l != 0 && current == l {
        return true;
    }
    left.store(0, Ordering::Release);
    if current != ours {
        slot.reset(current);
    }
    false
}

/// Install every hook. Fails if hooks are already installed (one set per process).
pub(crate) fn install(
    sinks: &'static SinkSet,
    on_event: OnEvent,
    selection: Selection,
) -> std::io::Result<()> {
    let _lifecycle = lifecycle();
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
    STREAK.store(0, Ordering::Release);
    SKIP.store(0, Ordering::Release);
    ABORT_IGN_SEEN.store(false, Ordering::Release);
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
        if settle(&FILTER, &LEFT_FILTER, current, ours) {
            SetUnhandledExceptionFilter(from_usize::<ExceptionFilter>(current));
        }
        if selection.crt_hooks {
            let ours = invalid_parameter as InvalidParameterHandler as usize;
            let current = as_usize(_set_invalid_parameter_handler(Some(invalid_parameter)));
            if settle(&IPH, &LEFT_IPH, current, ours) {
                _set_invalid_parameter_handler(from_usize::<InvalidParameterHandler>(current));
            }
            let ours = pure_virtual_call as PurecallHandler as usize;
            let current = as_usize(_set_purecall_handler(Some(pure_virtual_call)));
            if settle(&PURECALL, &LEFT_PURECALL, current, ours) {
                _set_purecall_handler(from_usize::<PurecallHandler>(current));
            }
            let ours = abort_signal as *const () as usize;
            let current = signal(SIGABRT, ours);
            if current != SIG_ERR && settle(&ABORT, &LEFT_ABORT, current, ours) {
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

/// What [`uninstall`] puts back over a hook, and where in its slot that was: the
/// newest handler behind ours that is still loaded (a replacement a re-assert
/// adopted, so the host's own is on top again; its module is pinned, so it cannot
/// be unloaded under it), else what was there before [`install`] (index 0), which
/// is also what goes back when no replacement can be pinned.
fn restore_target(slot: &Slot) -> (usize, usize) {
    for i in (1..slot.len()).rev() {
        let v = slot.get(i);
        if !is_function(v) || callable(v) {
            // The install-time handler adopted again is the install-time handler.
            if v == slot.base() {
                return (v, 0);
            }
            // A replacement adopted from the host. Whether the host still wants it
            // is not known (the code that installed it may have taken it off again
            // and be unloaded next), so a handler that goes back on top because of
            // this stop must not be left pointing into a module that can go away:
            // the module is pinned. A handler in no module cannot be pinned, and
            // the install-time handler goes back instead.
            if !is_function(v) || pin_module_of(v) {
                return (v, i);
            }
            // In no module: an older replacement may still be pinned.
            continue;
        }
    }
    let base = slot.base();
    if is_function(base) && !callable(base) {
        (0, 0)
    } else {
        (base, 0)
    }
}

/// After [`uninstall`] put `restored` (from [`restore_target`], at index `at`) back
/// over our hook. A replacement a re-assert had adopted may still call ours as its
/// previous: it is the host's handler left on top (so a later [`install`] leaves
/// it there), and the replacements adopted before it stay behind ours, so ours,
/// reached through it, continues down the chain without running it twice. When the
/// install-time handler was put back (the replacements were all gone, or it was
/// itself adopted because a host installed it again over ours), nothing is left on
/// top that is the host's to keep, and ours leads nowhere further if it is reached.
fn left_on_top(slot: &Slot, left: &AtomicUsize, restored: usize, at: usize) {
    if slot.len() <= 1 {
        return;
    }
    if at > 0 {
        if is_function(restored) {
            left.store(restored, Ordering::Release);
            slot.truncate(at);
        } else {
            // An ignore (`SIGABRT`) is nothing that could call ours: the next
            // install hooks over it as it would over any other disposition.
            slot.reset(restored);
        }
    } else {
        let base = slot.base();
        if !(1..slot.len()).any(|i| slot.get(i) == base) {
            slot.reset(base);
            return;
        }
        // The install-time handler went back on top over replacements adopted
        // before it, and it calls ours: ours leads to those and ends there, never
        // back to the install-time handler.
        let mut kept = [0usize; SLOT_CAP];
        let mut n = 1;
        for i in 1..slot.len() {
            let v = slot.get(i);
            if v != base {
                kept[n] = v;
                n += 1;
            }
        }
        for (i, v) in kept.iter().enumerate().take(n).skip(1) {
            slot.chain[i].store(*v, Ordering::Release);
        }
        slot.chain[0].store(0, Ordering::Release);
        slot.len.store(n, Ordering::Release);
    }
}

/// Put back what is behind our hook: what was there before [`install`], or the
/// newest replacement a re-assert adopted, which is the host's own handler to have
/// on top again. A slot a host has since replaced is left alone (taking the host's
/// handler out from under it would be worse than leaving ours reachable), and our
/// hook, still reachable through the host's chain, passes through.
pub(crate) fn uninstall() {
    let _lifecycle = lifecycle();
    if !INSTALLED.load(Ordering::Acquire) {
        return;
    }
    ENABLED.store(false, Ordering::SeqCst);
    // A probe that began before this is between its two swaps: let it put back
    // what it displaced before the slots are restored (bounded: it is a few calls).
    let waited = std::time::Instant::now();
    let limit = std::time::Duration::from_secs(1);
    while PROBES.load(Ordering::SeqCst) != 0 && waited.elapsed() < limit {
        std::thread::yield_now();
    }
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
        let (prev, at) = restore_target(&FILTER);
        let current = as_usize(SetUnhandledExceptionFilter(if prev == 0 {
            None
        } else {
            Some(core::mem::transmute::<usize, ExceptionFilter>(prev))
        }));
        if current != ours {
            LEFT_FILTER.store(current, Ordering::Release);
            FILTER.cut_at(current);
            SetUnhandledExceptionFilter(if current == 0 {
                None
            } else {
                Some(core::mem::transmute::<usize, ExceptionFilter>(current))
            });
        } else {
            left_on_top(&FILTER, &LEFT_FILTER, prev, at);
        }

        // Only if they were installed: with `ABRT` clear the CRT was never touched.
        if CRT_INSTALLED.swap(false, Ordering::AcqRel) {
            let ours = invalid_parameter as InvalidParameterHandler as usize;
            let (prev, at) = restore_target(&IPH);
            let current = as_usize(_set_invalid_parameter_handler(if prev == 0 {
                None
            } else {
                Some(core::mem::transmute::<usize, InvalidParameterHandler>(prev))
            }));
            if current != ours {
                LEFT_IPH.store(current, Ordering::Release);
                IPH.cut_at(current);
                _set_invalid_parameter_handler(if current == 0 {
                    None
                } else {
                    Some(core::mem::transmute::<usize, InvalidParameterHandler>(
                        current,
                    ))
                });
            } else {
                left_on_top(&IPH, &LEFT_IPH, prev, at);
            }

            let ours = pure_virtual_call as PurecallHandler as usize;
            let (prev, at) = restore_target(&PURECALL);
            let current = as_usize(_set_purecall_handler(if prev == 0 {
                None
            } else {
                Some(core::mem::transmute::<usize, PurecallHandler>(prev))
            }));
            if current != ours {
                LEFT_PURECALL.store(current, Ordering::Release);
                PURECALL.cut_at(current);
                _set_purecall_handler(if current == 0 {
                    None
                } else {
                    Some(core::mem::transmute::<usize, PurecallHandler>(current))
                });
            } else {
                left_on_top(&PURECALL, &LEFT_PURECALL, prev, at);
            }

            let ours = abort_signal as *const () as usize;
            let (prev, at) = restore_target(&ABORT);
            let current = signal(SIGABRT, prev);
            if current != ours && current != SIG_ERR {
                // An ignore is nothing that could call ours: it is not "left on
                // top" for the next install, which hooks over it.
                if is_function(current) {
                    LEFT_ABORT.store(current, Ordering::Release);
                    ABORT.cut_at(current);
                }
                signal(SIGABRT, current);
            } else if current == ours {
                left_on_top(&ABORT, &LEFT_ABORT, prev, at);
            }
        }
    }
    INSTALLED.store(false, Ordering::Release);
}

// ---------------------------------------------------------------------------
// Re-assert.
// ---------------------------------------------------------------------------

/// What [`reassert`] found replaced, as bits.
pub(crate) const REPLACED_FILTER: u8 = 1;
pub(crate) const REPLACED_INVALID_PARAMETER: u8 = 2;
pub(crate) const REPLACED_PURECALL: u8 = 4;
pub(crate) const REPLACED_ABORT: u8 = 8;

/// The replaced hooks named for a message.
pub(crate) fn describe(mask: u8) -> String {
    let mut names = Vec::new();
    for (bit, name) in [
        (REPLACED_FILTER, "unhandled-exception filter"),
        (REPLACED_INVALID_PARAMETER, "invalid-parameter handler"),
        (REPLACED_PURECALL, "pure-call handler"),
        (REPLACED_ABORT, "SIGABRT handler"),
    ] {
        if mask & bit != 0 {
            names.push(name);
        }
    }
    names.join(", ")
}

/// Take back the slot a replacement now holds: it goes behind ours, in front of
/// what is already there.
fn adopt(slot: &Slot, left: &AtomicUsize, current: usize) {
    // A replacement that is already gone from memory (its module unloaded after it
    // installed it) is nothing to chain to.
    if !is_function(current) || callable(current) {
        slot.adopt(current);
    }
    // Whatever an earlier uninstall left on top is taken over now.
    left.store(0, Ordering::Release);
}

/// Swap each hook back into its slot, and put whatever was there behind ours.
/// Windows has no way to read a slot, so the swap is also the check: the value it
/// returns is ours (nothing to do), nothing (see below), or somebody else's.
///
/// A slot found empty is not counted as a replacement and nothing is forgotten:
/// reading a slot by swapping in nothing and putting the value back is the usual
/// idiom, and this swap can land in between.
///
/// Returns the hooks that had been replaced, or `None` when nothing is installed.
fn reassert_locked() -> Option<u8> {
    if !INSTALLED.load(Ordering::Acquire) || !ENABLED.load(Ordering::Acquire) {
        return None;
    }
    let mut replaced = 0u8;
    // A fault in the window between a swap and the store that follows it would
    // chain to the stale handler (skipping the replacement): the hooks wait for
    // this flag, as they do while installing.
    INSTALLING.store(true, Ordering::Release);
    // SAFETY: documented Win32/CRT registration calls with valid handlers.
    unsafe {
        let ours = unhandled_filter as ExceptionFilter as usize;
        let current = as_usize(SetUnhandledExceptionFilter(Some(unhandled_filter)));
        if current != ours && current != 0 {
            adopt(&FILTER, &LEFT_FILTER, current);
            replaced |= REPLACED_FILTER;
        }
        // Only the hooks that were installed: with `ABRT` clear the CRT is not
        // touched at all.
        if CRT_INSTALLED.load(Ordering::Acquire) {
            let ours = invalid_parameter as InvalidParameterHandler as usize;
            let current = as_usize(_set_invalid_parameter_handler(Some(invalid_parameter)));
            if current != ours && current != 0 {
                adopt(&IPH, &LEFT_IPH, current);
                replaced |= REPLACED_INVALID_PARAMETER;
            }
            let ours = pure_virtual_call as PurecallHandler as usize;
            let current = as_usize(_set_purecall_handler(Some(pure_virtual_call)));
            if current != ours && current != 0 {
                adopt(&PURECALL, &LEFT_PURECALL, current);
                replaced |= REPLACED_PURECALL;
            }
            // Not while a `SIGABRT` is being delivered: the CRT has reset the
            // disposition to the default for the length of the host's function.
            // That default is not told apart from a host that set it itself, so
            // it is never taken for a replacement (ours is put back either way).
            if IN_ABORT.load(Ordering::Acquire) == 0 {
                let ours = abort_signal as *const () as usize;
                let current = signal(SIGABRT, ours);
                if current == SIG_IGN && !ABORT_IGN_SEEN.swap(true, Ordering::AcqRel) {
                    // Leave the host's ignore as it set it, for now.
                    signal(SIGABRT, SIG_IGN);
                } else if current != ours && current != SIG_ERR && current != SIG_DFL {
                    ABORT_IGN_SEEN.store(false, Ordering::Release);
                    adopt(&ABORT, &LEFT_ABORT, current);
                    replaced |= REPLACED_ABORT;
                } else {
                    ABORT_IGN_SEEN.store(false, Ordering::Release);
                }
            }
        }
    }
    INSTALLING.store(false, Ordering::Release);
    Some(replaced)
}

/// Check every installed hook now and put back any that another component
/// replaced. `None`: no hooks are installed.
pub(crate) fn reassert() -> Option<u8> {
    let _lifecycle = lifecycle();
    reassert_locked()
}

/// What one periodic check found.
pub(crate) struct Tick {
    pub replaced: u8,
    /// How many checks in a row found something replaced.
    pub streak: u32,
}

/// The periodic check: [`reassert`], except that a host which keeps replacing the
/// hooks (it re-installs its own on a timer, say) does not turn into a fight. From
/// the third consecutive check that finds a replacement, the following checks are
/// skipped in growing numbers, up to 29 skipped; a check that finds everything in
/// place resets that. `None`: nothing installed, or this check was skipped.
pub(crate) fn tick() -> Option<Tick> {
    let _lifecycle = lifecycle();
    let skip = SKIP.load(Ordering::Acquire);
    if skip > 0 {
        SKIP.store(skip - 1, Ordering::Release);
        return None;
    }
    let replaced = reassert_locked()?;
    let streak = if replaced == 0 {
        0
    } else {
        STREAK.load(Ordering::Acquire).saturating_add(1)
    };
    STREAK.store(streak, Ordering::Release);
    if streak >= 3 {
        // 1, 2, 4, 8, 16, then 29.
        let skip = (1u32 << (streak - 3).min(5)).min(29);
        SKIP.store(skip, Ordering::Release);
    }
    Some(Tick { replaced, streak })
}
