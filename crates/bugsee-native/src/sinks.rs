//
//  sinks.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The sink set a crash front-end drives: the in-process writer as the primary
//! sink, plus up to two secondaries, called in one fixed order.
//!
//! Class S (crash time): nothing here allocates, locks or panics. A [`SinkSet`] is
//! built at install, leaked, and read through a shared reference afterwards.
//!
//! The fatal sequence belongs to the set, not to any sink, and no sink's
//! [`Outcome`] changes it: a failed or timed-out secondary does not stop the later
//! steps (see [`SinkSet::fatal`]).
//!
//! # Publication and lifetime
//!
//! The installed set is published through one atomic pointer, like the marker
//! path. A handler [`enter`]s it (one load, a count, a confirming re-read) and
//! [`leave`](SinkSet::leave)s when it is done. The set itself is leaked and never
//! freed, so a reader that loaded an old pointer can always look at it; what a
//! replaced set gives up is the `Arc`s of its sinks and observers, which are
//! released only once it is no longer published and its own in-flight count is
//! zero (see [`publish`], [`unpublish`] and [`reap`]). A sink that owns an OS
//! resource therefore never has it closed under a handler that is still using it.
//! A set a full retired list has to give up while it is still in use is kept on an
//! overflow stack instead, never released, but still reachable by [`fork_child`].

use bugsee_native_api::{CrashEvent, CrashObserver, EvidenceSink, SetTicket};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};
use std::sync::Arc;

type SharedSink = Arc<dyn EvidenceSink + Send + Sync>;
type SharedObserver = Arc<dyn CrashObserver + Send + Sync>;

/// How many secondary sinks and how many observers a set holds.
pub(crate) const MAX_SECONDARY: usize = SetTicket::LEN - 1;
pub(crate) const MAX_OBSERVERS: usize = 2;

/// The `Arc`s a set keeps alive for its raw pointers.
struct Owned {
    _sinks: Vec<SharedSink>,
    _observers: Vec<SharedObserver>,
}

/// The primary sink, up to two secondaries, up to two observers, and the
/// in-flight flush.
pub(crate) struct SinkSet {
    /// Always the in-process writer.
    primary: &'static dyn EvidenceSink,
    /// Point into the `Arc`s in `owned` (or at `'static` test sinks). Valid for as
    /// long as the set can be reached: until it is retired and its count is zero.
    secondary: [Option<*const (dyn EvidenceSink + 'static)>; MAX_SECONDARY],
    observers: [Option<*const (dyn CrashObserver + 'static)>; MAX_OBSERVERS],
    /// The in-flight flush: deliberately not inside any sink's `commit`, so it
    /// stays last whatever sinks exist.
    flush: fn(),
    /// How many handlers (and settle points) are using this set right now.
    inflight: AtomicUsize,
    /// A leaked `Box<Owned>`, or null when there is none or it was released.
    owned: AtomicPtr<Owned>,
    /// Link of the overflow stack (see [`OVERFLOW`]); written only by the push,
    /// before its compare-exchange.
    next_overflow: AtomicPtr<SinkSet>,
    /// Set once the set is on the overflow stack: it is never retired again (so it
    /// is never released while the stack still points at it).
    overflowed: AtomicBool,
}

// SAFETY: the raw pointers refer to `Send + Sync` sinks and observers that are kept
// alive by `owned`, and are only read after a successful `enter` (or by a holder of
// the count), which its callers check (the count is zero and the set is not published).
unsafe impl Send for SinkSet {}
// SAFETY: as above; every other field is an atomic, a `fn` or a shared reference.
unsafe impl Sync for SinkSet {}

impl SinkSet {
    /// A set with only the primary sink.
    pub(crate) const fn new(primary: &'static dyn EvidenceSink, flush: fn()) -> Self {
        Self {
            primary,
            secondary: [None; MAX_SECONDARY],
            observers: [None; MAX_OBSERVERS],
            flush,
            inflight: AtomicUsize::new(0),
            owned: AtomicPtr::new(core::ptr::null_mut()),
            next_overflow: AtomicPtr::new(core::ptr::null_mut()),
            overflowed: AtomicBool::new(false),
        }
    }

    /// Add a secondary sink that is never freed. Returns `false` (and adds
    /// nothing) when both slots are taken. Class N: called before the set is
    /// published.
    #[cfg(test)]
    pub(crate) fn add_secondary(&mut self, sink: &'static dyn EvidenceSink) -> bool {
        match self.secondary.iter_mut().find(|slot| slot.is_none()) {
            Some(slot) => {
                *slot = Some(sink as *const dyn EvidenceSink);
                true
            }
            None => false,
        }
    }

    /// Build the sink and observer lists of a set from the configured `Arc`s,
    /// which the set then keeps alive until it is released. Returns `false` (and
    /// leaves the set unchanged) when there are more than the set holds. Class N,
    /// before the set is published.
    pub(crate) fn add_shared<'a>(
        &mut self,
        sinks: impl ExactSizeIterator<Item = &'a SharedSink>,
        observers: impl ExactSizeIterator<Item = &'a SharedObserver>,
    ) -> bool {
        if sinks.len() > MAX_SECONDARY || observers.len() > MAX_OBSERVERS {
            return false;
        }
        let sinks: Vec<SharedSink> = sinks.cloned().collect();
        let observers: Vec<SharedObserver> = observers.cloned().collect();
        for (slot, s) in self.secondary.iter_mut().zip(&sinks) {
            *slot = Some(Arc::as_ptr(s) as *const (dyn EvidenceSink + 'static));
        }
        for (slot, o) in self.observers.iter_mut().zip(&observers) {
            *slot = Some(Arc::as_ptr(o) as *const (dyn CrashObserver + 'static));
        }
        if !sinks.is_empty() || !observers.is_empty() {
            let owned = Box::into_raw(Box::new(Owned {
                _sinks: sinks,
                _observers: observers,
            }));
            self.owned.store(owned, Ordering::Release);
        }
        true
    }

    /// The secondary sinks, in order, with their index in the set.
    fn secondaries(&self) -> impl Iterator<Item = (usize, &dyn EvidenceSink)> {
        self.secondary.iter().enumerate().filter_map(|(i, s)| {
            // SAFETY: see the field's note.
            s.map(|p| (i + 1, unsafe { &*p }))
        })
    }

    fn observers(&self) -> impl Iterator<Item = &dyn CrashObserver> {
        // SAFETY: see the field's note.
        self.observers.iter().flatten().map(|&p| unsafe { &*p })
    }

    /// Drop the `Arc`s this set keeps (closing whatever a sink owns, through its
    /// own `Drop`). Once only. Class N. The caller guarantees nothing can use the
    /// set any more: it is not published and its count is zero, or it was never
    /// published.
    pub(crate) fn release_owned(&self) {
        let owned = self.owned.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !owned.is_null() {
            // SAFETY: made by `Box::into_raw` in `add_shared`, taken exactly once
            // by the swap above.
            drop(unsafe { Box::from_raw(owned) });
        }
    }

    /// This handler is done with the set it entered.
    #[inline(never)]
    pub(crate) fn leave(&self) {
        self.inflight.fetch_sub(1, Ordering::SeqCst);
    }

    /// Fork child only: every sink and observer releases what it shares with the
    /// parent (see [`fork_child`]).
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    fn after_fork_child(&self) {
        self.primary.after_fork_child();
        for (_, s) in self.secondaries() {
            s.after_fork_child();
        }
        for o in self.observers() {
            o.after_fork_child();
        }
    }

    /// Whether the set has any secondary sink.
    #[cfg(test)]
    pub(crate) fn has_secondary(&self) -> bool {
        self.secondary[0].is_some()
    }

    /// `begin` on the primary, then on each secondary, collecting each sink's own
    /// ticket.
    #[inline(never)]
    pub(crate) fn begin(&self, ev: &CrashEvent) -> SetTicket {
        let mut t = SetTicket::NONE;
        t.set(0, self.primary.begin(ev));
        for (i, s) in self.secondaries() {
            t.set(i, s.begin(ev));
        }
        t
    }

    /// The local, expensive step: the primary's `unwind`. Used for an event that
    /// is not (yet) decided fatal, whose frames are written without a decision.
    /// Secondaries have no local evidence to complete.
    ///
    /// Inlined into the front-end's callback: the frame walk keeps the handler's own
    /// frames for an event with no register context, and the sink set must not add
    /// to them (nor to the crash-time stack).
    #[inline(always)]
    pub(crate) fn unwind(&self, ev: &CrashEvent, t: &SetTicket) {
        self.primary.unwind(ev, t.get(0));
    }

    /// The process is dying of this event. The fixed sequence:
    ///
    /// 0. the primary's `fatal_decided`;
    /// 1. an event with a ticket (its header is on disk): the secondaries'
    ///    `commit`, then the primary's `unwind` unless it already ran
    ///    (`unwound`), then the primary's `commit`;
    ///    an event under `Ticket::NONE` (no header of its own yet): the primary's
    ///    `commit` first, which writes the whole report, then the secondaries';
    /// 2. the observers' `on_commit`, after the last sink;
    /// 3. the in-flight flush, once, after the last observer, when `run_flush` is set
    ///    (the caller knows whether it runs: not for a path with no marker, not
    ///    for an event the host may recover from).
    ///
    /// No `Outcome` alters this order.
    /// Inlined into the front-end's callback for the same reason as [`unwind`](Self::unwind).
    #[inline(always)]
    pub(crate) fn fatal(&self, ev: &CrashEvent, t: &SetTicket, unwound: bool, run_flush: bool) {
        self.primary.fatal_decided(t.get(0));
        if t.get(0).is_none() {
            let _ = self.primary.commit(ev, t.get(0));
            self.commit_secondaries(ev, t);
        } else {
            self.commit_secondaries(ev, t);
            if !unwound {
                self.primary.unwind(ev, t.get(0));
            }
            let _ = self.primary.commit(ev, t.get(0));
        }
        self.notify_commit(ev);
        if run_flush {
            (self.flush)();
        }
    }

    #[inline(never)]
    fn commit_secondaries(&self, ev: &CrashEvent, t: &SetTicket) {
        for (i, s) in self.secondaries() {
            let _ = s.commit(ev, t.get(i));
        }
    }

    #[inline(never)]
    fn notify_commit(&self, ev: &CrashEvent) {
        for o in self.observers() {
            o.on_commit(ev);
        }
    }

    /// The fault's flight is over on this path, whatever its outcome (decided
    /// fatal and reported, or recovered): `end` on the primary, then on each
    /// secondary. Takes no ticket, so it runs for an event that had none too.
    /// Called by the front-end after the fatal sequence or the `retract`, never on
    /// the nested-abort, sent-abort or early-exit paths: the count is not
    /// decremented there, or another thread's `begin` would count as the first in
    /// flight and could replace a report that is already complete.
    #[inline(never)]
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn end(&self) {
        self.primary.end();
        for (_, s) in self.secondaries() {
            s.end();
        }
    }

    /// The host recovered: `retract` on the primary, then on each secondary, each
    /// with its own element of the event's ticket, then `on_retract` on the
    /// observers. Nothing is sent. `tid` is the faulting thread of the event
    /// (the `tid` its `CrashEvent` carried), which every sink is given.
    #[inline(never)]
    pub(crate) fn retract(&self, tid: u32, t: &SetTicket) {
        self.primary.retract(tid, t.get(0));
        for (i, s) in self.secondaries() {
            s.retract(tid, t.get(i));
        }
        for o in self.observers() {
            o.on_retract();
        }
    }
}

// ---------------------------------------------------------------------------
// Publication.
// ---------------------------------------------------------------------------

/// The installed set (null = none). Read by the handler with one atomic load, like
/// the marker path; cleared in a fork child.
static PUBLISHED: AtomicPtr<SinkSet> = AtomicPtr::new(core::ptr::null_mut());

/// Replaced sets whose sinks may still be in use, waiting for their count to reach
/// zero. A fixed array of atomics, so nothing here ever blocks (a thread that
/// vanished at `fork` cannot leave a lock held, and a fork child can read it).
const RETIRED_SLOTS: usize = 8;
static RETIRED: [AtomicPtr<SinkSet>; RETIRED_SLOTS] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; RETIRED_SLOTS];
/// Sets a full retired list had to give up while a handler was still in them (or
/// that were still published), kept reachable for [`fork_child`]: a push-only stack
/// linked through [`SinkSet::next_overflow`], so pushing allocates nothing. Their
/// sinks are never released (the documented leak), only told about a fork.
static OVERFLOW: AtomicPtr<SinkSet> = AtomicPtr::new(core::ptr::null_mut());
/// Which slot a full list gives up next (round robin).
static RETIRE_CURSOR: AtomicUsize = AtomicUsize::new(0);

/// How often [`enter`] retries when the published set keeps being replaced under
/// it (a relaunch loop), before it gives up and reports no set.
const ENTER_ATTEMPTS: usize = 8;

/// Make `set` the installed set. The previous one, if any, is retired and, if no
/// handler is using it, released now; otherwise at a later install or stop.
/// Class N.
pub(crate) fn publish(set: &'static SinkSet) {
    replace(set as *const SinkSet as *mut SinkSet);
}

/// Swap the published pointer. The outgoing set goes on the retired list BEFORE it
/// stops being published, so a fork in between still finds it in one of the two
/// (see [`fork_child`]); the list never releases a set that is still published.
///
/// Callers of [`publish`], [`unpublish`] and [`reap`] must be serialized by the
/// caller (the Unix install state lock; on Windows the hooks' install flag): two
/// concurrent replacements could list the same set twice.
fn replace(new: *mut SinkSet) {
    let current = PUBLISHED.load(Ordering::SeqCst);
    retire(current);
    let old = PUBLISHED.swap(new, Ordering::SeqCst);
    debug_assert_eq!(old, current, "publication must be serialized");
    reap();
}

/// Withdraw the installed set (the last guard went away). Class N.
pub(crate) fn unpublish() {
    replace(core::ptr::null_mut());
}

/// Start using the installed set: one load, a count, and a re-read that confirms
/// the set was still the installed one after the count went up (otherwise
/// [`publish`] may already have decided it is idle). The caller calls
/// [`SinkSet::leave`] on the result when done. `None` when nothing is installed.
/// Async-signal-safe.
#[inline(never)]
pub(crate) fn enter() -> Option<&'static SinkSet> {
    for _ in 0..ENTER_ATTEMPTS {
        let p = PUBLISHED.load(Ordering::SeqCst);
        // SAFETY: a published set is leaked and never freed.
        let set = unsafe { p.as_ref() }?;
        set.inflight.fetch_add(1, Ordering::SeqCst);
        if PUBLISHED.load(Ordering::SeqCst) == p {
            return Some(set);
        }
        set.inflight.fetch_sub(1, Ordering::SeqCst);
    }
    None
}

/// [`enter`], or `fallback` (counted the same way) when nothing is installed.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
#[inline(never)]
pub(crate) fn enter_or(fallback: &'static SinkSet) -> &'static SinkSet {
    match enter() {
        Some(set) => set,
        None => {
            fallback.inflight.fetch_add(1, Ordering::SeqCst);
            fallback
        }
    }
}

/// Park a replaced set until it is idle. Class N.
fn retire(p: *mut SinkSet) {
    // SAFETY: sets are never freed.
    match unsafe { p.as_ref() } {
        // Nothing, or a set the overflow stack already keeps for good.
        None => return,
        Some(set) if set.overflowed.load(Ordering::SeqCst) => return,
        Some(_) => {}
    }
    let try_place = || {
        RETIRED.iter().any(|slot| {
            slot.compare_exchange(core::ptr::null_mut(), p, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        })
    };
    if try_place() {
        return;
    }
    reap();
    if try_place() {
        return;
    }
    // Still full: every entry is in use. Give up the entry the cursor reaches. It
    // is released if it is idle, and otherwise kept on the overflow stack, never
    // released (its sinks stay open, which is bounded by the handlers that were
    // still in a set when its slot was reused), but still told about a fork.
    let i = RETIRE_CURSOR.fetch_add(1, Ordering::Relaxed) % RETIRED_SLOTS;
    // Callers are serialized, so the slot can be read, decided on and then
    // overwritten. A pinned set goes on the overflow stack BEFORE it leaves the
    // list, so a fork in between still finds it (on both).
    let evicted = RETIRED[i].load(Ordering::SeqCst);
    // SAFETY: sets are never freed.
    match unsafe { evicted.as_ref() } {
        Some(set) if evicted != p => {
            let keep = set.inflight.load(Ordering::SeqCst) != 0
                || evicted == PUBLISHED.load(Ordering::SeqCst);
            if keep {
                push_overflow(evicted, set);
            }
            RETIRED[i].store(p, Ordering::SeqCst);
            if !keep {
                set.release_owned();
            }
        }
        _ => RETIRED[i].store(p, Ordering::SeqCst),
    }
}

/// Keep `set` reachable for the fork hook without ever releasing it. Class N.
fn push_overflow(p: *mut SinkSet, set: &SinkSet) {
    set.overflowed.store(true, Ordering::SeqCst);
    let mut head = OVERFLOW.load(Ordering::SeqCst);
    loop {
        set.next_overflow.store(head, Ordering::SeqCst);
        match OVERFLOW.compare_exchange(head, p, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return,
            Err(now) => head = now,
        }
    }
}

/// Release every retired set that no handler is using. Class N: runs at install
/// and stop, never in a handler.
pub(crate) fn reap() {
    for slot in &RETIRED {
        let p = slot.load(Ordering::SeqCst);
        // SAFETY: sets are never freed.
        let Some(set) = (unsafe { p.as_ref() }) else {
            continue;
        };
        // A set is on the list just before it is replaced: not yet idle.
        if p == PUBLISHED.load(Ordering::SeqCst) {
            continue;
        }
        if set.inflight.load(Ordering::SeqCst) == 0
            && slot
                .compare_exchange(p, core::ptr::null_mut(), Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            set.release_owned();
        }
    }
}

/// In a `fork()` child, from the `pthread_atfork` hook (atomic operations only):
/// every sink and observer of the installed set, the retired ones and the ones a
/// full retired list gave up while pinned releases
/// what it shares with the parent, then the child forgets all of them. Nothing is
/// freed or dropped (no `Arc` is released), so no descriptor shared with the
/// parent is closed here, and the child's handler records nothing through the
/// inherited sinks. Async-signal-safe. A set caught mid-release (taken off its slot
/// by `reap`, before `release_owned` ends) or not yet published is not reached: it
/// is being torn down or not live yet.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
pub(crate) fn fork_child() {
    let p = PUBLISHED.swap(core::ptr::null_mut(), Ordering::SeqCst);
    // SAFETY: sets are never freed.
    if let Some(set) = unsafe { p.as_ref() } {
        set.after_fork_child();
    }
    for slot in &RETIRED {
        let q = slot.swap(core::ptr::null_mut(), Ordering::SeqCst);
        // SAFETY: sets are never freed.
        if let Some(set) = unsafe { q.as_ref() } {
            set.after_fork_child();
        }
    }
    // The sets a full list gave up while they were pinned: still told.
    let mut next = OVERFLOW.swap(core::ptr::null_mut(), Ordering::SeqCst);
    // SAFETY: sets are never freed, and the stack is push-only.
    while let Some(set) = unsafe { next.as_ref() } {
        set.after_fork_child();
        next = set.next_overflow.load(Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bugsee_native_api::{EventKind, FrameDemand, Origin, Outcome, Ticket};
    use std::sync::Mutex;

    /// The log is shared by every test in the process, so a test takes this lock
    /// for its whole run.
    static SERIAL: Mutex<()> = Mutex::new(());
    static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());

    fn log(s: String) {
        LOG.lock().unwrap().push(s);
    }

    fn take() -> Vec<String> {
        std::mem::take(&mut *LOG.lock().unwrap())
    }

    struct Rec {
        name: &'static str,
        /// The ticket `begin` hands out (0 = `NONE`).
        ticket: u64,
        outcome: Outcome,
    }

    // SAFETY: test sink; allocation is fine off the crash path.
    unsafe impl EvidenceSink for Rec {
        fn begin(&self, _: &CrashEvent) -> Ticket {
            log(format!("{}:begin", self.name));
            Ticket::from_raw(self.ticket)
        }
        fn unwind(&self, _: &CrashEvent, t: Ticket) {
            log(format!("{}:unwind({})", self.name, t.raw()));
        }
        fn commit(&self, _: &CrashEvent, t: Ticket) -> Outcome {
            log(format!("{}:commit({})", self.name, t.raw()));
            self.outcome
        }
        fn fatal_decided(&self, t: Ticket) {
            log(format!("{}:fatal_decided({})", self.name, t.raw()));
        }
        fn end(&self) {
            log(format!("{}:end", self.name));
        }
        fn retract(&self, tid: u32, t: Ticket) {
            log(format!("{}:retract({}@{})", self.name, t.raw(), tid));
        }
    }

    fn leak(name: &'static str, ticket: u64, outcome: Outcome) -> &'static Rec {
        Box::leak(Box::new(Rec {
            name,
            ticket,
            outcome,
        }))
    }

    fn flush() {
        log("flush".into());
    }

    /// The faulting thread a test retracts for: not the event's own `tid`, so a
    /// sink that read it from anywhere else would show.
    const RETRACT_TID: u32 = 7;

    fn event() -> CrashEvent {
        CrashEvent {
            kind: EventKind::Exception,
            origin: Origin::Fault,
            may_recover: false,
            frames: FrameDemand::Full,
            signo: 11,
            code: 0,
            native_code: 0,
            address: 0,
            pc: 0,
            fp: 0,
            sp: 0,
            tid: 1,
            fault_seq: 1,
            time_ms: 0,
            saved: std::ptr::null(),
            ctx: std::ptr::null(),
        }
    }

    fn set(primary_ticket: u64, secondary: Outcome) -> SinkSet {
        let mut s = SinkSet::new(leak("P", primary_ticket, Outcome::Done), flush);
        assert!(s.add_secondary(leak("S", 77, secondary)));
        s
    }

    fn fatal_sequence(primary_ticket: u64, secondary: Outcome) -> Vec<String> {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        take();
        let s = set(primary_ticket, secondary);
        let ev = event();
        let t = s.begin(&ev);
        s.fatal(&ev, &t, false, true);
        take()
    }

    #[test]
    fn ticketed_fatal_event_sends_before_the_local_unwind_and_flushes_last() {
        assert_eq!(
            fatal_sequence(1, Outcome::Done),
            [
                "P:begin",
                "S:begin",
                "P:fatal_decided(1)",
                "S:commit(77)",
                "P:unwind(1)",
                "P:commit(1)",
                "flush",
            ]
        );
    }

    #[test]
    fn a_failing_or_timed_out_secondary_changes_nothing() {
        let done = fatal_sequence(1, Outcome::Done);
        assert_eq!(fatal_sequence(1, Outcome::Failed), done);
        assert_eq!(fatal_sequence(1, Outcome::TimedOut), done);
        // The same holds for an event with no ticket of its own.
        let none = fatal_sequence(0, Outcome::Done);
        assert_eq!(fatal_sequence(0, Outcome::Failed), none);
        assert_eq!(fatal_sequence(0, Outcome::TimedOut), none);
    }

    #[test]
    fn an_event_without_a_ticket_writes_its_whole_report_before_any_send() {
        assert_eq!(
            fatal_sequence(0, Outcome::Done),
            [
                "P:begin",
                "S:begin",
                "P:fatal_decided(0)",
                "P:commit(0)",
                "S:commit(77)",
                "flush",
            ]
        );
    }

    #[test]
    fn an_early_unwind_is_not_repeated_and_the_flush_can_be_left_out() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        take();
        let s = set(1, Outcome::Done);
        let ev = event();
        let t = s.begin(&ev);
        s.unwind(&ev, &t);
        s.fatal(&ev, &t, true, false);
        assert_eq!(
            take(),
            [
                "P:begin",
                "S:begin",
                "P:unwind(1)",
                "P:fatal_decided(1)",
                "S:commit(77)",
                "P:commit(1)",
            ]
        );
    }

    #[test]
    fn retract_gives_each_sink_its_own_ticket_and_sends_nothing() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        take();
        let s = set(1, Outcome::Done);
        assert!(s.has_secondary());
        let ev = event();
        let t = s.begin(&ev);
        s.unwind(&ev, &t);
        s.retract(RETRACT_TID, &t);
        assert_eq!(
            take(),
            [
                "P:begin",
                "S:begin",
                "P:unwind(1)",
                "P:retract(1@7)",
                "S:retract(77@7)",
            ]
        );
    }

    /// A sink that keeps one record per faulting thread, as a monitor-side writer
    /// would: `begin` files `(tid, fault_seq)` and hands back the same ticket value
    /// for every thread, so only the thread id tells the records apart. The set only
    /// forwards the id: this shows what the id is for, and that it arrives.
    struct PerThread {
        records: Mutex<Vec<(u32, u64)>>,
    }

    // SAFETY: test sink; allocation and locks are fine off the crash path.
    unsafe impl EvidenceSink for PerThread {
        fn begin(&self, ev: &CrashEvent) -> Ticket {
            self.records.lock().unwrap().push((ev.tid, ev.fault_seq));
            Ticket::from_raw(5)
        }
        fn retract(&self, tid: u32, t: Ticket) {
            // Matches on the thread and on its own ticket, as the contract asks.
            if t.raw() == 5 {
                self.records.lock().unwrap().retain(|r| r.0 != tid);
            }
        }
    }

    #[test]
    fn retract_hands_every_sink_the_faulting_thread_so_a_per_thread_sink_keeps_the_others() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        take();
        let sink: &'static PerThread = Box::leak(Box::new(PerThread {
            records: Mutex::new(Vec::new()),
        }));
        let s: &'static SinkSet = Box::leak(Box::new(SinkSet::new(sink, flush)));
        // Two threads fault in the same sequence window (the ids are the ones their
        // events carry): the same `fault_seq` and
        // the same ticket value, told apart only by the thread id.
        let handles: Vec<_> = [11u32, 12]
            .into_iter()
            .map(|tid| {
                std::thread::spawn(move || {
                    let ev = CrashEvent {
                        tid,
                        fault_seq: 3,
                        ..event()
                    };
                    (tid, s.begin(&ev))
                })
            })
            .collect();
        let mut tickets: Vec<(u32, SetTicket)> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        tickets.sort_by_key(|(tid, _)| *tid);
        let (_, t11) = &tickets[0];
        let (_, t12) = &tickets[1];
        assert_eq!(t11.get(0), t12.get(0));
        assert_eq!(sink.records.lock().unwrap().len(), 2);

        // A retract that names a thread with no record removes nothing.
        s.retract(99, t11);
        assert_eq!(sink.records.lock().unwrap().len(), 2);
        // Naming the thread removes that thread's record and leaves the other's:
        // the two share the sequence and the ticket value, so only the id tells.
        s.retract(11, t12);
        assert_eq!(*sink.records.lock().unwrap(), [(12, 3)]);
        s.retract(12, t11);
        assert!(sink.records.lock().unwrap().is_empty());
        take();
    }

    #[test]
    fn end_reaches_every_sink_primary_first_and_needs_no_ticket() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        take();
        let s = set(0, Outcome::Done);
        s.end();
        assert_eq!(take(), ["P:end", "S:end"]);
    }

    #[test]
    fn two_secondaries_run_in_order_each_with_its_own_ticket() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        take();
        let mut s = SinkSet::new(leak("P", 1, Outcome::Done), flush);
        assert!(s.add_secondary(leak("A", 10, Outcome::Done)));
        assert!(s.add_secondary(leak("B", 20, Outcome::Failed)));
        let ev = event();
        let t = s.begin(&ev);
        s.fatal(&ev, &t, false, true);
        s.retract(RETRACT_TID, &t);
        assert_eq!(
            take(),
            [
                "P:begin",
                "A:begin",
                "B:begin",
                "P:fatal_decided(1)",
                "A:commit(10)",
                "B:commit(20)",
                "P:unwind(1)",
                "P:commit(1)",
                "flush",
                "P:retract(1@7)",
                "A:retract(10@7)",
                "B:retract(20@7)",
            ]
        );
    }

    #[test]
    fn a_third_secondary_is_refused() {
        let mut s = SinkSet::new(leak("P", 1, Outcome::Done), flush);
        assert!(s.add_secondary(leak("A", 1, Outcome::Done)));
        assert!(s.add_secondary(leak("B", 1, Outcome::Done)));
        assert!(!s.add_secondary(leak("C", 1, Outcome::Done)));
    }

    // ---- Observers, ownership and publication ----

    /// A sink or an observer owned through an `Arc`, which logs when it is dropped
    /// and what an observer is told.
    struct Owner {
        name: &'static str,
    }

    // SAFETY: test sink; allocation is fine off the crash path.
    unsafe impl EvidenceSink for Owner {}

    // SAFETY: test observer.
    unsafe impl CrashObserver for Owner {
        fn on_commit(&self, _: &CrashEvent) {
            log(format!("{}:on_commit", self.name));
        }
        fn on_retract(&self) {
            log(format!("{}:on_retract", self.name));
        }
    }

    impl Drop for Owner {
        fn drop(&mut self) {
            log(format!("drop {}", self.name));
        }
    }

    fn owner(name: &'static str) -> Arc<Owner> {
        Arc::new(Owner { name })
    }

    fn shared_set(name: &'static str) -> &'static SinkSet {
        let mut s = SinkSet::new(leak("P", 1, Outcome::Done), flush);
        let sinks: Vec<SharedSink> = vec![owner(name)];
        assert!(s.add_shared(sinks.iter(), [].iter()));
        Box::leak(Box::new(s))
    }

    /// Withdraw whatever a test left published and release what is idle.
    fn clean() {
        unpublish();
        reap();
    }

    #[test]
    fn observers_follow_the_last_sink_and_precede_the_flush() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        take();
        let mut s = SinkSet::new(leak("P", 1, Outcome::Done), flush);
        let sinks: Vec<SharedSink> = vec![Arc::new(Rec {
            name: "S",
            ticket: 77,
            outcome: Outcome::Done,
        })];
        let observers: Vec<SharedObserver> = vec![owner("O1"), owner("O2")];
        assert!(s.add_shared(sinks.iter(), observers.iter()));
        drop(observers);
        let ev = event();
        let t = s.begin(&ev);
        s.fatal(&ev, &t, false, true);
        s.retract(RETRACT_TID, &t);
        assert_eq!(
            take(),
            [
                "P:begin",
                "S:begin",
                "P:fatal_decided(1)",
                "S:commit(77)",
                "P:unwind(1)",
                "P:commit(1)",
                "O1:on_commit",
                "O2:on_commit",
                "flush",
                "P:retract(1@7)",
                "S:retract(77@7)",
                "O1:on_retract",
                "O2:on_retract",
            ]
        );
        s.release_owned();
        assert_eq!(take(), ["drop O1", "drop O2"]);
    }

    #[test]
    fn a_set_holds_at_most_two_sinks_and_two_observers() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        take();
        let mut s = SinkSet::new(leak("P", 1, Outcome::Done), flush);
        let three: Vec<SharedSink> = vec![owner("A"), owner("B"), owner("C")];
        assert!(!s.add_shared(three.iter(), [].iter()));
        let three_observers: Vec<SharedObserver> = vec![owner("D"), owner("E"), owner("F")];
        assert!(!s.add_shared([].iter(), three_observers.iter()));
        assert!(!s.has_secondary());
        // Refusing took nothing: the caller's `Arc`s are the only owners.
        assert!(take().is_empty());
        drop(three);
        drop(three_observers);
        assert_eq!(take().len(), 6);
    }

    #[test]
    fn a_replaced_set_keeps_its_sinks_until_no_handler_uses_it() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        clean();
        take();
        let (a, b) = (shared_set("A"), shared_set("B"));
        publish(a);
        let entered = enter().expect("published");
        assert!(core::ptr::eq(entered, a));
        publish(b);
        // `a` is no longer published but a handler is still in it.
        assert!(take().is_empty());
        reap();
        assert!(take().is_empty());
        entered.leave();
        // Released at the next install or stop, not by the handler.
        assert!(take().is_empty());
        reap();
        assert_eq!(take(), ["drop A"]);
        // The published one is released when it is withdrawn.
        unpublish();
        assert_eq!(take(), ["drop B"]);
        assert!(enter().is_none());
    }

    #[test]
    fn an_idle_replaced_set_is_released_by_the_publish_that_replaces_it() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        clean();
        take();
        publish(shared_set("A"));
        publish(shared_set("B"));
        assert_eq!(take(), ["drop A"]);
        clean();
        assert_eq!(take(), ["drop B"]);
    }

    #[test]
    fn a_full_retired_list_gives_up_a_pinned_entry() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        clean();
        take();
        // Ten sets, each still in use by a handler when the next replaces it.
        let names = ["S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8", "S9"];
        let mut held = Vec::new();
        for name in names {
            publish(shared_set(name));
            held.push(enter().expect("published"));
        }
        // Nine are retired, the list holds eight: one was given up while pinned (which
        // one depends on where the shared cursor stands), so its sinks are never
        // closed, and nothing else was released.
        assert!(take().is_empty());
        for set in held {
            set.leave();
        }
        clean();
        let dropped = take();
        let mut unique = dropped.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), dropped.len(), "released twice: {dropped:?}");
        assert_eq!(dropped.len(), names.len() - 1, "{dropped:?}");
        assert!(
            dropped
                .iter()
                .all(|d| names.iter().any(|n| *d == format!("drop {n}"))),
            "{dropped:?}"
        );
    }

    /// A sink that counts the fork notifications it gets, and logs when dropped.
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    struct ForkAware {
        name: &'static str,
    }

    // SAFETY: test sink.
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    unsafe impl EvidenceSink for ForkAware {
        fn after_fork_child(&self) {
            log(format!("fork {}", self.name));
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    impl Drop for ForkAware {
        fn drop(&mut self) {
            log(format!("drop {}", self.name));
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[test]
    fn a_fork_child_tells_every_set_including_the_ones_a_full_list_gave_up() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        clean();
        take();
        // Twelve sets, each pinned by a handler when the next replaces it: one is
        // published, eight are on the retired list, three overflowed.
        let names: [&'static str; 12] = [
            "F0", "F1", "F2", "F3", "F4", "F5", "F6", "F7", "F8", "F9", "F10", "F11",
        ];
        let mut held = Vec::new();
        for name in names {
            let mut s = SinkSet::new(leak("P", 1, Outcome::Done), flush);
            let sinks: Vec<SharedSink> = vec![Arc::new(ForkAware { name })];
            assert!(s.add_shared(sinks.iter(), [].iter()));
            publish(Box::leak(Box::new(s)));
            held.push(enter().expect("published"));
        }
        assert!(take().is_empty());
        // What the `pthread_atfork` child hook runs: atomics and the sinks' own
        // `after_fork_child`, and nothing is dropped.
        fork_child();
        let mut told = take();
        told.sort();
        let mut expected: Vec<String> = names.iter().map(|n| format!("fork {n}")).collect();
        expected.sort();
        assert_eq!(told, expected);
        // The child forgot them all: nothing published, nothing left to release, so
        // no `Arc` is ever dropped through the lists.
        assert!(enter().is_none());
        for set in held {
            set.leave();
        }
        clean();
        assert!(take().is_empty());
    }

    #[test]
    fn a_set_released_while_idle_is_never_handed_to_a_later_entry() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        clean();
        take();
        publish(shared_set("A"));
        let first = enter().expect("published");
        first.leave();
        publish(shared_set("B"));
        assert_eq!(take(), ["drop A"]);
        let second = enter().expect("published");
        assert!(!core::ptr::eq(first, second));
        second.leave();
        clean();
        take();
    }

    /// A sink that notices being used after its release: `Drop` clears the magic
    /// number before the memory goes back.
    struct Magic(core::sync::atomic::AtomicU64);

    // SAFETY: test sink.
    unsafe impl EvidenceSink for Magic {
        fn begin(&self, _: &CrashEvent) -> Ticket {
            assert_eq!(self.0.load(Ordering::SeqCst), 0xB0B0, "used after release");
            Ticket::NONE
        }
    }

    impl Drop for Magic {
        fn drop(&mut self) {
            self.0.store(0, Ordering::SeqCst);
        }
    }

    #[test]
    fn a_set_is_never_released_under_a_thread_that_entered_it() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        clean();
        take();
        let make = || {
            let mut s = SinkSet::new(leak("P", 0, Outcome::Done), flush);
            let sinks: Vec<SharedSink> =
                vec![Arc::new(Magic(core::sync::atomic::AtomicU64::new(0xB0B0)))];
            assert!(s.add_shared(sinks.iter(), [].iter()));
            &*Box::leak(Box::new(s))
        };
        publish(make());
        let stop = Arc::new(core::sync::atomic::AtomicBool::new(false));
        // Counts completed entries across the readers, so the publisher can wait
        // until readers are really inside sets before it starts replacing them.
        let seen = Arc::new(core::sync::atomic::AtomicU64::new(0));
        let readers: Vec<_> = (0..3)
            .map(|_| {
                let stop = stop.clone();
                let seen = seen.clone();
                std::thread::spawn(move || {
                    let ev = event();
                    let mut entered = 0u64;
                    while !stop.load(Ordering::Relaxed) {
                        if let Some(set) = enter() {
                            let _ = set.begin(&ev);
                            std::thread::yield_now();
                            let _ = set.begin(&ev);
                            set.leave();
                            entered += 1;
                            seen.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    entered
                })
            })
            .collect();
        // Do not race the thread start-up: under load the readers may not have run
        // at all by the time a fixed number of publishes is done. Wait, with a
        // deadline, until at least one reader has entered a set and left it.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while seen.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < deadline {
            if readers.iter().any(|r| r.is_finished()) {
                break; // a reader died (a sink assertion): surface it at join
            }
            std::thread::yield_now();
        }
        // The publishes must overlap entries: publish the fixed number, then keep
        // going (bounded by the same deadline) until a reader has completed an
        // entry after a replacement began (at most 20k more, paced).
        publish(make());
        let base = seen.load(Ordering::SeqCst);
        for _ in 0..3000 {
            publish(make());
        }
        let mut extra = 0u32;
        while seen.load(Ordering::SeqCst) == base
            && std::time::Instant::now() < deadline
            && !readers.iter().any(|r| r.is_finished())
        {
            // Every set leaks: pace the extra publishes so a starved reader is not
            // outrun, and bound them.
            publish(make());
            extra += 1;
            if extra > 20_000 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
        stop.store(true, Ordering::Relaxed);
        let total: u64 = readers.into_iter().map(|r| r.join().unwrap()).sum();
        assert!(total > 0, "no reader entered a set within the deadline");
        assert!(
            seen.load(Ordering::SeqCst) > base,
            "no entry completed while sets were being replaced"
        );
        clean();
        take();
    }
}
