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

use bugsee_native_api::{CrashEvent, EvidenceSink, SetTicket};

/// The primary sink, up to two secondaries, and the in-flight flush.
pub(crate) struct SinkSet {
    /// Always the in-process writer.
    primary: &'static dyn EvidenceSink,
    secondary: [Option<&'static dyn EvidenceSink>; SetTicket::LEN - 1],
    /// The in-flight flush: deliberately not inside any sink's `commit`, so it
    /// stays last whatever sinks exist.
    flush: fn(),
}

impl SinkSet {
    /// A set with only the primary sink.
    pub(crate) fn new(primary: &'static dyn EvidenceSink, flush: fn()) -> Self {
        Self {
            primary,
            secondary: [None; SetTicket::LEN - 1],
            flush,
        }
    }

    /// Add a secondary sink. Returns `false` (and adds nothing) when both slots
    /// are taken. Class N: called before the set is published.
    pub(crate) fn add_secondary(&mut self, sink: &'static dyn EvidenceSink) -> bool {
        match self.secondary.iter_mut().find(|slot| slot.is_none()) {
            Some(slot) => {
                *slot = Some(sink);
                true
            }
            None => false,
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
        for (i, s) in self.secondary.iter().enumerate() {
            if let Some(s) = s {
                t.set(i + 1, s.begin(ev));
            }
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
    /// 2. the in-flight flush, once, after the last sink, when `run_flush` is set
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
        if run_flush {
            (self.flush)();
        }
    }

    #[inline(never)]
    fn commit_secondaries(&self, ev: &CrashEvent, t: &SetTicket) {
        for (i, s) in self.secondary.iter().enumerate() {
            if let Some(s) = s {
                let _ = s.commit(ev, t.get(i + 1));
            }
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
        for s in self.secondary.iter().flatten() {
            s.end();
        }
    }

    /// The host recovered: `retract` on the primary, then on each secondary, each
    /// with its own element of the event's ticket. Nothing is sent.
    #[inline(never)]
    pub(crate) fn retract(&self, t: &SetTicket) {
        self.primary.retract(t.get(0));
        for (i, s) in self.secondary.iter().enumerate() {
            if let Some(s) = s {
                s.retract(t.get(i + 1));
            }
        }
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
        fn retract(&self, t: Ticket) {
            log(format!("{}:retract({})", self.name, t.raw()));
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
        s.retract(&t);
        assert_eq!(
            take(),
            [
                "P:begin",
                "S:begin",
                "P:unwind(1)",
                "P:retract(1)",
                "S:retract(77)",
            ]
        );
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
        s.retract(&t);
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
                "P:retract(1)",
                "A:retract(10)",
                "B:retract(20)",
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
}
