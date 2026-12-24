//
//  sink.rs
//  bugsee-native-api
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The sink and observer traits a crash front-end drives.

use crate::event::{CrashEvent, Outcome, Ticket};

/// A consumer of crash events that persists or forwards evidence.
///
/// # Safety
///
/// Implementing this trait promises that the methods obey the crash-time rules,
/// because a front-end calls them from a signal handler, an unhandled-exception
/// filter or a CRT hook (class S): no heap allocation, no locks other than
/// atomics and spin latches, and nothing that drops or frees an owned resource, only raw syscalls, bounded
/// stack use, and safe to call from several threads at once.
///
/// [`unwind`](Self::unwind), and a [`commit`](Self::commit) under
/// [`Ticket::NONE`] that writes the whole report (which unwinds), are class S
/// best effort: the unwinder takes the allocator lock, so it can fault or hang,
/// and it always runs inside its own watchdog phase after the header is on disk.
///
/// Every method has a no-op default.
pub unsafe trait EvidenceSink: Send + Sync {
    /// Cheap and first: persist what must survive even if everything after this
    /// faults. Returns a ticket; [`Ticket::NONE`] when this event is not the one
    /// in flight.
    fn begin(&self, _ev: &CrashEvent) -> Ticket {
        Ticket::NONE
    }

    /// Fork child only, async-signal-safe: release the OS resource shared with
    /// the parent (`dup2` `/dev/null` over it, set a forked flag), never close it.
    /// May be called more than once for the same sink, so it must be idempotent.
    fn after_fork_child(&self) {}

    /// The expensive local step: complete the local evidence (frames).
    /// Idempotent per ticket.
    fn unwind(&self, _ev: &CrashEvent, _t: Ticket) {}

    /// The process is dying of this event. Send or finalise. At most once per
    /// event, on the fatal branch only. Under [`Ticket::NONE`] a writer that owns
    /// local evidence writes the whole report (header and frames).
    fn commit(&self, _ev: &CrashEvent, _t: Ticket) -> Outcome {
        Outcome::Done
    }

    /// The event is decided fatal, before anything is sent: bookkeeping only.
    fn fatal_decided(&self, _t: Ticket) {}

    /// The fault's flight is over on this path, whatever its outcome.
    fn end(&self) {}

    /// The host recovered: retract what `begin` and `unwind` wrote, if it is
    /// still ours.
    ///
    /// `tid` is the faulting thread of the event being retracted: exactly the
    /// [`CrashEvent::tid`] that `begin` got for that fault, and that `unwind` and
    /// `commit` would get (a retracted event is never committed). It names the
    /// thread that took the fault, not necessarily the one that calls `retract`:
    /// a front-end may settle a recovered fault from another thread. The id tells
    /// threads apart; the ticket still tells events apart (two events of one
    /// thread, a fault taken inside a host's handler for another, share the id).
    /// A sink that keeps records per thread matches on both and must not remove
    /// another thread's evidence, even when it carries the same fault sequence
    /// number or the same ticket value. A front-end may retract only the last of
    /// several recovered events (the others stay undecided), under that event's
    /// own ticket and thread id.
    fn retract(&self, _tid: u32, _t: Ticket) {}
}

/// Read-only notification of decided events. There is no pre-decision
/// notification. An observer cannot fail and does not own completeness.
///
/// # Safety
///
/// Same crash-time rules as [`EvidenceSink`]: the methods run in a signal
/// handler or a CRT hook, so no allocation, no locks, and nothing that drops or frees an owned resource.
/// An observer never owns or references an OS resource except through an `Arc`
/// the configuration holds.
pub unsafe trait CrashObserver: Send + Sync {
    /// The event was committed (the process is dying of it).
    fn on_commit(&self, _ev: &CrashEvent) {}

    /// The event was retracted (the host recovered).
    fn on_retract(&self) {}

    /// Same contract as [`EvidenceSink::after_fork_child`].
    fn after_fork_child(&self) {}
}
