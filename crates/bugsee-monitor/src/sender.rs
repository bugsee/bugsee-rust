//
//  sender.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The one `unsafe` that is not an operating-system call: the promise that
//! [`MonitorSink`] obeys the crash-time rules of [`EvidenceSink`].
//!
//! The trait is `unsafe` because a front-end calls it from a signal handler. The
//! implementation does nothing itself: it forwards to two inherent methods whose
//! bodies are safe code, in `link.rs`, which carries `forbid(unsafe_code)`.

use bugsee_native_api::{CrashEvent, EvidenceSink, Outcome, Ticket};

use crate::link::MonitorSink;

// SAFETY: the crash-time rules of the trait hold for both forwarded methods.
// `send_fatal` allocates nothing of its own and takes no lock of ours (an atomic claim, a write-once
// slot read, a stack buffer and the socket operations of the `sys` layer: raw system
// calls on Unix; on Windows `send`, `recv` and `WSAPoll`, which are user-mode code of
// the system that takes no lock of ours, and which the crash path relies on being
// usable from an exception filter, the same assumption every in-process handler
// that writes a file makes of `WriteFile`), and drops nothing. `fork_child` replaces each descriptor with
// the null device and never closes one. Concurrent calls are safe: the atomic claim
// admits one sender and everything else is read-only.
unsafe impl EvidenceSink for MonitorSink {
    fn after_fork_child(&self) {
        self.fork_child();
    }

    fn commit(&self, ev: &CrashEvent, _t: Ticket) -> Outcome {
        self.send_fatal(ev)
    }
}
