//
//  event.rs
//  bugsee-native-api
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The normalised crash event a front-end hands to the sinks.
//!
//! # Async-signal-safety
//!
//! Everything here is built and read at crash time, from a signal handler, an
//! unhandled-exception filter or a CRT hook. So every value type in this
//! module is `Copy`, has no `Drop` glue, owns no heap memory and takes no lock; none of
//! its methods allocates. Keep it that way: a field that needs a destructor or a
//! heap allocation does not belong in [`CrashEvent`].

use std::ffi::c_void;

/// What kind of fault a front-end detected.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum EventKind {
    /// A POSIX signal.
    Signal = 0,
    /// A Windows structured exception.
    Exception = 1,
    /// The CRT's `abort()` (Windows).
    CrtAbort = 2,
    /// The CRT's invalid-parameter handler (Windows).
    InvalidParameter = 3,
    /// The CRT's pure-virtual-call handler (Windows).
    PureCall = 4,
    /// A heap-corruption exception (Windows).
    HeapCorruption = 5,
}

/// How the event reached the front-end.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Origin {
    /// A hardware fault of the faulting thread.
    Fault = 0,
    /// A signal sent with `kill`/`raise`, not a fault. On Apple only arm64 proves it
    /// (from the exception state); elsewhere on Apple it is a guess from `si_code`,
    /// which Darwin sets to 0 for an `abort()` or a trap as well.
    SentSignal = 1,
    /// An `abort()` raised from inside a host handler that was already
    /// handling an earlier fault.
    NestedAbort = 2,
    /// Synthesised by a CRT hook: there is no register context to send.
    CrtSynthetic = 3,
}

/// How much of the report the sink must write.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum FrameDemand {
    /// The header and the stack frames.
    Full = 0,
    /// The header only (a sent `SIGABRT` asks for nothing more).
    HeaderOnly = 1,
}

/// An opaque snapshot of the faulting thread's registers, kept across the host's
/// own handler call. Only a front-end that saves registers constructs one; the
/// base contract carries a null pointer to it.
#[repr(C)]
pub struct SavedRegs {
    _opaque: [u8; 0],
    _pin: std::marker::PhantomData<(*mut u8, std::marker::PhantomPinned)>,
}

/// One fault, normalised by a front-end and passed to the sinks.
///
/// Async-signal-safety: built and read at crash time, so it is fixed size,
/// `Copy`, with no `Drop` glue, no heap and no lock. `size_of::<CrashEvent>()` is at most 128 bytes (it holds
/// a pointer to the saved registers, not the registers).
///
/// The raw pointers make the type neither `Send` nor `Sync`: an event is
/// borrowed for the duration of one call on the faulting thread, never stored.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct CrashEvent {
    /// What was detected.
    pub kind: EventKind,
    /// How it reached us.
    pub origin: Origin,
    /// A host may still handle this and carry on.
    pub may_recover: bool,
    /// How much the sink must write.
    pub frames: FrameDemand,
    /// Already the recorded value; sinks never map platform codes.
    pub signo: i32,
    /// `si_code`; 0 on Windows.
    pub code: i32,
    /// Exception code or `NTSTATUS` on Windows. On Unix, the real signal number
    /// when `signo` records it as another one (Apple records a `SIGBUS` as
    /// `SIGSEGV`), and 0 otherwise.
    pub native_code: i32,
    /// The fault address.
    pub address: usize,
    /// Program counter of the interrupted code.
    pub pc: usize,
    /// Frame pointer.
    pub fp: usize,
    /// Stack pointer of the interrupted code.
    pub sp: usize,
    /// The faulting thread.
    pub tid: u32,
    /// Per-process fault sequence number: the identity of the request.
    pub fault_seq: u64,
    /// Milliseconds since the Unix epoch; 0 means the sink stamps it when it writes.
    pub time_ms: i64,
    /// Saved registers, or null.
    pub saved: *const SavedRegs,
    /// `ucontext_t*` or `EXCEPTION_POINTERS*`; valid only during the call that
    /// received this event.
    pub ctx: *const c_void,
}

/// A small fixed-size token a sink returns from `begin` and receives back in
/// `commit`, `unwind` and `retract`. [`Ticket::NONE`] means "this event is not
/// the one the sink has in flight".
///
/// Plain data: no `Drop`, no allocation, safe to hold in a handler's state.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(transparent)]
pub struct Ticket(u64);

impl Ticket {
    /// No ticket.
    pub const NONE: Self = Self(0);

    /// A ticket with this sink-defined value. `0` is [`NONE`](Self::NONE).
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// The sink-defined value.
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Whether this is [`NONE`](Self::NONE).
    pub const fn is_none(self) -> bool {
        self.0 == 0
    }
}

impl Default for Ticket {
    fn default() -> Self {
        Self::NONE
    }
}

/// One [`Ticket`] per sink of a sink set: the primary and two secondaries.
///
/// The set passes each sink its own element. A fixed array, so it can live in a
/// handler's per-thread slot.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(transparent)]
pub struct SetTicket([Ticket; SetTicket::LEN]);

impl SetTicket {
    /// The number of sinks a set holds: the primary, then two secondaries.
    pub const LEN: usize = 3;
    /// No sink has a ticket.
    pub const NONE: Self = Self([Ticket::NONE; Self::LEN]);

    /// The ticket of sink `index` (0 is the primary); [`Ticket::NONE`] out of range.
    pub const fn get(&self, index: usize) -> Ticket {
        if index < Self::LEN {
            self.0[index]
        } else {
            Ticket::NONE
        }
    }

    /// Set the ticket of sink `index`; ignored out of range.
    pub fn set(&mut self, index: usize, ticket: Ticket) {
        if index < Self::LEN {
            self.0[index] = ticket;
        }
    }
}

impl Default for SetTicket {
    fn default() -> Self {
        Self::NONE
    }
}

/// How a sink's `commit` went. Informational: no outcome changes the order in
/// which the remaining steps run.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Outcome {
    /// The sink did its part (and the default for a sink with nothing to do).
    Done = 0,
    /// The sink could not do its part.
    Failed = 1,
    /// The sink gave up waiting.
    TimedOut = 2,
}

/// How much detail an out-of-process dump engine records.
///
/// The in-process backend has no dump engine, so for it all three levels are
/// equal: the level is carried, not interpreted.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
#[repr(u8)]
pub enum DumpLevel {
    /// No dump of any kind.
    Off = 0,
    /// Frames, thread names, exception record and module list; no memory leaves
    /// the machine.
    #[default]
    Minimal = 1,
    /// A small dump with stack memory and all registers, uploaded.
    Stacks = 2,
}
