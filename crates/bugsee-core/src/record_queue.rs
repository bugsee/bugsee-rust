//
//  record_queue.rs
//  bugsee-core
//
//  Copyright © 2027 Bugsee. All rights reserved.
//

//! Recording without allocating, parsing or locking: a preallocated queue of
//! raw bytes in front of the capture worker.
//!
//! [`RecordQueue::record`] copies the caller's bytes into the queue and returns.
//! The capture worker takes them out, decodes them (UTF-8 repaired, JSON
//! parsed, limits applied) and writes them as it writes every other entry. The
//! queue is for hosts that record through a foreign interface; the Rust
//! functions of the facade do not use it.
//!
//! # Layout
//!
//! The queue is `slots` blocks of [`SLOT_BYTES`] and one state word per block. A
//! record takes the next contiguous blocks (circularly), claimed with one
//! compare-and-swap on `tail`, and begins with a [`HEAD_BYTES`] head. Positions
//! count blocks from the start of the process and only grow. A producer
//! publishes by storing `position + 1` in the state word of its first block, so
//! a word left by an earlier lap never looks like a record, and the consumer can
//! step over a record that is claimed and not yet published and still find the
//! ones behind it.
//!
//! # Full, closed
//!
//! A record that does not fit is dropped and counted; nobody ever waits. The top
//! bit of `tail` closes the queue: it is the word the claim swaps, so no claim
//! can succeed after [`close`](RecordQueue::close), and a consumer that drains up
//! to the final `tail` has seen every record that was accepted.

use std::cell::UnsafeCell;
use std::sync::atomic::{fence, AtomicBool, AtomicI64, AtomicPtr, AtomicU64, Ordering};
use std::thread::Thread;
use std::time::{Duration, Instant};

use serde_json::{Map, Value};

use crate::model::entry::{
    Breadcrumb, CaptureEntry, EventEntry, LogEntry, NetworkCustom, NetworkEntry, TraceEntry,
};
use crate::model::enums::{BreadcrumbLevel, LogLevel, LogSource, NetworkStage};
use crate::model::perf::Transaction;
use crate::util::epoch_ms;

/// Bytes in one block of the queue.
const SLOT_BYTES: usize = 128;
/// Blocks in a queue of the default size (1 MiB).
const DEFAULT_SLOTS: usize = 8192;
/// Bytes of head before a record's fields.
const HEAD_BYTES: usize = 32;
/// The largest record, fields together, in bytes. A longer one is not recorded.
pub const MAX_RECORD_BYTES: usize = 256 * 1024;
/// The largest network body kept. A longer one is not copied at all; the entry
/// says why it has none.
pub const MAX_BODY_BYTES: usize = 20 * 1024;

/// How far a host's JSON may nest.
const MAX_JSON_DEPTH: usize = 100;

/// In `tail`: no further claim succeeds.
const CLOSED: u64 = 1 << 63;
/// In a state word: consumed out of order, and `head` has not passed it yet.
const TAKEN: u64 = 1 << 63;
/// The length of a field that is absent.
const ABSENT: u32 = u32::MAX;
/// The number of fields in a record's head.
const FIELDS: usize = 4;

const KIND_LOG: u8 = 1;
const KIND_EVENT: u8 = 2;
const KIND_TRACE: u8 = 3;
const KIND_BREADCRUMB: u8 = 4;
const KIND_NETWORK: u8 = 5;
const KIND_TRANSACTION: u8 = 6;

const FLAG_BODY_TOO_LARGE: u8 = 1;
const FLAG_JSON: u8 = 2;

/// What to record. Every slice is borrowed and copied once; nothing is read as
/// text or JSON before the capture worker has it.
#[derive(Debug, Clone, Copy)]
pub enum RecordData<'a> {
    /// A log line.
    Log {
        level: LogLevel,
        source: LogSource,
        tag: Option<&'a [u8]>,
        message: &'a [u8],
    },
    /// A developer event; `params` is a JSON object.
    Event {
        name: &'a [u8],
        params: Option<&'a [u8]>,
    },
    /// The current value of a named quantity: text, or one JSON value.
    Trace {
        name: &'a [u8],
        value: &'a [u8],
        json: bool,
    },
    /// A breadcrumb; `data` is a JSON object.
    Breadcrumb {
        level: BreadcrumbLevel,
        message: Option<&'a [u8]>,
        category: Option<&'a [u8]>,
        crumb_type: Option<&'a [u8]>,
        data: Option<&'a [u8]>,
    },
    /// One stage of a network exchange: a JSON object, and the body bytes.
    Network {
        event: &'a [u8],
        body: Option<&'a [u8]>,
    },
    /// A finished performance transaction with its spans, as the JSON of
    /// [`Transaction`].
    Transaction { json: &'a [u8] },
}

/// One call to [`RecordQueue::record`].
#[derive(Debug, Clone, Copy)]
pub struct Record<'a> {
    pub data: RecordData<'a>,
    /// When it happened, epoch milliseconds; `0` (or less): now.
    pub timestamp_ms: i64,
}

impl<'a> Record<'a> {
    /// `data`, happening now.
    pub fn now(data: RecordData<'a>) -> Self {
        Record {
            data,
            timestamp_ms: 0,
        }
    }
}

/// What became of a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordOutcome {
    /// Copied into the queue.
    Queued,
    /// The queue is full: dropped and counted.
    Full,
    /// Longer than [`MAX_RECORD_BYTES`]: dropped and counted.
    TooLarge,
    /// Capture is paused: not recorded.
    Paused,
    /// No recorder is taking records: not recorded.
    Closed,
}

/// Records lost, since the queue was made.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecordStats {
    /// Dropped because the queue was full.
    pub dropped_full: u64,
    /// Dropped because they were too large.
    pub dropped_too_large: u64,
    /// Parts the worker could not read as what they claimed to be (parameters
    /// that are not a JSON object, a network event without an `id`, ...): the
    /// part, or the whole record, was dropped or kept as text.
    pub malformed: u64,
}

/// A word on a cache line of its own.
#[derive(Default)]
#[repr(align(128))]
struct Line<T>(T);

/// The queue. Allocate it once and hand it to
/// [`RecorderConfig::record_queue`](crate::RecorderConfig::record_queue); the
/// same queue serves one recorder after another.
pub struct RecordQueue {
    tail: Line<AtomicU64>,
    head: Line<AtomicU64>,
    /// The consumer is parked, or about to be.
    sleeping: Line<AtomicBool>,
    /// The consumer thread to unpark. Each one set is leaked: a producer may be
    /// using it at any later time.
    waker: AtomicPtr<Thread>,
    /// Which attachment may consume.
    owner: AtomicU64,
    /// Records claimed before this position belong to an earlier recorder.
    start: AtomicU64,
    /// The capture window, which a host's time must fall in.
    window_ms: AtomicI64,
    /// Held by whoever is consuming.
    consuming: AtomicBool,
    states: Box<[AtomicU64]>,
    data: Box<[UnsafeCell<u8>]>,
    dropped_full: AtomicU64,
    dropped_too_large: AtomicU64,
    malformed: AtomicU64,
}

// SAFETY: `data` is the only part that is not already thread-safe. A block is
// written only by the producer whose claim covers it, between the claim and the
// publication, and read only by a consumer after it has seen the publication
// (Release/Acquire on the state word). It is claimed again only after `head` has
// passed it (Release/Acquire on `head`).
unsafe impl Send for RecordQueue {}
unsafe impl Sync for RecordQueue {}

impl Default for RecordQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// Releases the consumer flag, on a panic too.
struct Consuming<'a>(&'a AtomicBool);

impl Drop for Consuming<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// What [`RecordQueue::step`] found.
enum Step {
    /// A record, copied out.
    Record,
    /// A record still being copied, and patience left to wait for it.
    Wait,
    /// Nothing more to take.
    Done,
}

/// A record copied out of the queue.
pub(crate) struct Taken<'a> {
    kind: u8,
    level: u8,
    flags: u8,
    source: u8,
    timestamp_ms: i64,
    fields: [Option<&'a [u8]>; FIELDS],
}

impl RecordQueue {
    /// A queue of the default size, about 1.1 MiB in all.
    pub fn new() -> Self {
        Self::with_slots(DEFAULT_SLOTS)
    }

    /// A queue of `slots` blocks of 128 bytes (at least 4).
    #[doc(hidden)]
    pub fn with_slots(slots: usize) -> Self {
        let slots = slots.max(4);
        RecordQueue {
            tail: Line(AtomicU64::new(CLOSED)),
            head: Line::default(),
            sleeping: Line::default(),
            waker: AtomicPtr::new(std::ptr::null_mut()),
            owner: AtomicU64::new(0),
            start: AtomicU64::new(0),
            window_ms: AtomicI64::new(i64::MAX),
            consuming: AtomicBool::new(false),
            states: (0..slots).map(|_| AtomicU64::new(0)).collect(),
            data: (0..slots * SLOT_BYTES)
                .map(|_| UnsafeCell::new(0))
                .collect(),
            dropped_full: AtomicU64::new(0),
            dropped_too_large: AtomicU64::new(0),
            malformed: AtomicU64::new(0),
        }
    }

    /// Records lost so far.
    pub fn stats(&self) -> RecordStats {
        RecordStats {
            dropped_full: self.dropped_full.load(Ordering::Relaxed),
            dropped_too_large: self.dropped_too_large.load(Ordering::Relaxed),
            malformed: self.malformed.load(Ordering::Relaxed),
        }
    }

    /// Whether a record made now would be taken: a recorder is attached.
    pub fn is_open(&self) -> bool {
        self.tail.0.load(Ordering::Relaxed) & CLOSED == 0
    }

    /// Copy `record` into the queue. Allocates nothing, takes no lock, reads
    /// nothing of the bytes it copies, and never waits for another thread. Not
    /// for a signal handler.
    ///
    /// In a fork child, call it only once the recorder has been revived there
    /// (the facade sees to that).
    pub fn record(&self, record: &Record<'_>) -> RecordOutcome {
        if !self.is_open() {
            return RecordOutcome::Closed;
        }
        let mut flags = 0;
        let (mut level, mut source) = (0, 0);
        let (kind, fields): (u8, [Option<&[u8]>; FIELDS]) = match record.data {
            RecordData::Log {
                level: l,
                source: s,
                tag,
                message,
            } => {
                (level, source) = (l as u8, s as u8);
                (KIND_LOG, [Some(message), tag, None, None])
            }
            RecordData::Event { name, params } => (KIND_EVENT, [Some(name), params, None, None]),
            RecordData::Trace { name, value, json } => {
                if json {
                    flags |= FLAG_JSON;
                }
                (KIND_TRACE, [Some(name), Some(value), None, None])
            }
            RecordData::Breadcrumb {
                level: l,
                message,
                category,
                crumb_type,
                data,
            } => {
                level = l as u8;
                (KIND_BREADCRUMB, [message, category, crumb_type, data])
            }
            RecordData::Network { event, mut body } => {
                if body.is_some_and(|b| b.len() > MAX_BODY_BYTES) {
                    flags |= FLAG_BODY_TOO_LARGE;
                    body = None;
                }
                (KIND_NETWORK, [Some(event), body, None, None])
            }
            RecordData::Transaction { json } => (KIND_TRANSACTION, [Some(json), None, None, None]),
        };
        let payload = fields
            .iter()
            .flatten()
            .fold(0usize, |n, f| n.saturating_add(f.len()));
        let blocks = blocks_for(payload.min(MAX_RECORD_BYTES));
        // A small queue takes no record that would leave it nearly full.
        if payload > MAX_RECORD_BYTES || blocks > self.states.len().div_ceil(2) {
            self.dropped_too_large.fetch_add(1, Ordering::Relaxed);
            return RecordOutcome::TooLarge;
        }
        // A host's time that the window cannot hold is replaced here, by the
        // time of the call. The window is evicted by its newest timestamp, so
        // nothing ahead of this clock is kept; and a report made right after
        // the call must have the record.
        let now = epoch_ms();
        let clock = Clock {
            now,
            window_ms: self.window_ms.load(Ordering::Relaxed),
        };
        let timestamp_ms = if record.timestamp_ms > 0 && clock.holds(record.timestamp_ms) {
            record.timestamp_ms
        } else {
            now
        };

        let mut head_bytes = [0u8; HEAD_BYTES];
        head_bytes[0..4].copy_from_slice(&(payload as u32).to_le_bytes());
        head_bytes[4..8].copy_from_slice(&[kind, level, flags, source]);
        head_bytes[8..16].copy_from_slice(&timestamp_ms.to_le_bytes());
        for (i, field) in fields.iter().enumerate() {
            let len = field.map_or(ABSENT, |f| f.len() as u32);
            head_bytes[16 + 4 * i..20 + 4 * i].copy_from_slice(&len.to_le_bytes());
        }

        let position = match self.claim(blocks as u64) {
            Ok(position) => position,
            Err(outcome) => return outcome,
        };
        let slot = self.slot(position);
        let mut at = slot * SLOT_BYTES;
        at = self.write(at, &head_bytes);
        for field in fields.iter().flatten() {
            at = self.write(at, field);
        }
        self.states[slot].store(position + 1, Ordering::Release);
        self.wake();
        RecordOutcome::Queued
    }

    fn claim(&self, blocks: u64) -> Result<u64, RecordOutcome> {
        loop {
            // `head` first: it never passes the `tail` read after it.
            let head = self.head.0.load(Ordering::Acquire);
            let tail = self.tail.0.load(Ordering::Acquire);
            if tail & CLOSED != 0 {
                return Err(RecordOutcome::Closed);
            }
            if tail - head + blocks > self.states.len() as u64 {
                // The consumer may have gone round since `head` was read.
                if self.head.0.load(Ordering::Acquire) != head {
                    continue;
                }
                self.dropped_full.fetch_add(1, Ordering::Relaxed);
                return Err(RecordOutcome::Full);
            }
            if self
                .tail
                .0
                .compare_exchange_weak(tail, tail + blocks, Ordering::SeqCst, Ordering::Relaxed)
                .is_ok()
            {
                return Ok(tail);
            }
        }
    }

    fn slot(&self, position: u64) -> usize {
        (position % self.states.len() as u64) as usize
    }

    /// Copy `bytes` to byte offset `at`, wrapping; returns the offset after it.
    fn write(&self, at: usize, bytes: &[u8]) -> usize {
        let len = self.data.len();
        let at = at % len;
        let first = bytes.len().min(len - at);
        let base = UnsafeCell::raw_get(self.data.as_ptr());
        // SAFETY: both ranges are inside `data` (`bytes` is no longer than a
        // claim, which is no longer than the queue), and this producer's claim
        // covers them, so nobody else touches them now.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), base.add(at), first);
            std::ptr::copy_nonoverlapping(bytes.as_ptr().add(first), base, bytes.len() - first);
        }
        at + bytes.len()
    }

    /// Append `len` bytes from byte offset `at` to `out`, wrapping.
    fn read(&self, at: usize, len: usize, out: &mut Vec<u8>) {
        let size = self.data.len();
        let at = at % size;
        let first = len.min(size - at);
        let base = UnsafeCell::raw_get(self.data.as_ptr());
        // SAFETY: inside `data` (callers bound `len` by the queue's size), and
        // published, so no producer writes it until `head` has passed it.
        unsafe {
            out.extend_from_slice(std::slice::from_raw_parts(base.add(at), first));
            out.extend_from_slice(std::slice::from_raw_parts(base, len - first));
        }
    }

    /// Unpark the consumer if it sleeps. Call after publishing what it is to see.
    pub(crate) fn wake(&self) {
        fence(Ordering::SeqCst);
        if self.sleeping.0.load(Ordering::Relaxed) && self.sleeping.0.swap(false, Ordering::SeqCst)
        {
            let waker = self.waker.load(Ordering::Acquire);
            // SAFETY: a waker, once set, is never freed.
            if let Some(thread) = unsafe { waker.as_ref() } {
                thread.unpark();
            }
        }
    }

    /// Make the calling thread the one [`wake`](Self::wake) unparks.
    pub(crate) fn set_waker(&self) {
        let thread = Box::into_raw(Box::new(std::thread::current()));
        self.waker.store(thread, Ordering::Release);
    }

    /// Announce that the consumer is about to park. It must look for work once
    /// more before it does.
    pub(crate) fn prepare_sleep(&self) {
        self.sleeping.0.store(true, Ordering::SeqCst);
        fence(Ordering::SeqCst);
    }

    pub(crate) fn awake(&self) {
        self.sleeping.0.store(false, Ordering::SeqCst);
    }

    /// Whether `owner` is the consumer.
    pub(crate) fn consumes(&self, owner: u64) -> bool {
        self.owner.load(Ordering::SeqCst) == owner
    }

    /// Open the queue for a new consumer; the number it consumes with. What an
    /// earlier one left behind is discarded as it is reached.
    pub(crate) fn attach(&self) -> u64 {
        let owner = self.owner.fetch_add(1, Ordering::SeqCst) + 1;
        let tail = self.tail.0.load(Ordering::SeqCst) & !CLOSED;
        self.start.store(tail, Ordering::SeqCst);
        self.tail.0.fetch_and(!CLOSED, Ordering::SeqCst);
        owner
    }

    /// The capture window of the recorder attaching.
    pub(crate) fn set_window(&self, window_ms: i64) {
        self.window_ms.store(window_ms, Ordering::Relaxed);
    }

    /// Accept nothing more, if `owner` is still the consumer.
    pub(crate) fn close(&self, owner: u64) {
        if self.owner.load(Ordering::SeqCst) == owner {
            self.tail.0.fetch_or(CLOSED, Ordering::SeqCst);
        }
    }

    /// In a fork child, with no producer or consumer left: forget the parent's
    /// records and close until a new consumer attaches. For the recorder and
    /// the facade.
    ///
    /// # Safety
    ///
    /// No other thread may be using the queue, as in a fork child before
    /// anything has recorded there: a producer's blocks are handed out again.
    #[doc(hidden)]
    pub unsafe fn reset_after_fork(&self) {
        // `fork` does not copy the parent's memory at one instant: the child can
        // find blocks published at positions past the `tail` it finds, which
        // its own records would then reach and take for theirs. So it starts a
        // lap past everything it can see.
        let seen = self
            .states
            .iter()
            .map(|s| s.load(Ordering::SeqCst) & !TAKEN)
            .fold(self.tail.0.load(Ordering::SeqCst) & !CLOSED, u64::max);
        let tail = seen + self.states.len() as u64;
        self.tail.0.store(tail | CLOSED, Ordering::SeqCst);
        self.head.0.store(tail, Ordering::SeqCst);
        self.owner.fetch_add(1, Ordering::SeqCst);
        self.consuming.store(false, Ordering::SeqCst);
        self.sleeping.0.store(false, Ordering::SeqCst);
        // The parent's consumer thread: unparking it here would reach into
        // state the fork did not carry over.
        self.waker.store(std::ptr::null_mut(), Ordering::SeqCst);
        // The parent's losses are the parent's.
        self.dropped_full.store(0, Ordering::SeqCst);
        self.dropped_too_large.store(0, Ordering::SeqCst);
        self.malformed.store(0, Ordering::SeqCst);
    }

    /// Whether the oldest record can be taken by `owner`.
    pub(crate) fn ready(&self, owner: u64) -> bool {
        if self.owner.load(Ordering::SeqCst) != owner {
            return false;
        }
        let head = self.head.0.load(Ordering::SeqCst);
        let state = self.states[self.slot(head)].load(Ordering::SeqCst);
        state & !TAKEN == head + 1
    }

    /// A queue to use in this one's place, when this one is closed and still
    /// holds claims: a producer that never finished its record (its thread was
    /// killed, or left it from a signal handler) or a consumer stuck in a host
    /// callback. Neither can be taken over, so the next recorder gets a queue of
    /// its own, carrying the counts. The old one must stay allocated: both may
    /// still come back to it.
    #[doc(hidden)]
    pub fn successor(&self) -> Option<RecordQueue> {
        // A consumer killed between releasing a record and letting go of the
        // queue leaves it empty and held.
        let empty = self.head.0.load(Ordering::SeqCst) == self.claimed()
            && !self.consuming.load(Ordering::SeqCst);
        if self.is_open() || empty {
            return None;
        }
        let next = RecordQueue::with_slots(self.states.len());
        let stats = self.stats();
        next.dropped_full
            .store(stats.dropped_full, Ordering::Relaxed);
        next.dropped_too_large
            .store(stats.dropped_too_large, Ordering::Relaxed);
        next.malformed.store(stats.malformed, Ordering::Relaxed);
        next.set_window(self.window_ms.load(Ordering::Relaxed));
        Some(next)
    }

    /// Unpark the consumer whether or not it says it sleeps. For what is not
    /// sent often and must not wait: a producer stopped between taking the
    /// announcement and unparking would otherwise delay it.
    pub(crate) fn unpark(&self) {
        let waker = self.waker.load(Ordering::Acquire);
        // SAFETY: a waker, once set, is never freed.
        if let Some(thread) = unsafe { waker.as_ref() } {
            thread.unpark();
        }
    }

    /// Claim the blocks of an empty record and never publish it, as a thread
    /// killed in the middle of recording does.
    #[cfg(test)]
    pub(crate) fn abandon_claim(&self) {
        let _ = self.claim(1);
    }

    /// The position after the last claim.
    fn claimed(&self) -> u64 {
        self.tail.0.load(Ordering::SeqCst) & !CLOSED
    }

    /// Copy out the record at `position` into `scratch`; the blocks it takes.
    fn load(&self, position: u64, scratch: &mut Vec<u8>) -> u64 {
        scratch.clear();
        let at = self.slot(position) * SLOT_BYTES;
        self.read(at, HEAD_BYTES, scratch);
        let payload = u32_at(scratch, 0) as usize;
        let payload = payload
            .min(MAX_RECORD_BYTES)
            .min(self.data.len() - HEAD_BYTES);
        self.read(at + HEAD_BYTES, payload, scratch);
        blocks_for(payload) as u64
    }

    /// The blocks of the record at `position`, from its head alone.
    fn blocks_at(&self, position: u64) -> u64 {
        let mut head = Vec::with_capacity(4);
        self.read(self.slot(position) * SLOT_BYTES, 4, &mut head);
        blocks_for((u32_at(&head, 0) as usize).min(MAX_RECORD_BYTES)) as u64
    }

    /// Give every record claimed so far to `f`, in claim order, as far as they
    /// are published. With `patience`, wait that long for a record that is
    /// claimed and not yet published, then take the published ones behind it
    /// too. `false` when somebody else is consuming or `owner` no longer may.
    ///
    /// The queue is held only while one record is copied out, never while `f`
    /// runs: a consumer that never returns from `f` (a host callback, a dead
    /// disk) does not keep a later one out.
    pub(crate) fn drain(
        &self,
        owner: u64,
        patience: Option<Duration>,
        mut f: impl FnMut(Taken<'_>),
    ) -> bool {
        let end = self.claimed();
        let mut scratch = Vec::new();
        let mut deadline = None;
        let mut held_until = None;
        // Where the search behind a record still being copied has got to.
        let mut behind = 0;
        loop {
            let step = {
                // Looked at first, so that a retired consumer does not get in
                // the way of the one that took over.
                if self.owner.load(Ordering::SeqCst) != owner {
                    return false;
                }
                if self.consuming.swap(true, Ordering::Acquire) {
                    // Which it still can, for an instant; waited out as a
                    // record being copied is.
                    let until = *held_until
                        .get_or_insert_with(|| Instant::now() + patience.unwrap_or_default());
                    if Instant::now() < until {
                        std::thread::yield_now();
                        continue;
                    }
                    return false;
                }
                held_until = None;
                let _consuming = Consuming(&self.consuming);
                if self.owner.load(Ordering::SeqCst) != owner {
                    return false;
                }
                self.step(end, patience, &mut deadline, &mut behind, &mut scratch)
            };
            match step {
                Step::Record => f(parse(&scratch)),
                Step::Wait => std::thread::yield_now(),
                Step::Done => return true,
            }
        }
    }

    /// Copy the next record before `end` into `scratch`, consuming it. Only
    /// for the holder of `consuming`.
    fn step(
        &self,
        end: u64,
        patience: Option<Duration>,
        deadline: &mut Option<Instant>,
        behind: &mut u64,
        scratch: &mut Vec<u8>,
    ) -> Step {
        let start = self.start.load(Ordering::SeqCst);
        let mut head = self.head.0.load(Ordering::SeqCst);
        // In order, releasing each block as soon as its record is copied out.
        while head < end {
            let state = self.states[self.slot(head)].load(Ordering::Acquire);
            if state == head + 1 {
                let blocks = self.load(head, scratch);
                self.head.0.store(head + blocks, Ordering::Release);
                if head >= start {
                    return Step::Record;
                }
                head += blocks;
            } else if state == (head + 1) | TAKEN {
                head += self.blocks_at(head);
                self.head.0.store(head, Ordering::Release);
            } else {
                break;
            }
        }
        let Some(patience) = patience.filter(|_| head < end) else {
            return Step::Done;
        };
        if Instant::now() < *deadline.get_or_insert_with(|| Instant::now() + patience) {
            return Step::Wait;
        }
        // Behind a producer that is still copying: taken where they are.
        let mut position = head.max(*behind);
        while position < end {
            let slot = self.slot(position);
            let state = self.states[slot].load(Ordering::Acquire);
            if state == position + 1 {
                let blocks = self.load(position, scratch);
                self.states[slot].store((position + 1) | TAKEN, Ordering::Release);
                *behind = position + blocks;
                if position >= start {
                    return Step::Record;
                }
                position += blocks;
            } else if state == (position + 1) | TAKEN {
                position += self.blocks_at(position);
            } else {
                position += 1;
            }
        }
        Step::Done
    }

    /// Give every published record to `f` and consume none. For a consumer that
    /// can no longer run (it faulted or its thread is gone) and so cannot
    /// release what is being read. Should it run on after all (a host handler
    /// that survives the fault), a record released during the copy is left out.
    pub(crate) fn peek(&self, owner: u64, mut f: impl FnMut(Taken<'_>)) {
        if self.owner.load(Ordering::SeqCst) != owner {
            return;
        }
        let start = self.start.load(Ordering::SeqCst);
        let end = self.claimed();
        let mut scratch = Vec::new();
        let mut position = self.head.0.load(Ordering::SeqCst).max(start);
        while position < end {
            if self.states[self.slot(position)].load(Ordering::Acquire) == position + 1 {
                let blocks = self.load(position, &mut scratch);
                fence(Ordering::Acquire);
                if self.head.0.load(Ordering::Acquire) <= position {
                    f(parse(&scratch));
                }
                position += blocks;
            } else {
                position += 1;
            }
        }
    }

    fn malformed(&self) {
        self.malformed.fetch_add(1, Ordering::Relaxed);
    }

    /// The capture entry a record stands for; `None` when it is not one. A
    /// time inside its JSON is held to the record's: one later than that, or
    /// older than the capture window (`window_ms` long) before it, is replaced.
    pub(crate) fn decode(&self, record: &Taken<'_>, window_ms: i64) -> Option<CaptureEntry> {
        let timestamp = record.timestamp_ms;
        let clock = Clock {
            now: timestamp,
            window_ms,
        };
        let [a, b, c, d] = record.fields;
        let entry = match record.kind {
            KIND_LOG => CaptureEntry::Log(LogEntry {
                timestamp,
                level: log_level(record.level),
                source: log_source(record.source),
                tag: b.map(text),
                message: a.map(text),
                custom: Map::new(),
            }),
            KIND_EVENT => CaptureEntry::UserEvent(EventEntry {
                timestamp,
                name: a.map(text),
                params: self.object(b).unwrap_or_default(),
                custom: Map::new(),
            }),
            KIND_TRACE => {
                let bytes = b.unwrap_or_default();
                let value = if record.flags & FLAG_JSON != 0 {
                    parse_json(bytes).unwrap_or_else(|| {
                        self.malformed();
                        Value::from(text(bytes))
                    })
                } else {
                    Value::from(text(bytes))
                };
                CaptureEntry::UserTrace(TraceEntry {
                    timestamp,
                    display_id: None,
                    name: a.map(text),
                    value,
                    custom: Map::new(),
                })
            }
            KIND_BREADCRUMB => CaptureEntry::Breadcrumb(Breadcrumb {
                timestamp,
                crumb_type: c.map(text),
                category: b.map(text),
                level: breadcrumb_level(record.level),
                message: a.map(text),
                data: self.object(d),
            }),
            KIND_NETWORK => {
                let too_large = record.flags & FLAG_BODY_TOO_LARGE != 0;
                let entry = network(a.unwrap_or_default(), b, too_large, timestamp, clock);
                match entry {
                    Some(entry) => CaptureEntry::Network(Box::new(entry)),
                    None => {
                        self.malformed();
                        return None;
                    }
                }
            }
            KIND_TRANSACTION => match parse_json::<Transaction>(a.unwrap_or_default()) {
                Some(mut transaction) => {
                    if !clock.holds(transaction.timestamp) {
                        transaction.timestamp = timestamp;
                    }
                    CaptureEntry::Performance(Box::new(transaction))
                }
                None => {
                    self.malformed();
                    return None;
                }
            },
            _ => return None,
        };
        Some(entry)
    }

    /// `bytes` as a JSON object; `None` (counted) when it is something else.
    fn object(&self, bytes: Option<&[u8]>) -> Option<Map<String, Value>> {
        let bytes = bytes.filter(|b| !b.is_empty())?;
        match parse_json(bytes) {
            Some(Value::Object(map)) => Some(map),
            _ => {
                self.malformed();
                None
            }
        }
    }
}

/// `bytes` as JSON. What a host makes of a string cut in the middle of a
/// character, or of bytes in another encoding, is repaired rather than costing
/// the whole value.
fn parse_json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    if too_deep(bytes) {
        return None;
    }
    serde_json::from_slice(bytes)
        .ok()
        .or_else(|| serde_json::from_str(&repaired(bytes)).ok())
}

/// Whether `bytes` nests further than [`MAX_JSON_DEPTH`]. The entry and the
/// report put levels of their own around a host's value, and what they make
/// must still be readable.
fn too_deep(bytes: &[u8]) -> bool {
    let (mut depth, mut quoted, mut escaped) = (0usize, false, false);
    for &byte in bytes {
        if quoted {
            quoted = escaped || byte != b'"';
            escaped = !escaped && byte == b'\\';
        } else if byte == b'"' {
            quoted = true;
        } else if matches!(byte, b'{' | b'[') {
            depth += 1;
            if depth > MAX_JSON_DEPTH {
                return true;
            }
        } else if matches!(byte, b'}' | b']') {
            depth = depth.saturating_sub(1);
        }
    }
    false
}

/// `bytes` as UTF-8, with `\u` escapes of unpaired surrogates replaced.
fn repaired(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let code = |at: usize| {
        let hex = text.get(at..at + 6)?.strip_prefix("\\u")?;
        u16::from_str_radix(hex, 16).ok()
    };
    let mut out = String::with_capacity(text.len());
    let (mut copied, mut at) = (0, 0);
    while let Some(found) = text[at..].find('\\') {
        at += found;
        match code(at) {
            Some(0xD800..=0xDBFF) if matches!(code(at + 6), Some(0xDC00..=0xDFFF)) => at += 12,
            Some(0xD800..=0xDFFF) => {
                out.push_str(&text[copied..at]);
                out.push_str("\\ufffd");
                at += 6;
                copied = at;
            }
            // Any other escape: its two characters, so that an escaped
            // backslash does not start another.
            _ => {
                at += 1;
                at += text[at..].chars().next().map_or(0, char::len_utf8);
            }
        }
    }
    out.push_str(&text[copied..]);
    out
}

fn blocks_for(payload: usize) -> usize {
    (HEAD_BYTES + payload).div_ceil(SLOT_BYTES)
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    let mut word = [0; 4];
    word.copy_from_slice(&bytes[at..at + 4]);
    u32::from_le_bytes(word)
}

/// The record in `bytes`, its head first.
fn parse(bytes: &[u8]) -> Taken<'_> {
    let mut rest = &bytes[HEAD_BYTES..];
    let mut fields: [Option<&[u8]>; FIELDS] = [None; FIELDS];
    for (i, field) in fields.iter_mut().enumerate() {
        let len = u32_at(bytes, 16 + 4 * i);
        if len != ABSENT {
            let (this, after) = rest.split_at((len as usize).min(rest.len()));
            *field = Some(this);
            rest = after;
        }
    }
    let mut timestamp = [0; 8];
    timestamp.copy_from_slice(&bytes[8..16]);
    Taken {
        kind: bytes[4],
        level: bytes[5],
        flags: bytes[6],
        source: bytes[7],
        timestamp_ms: i64::from_le_bytes(timestamp),
        fields,
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn log_level(level: u8) -> LogLevel {
    match level {
        1 => LogLevel::Error,
        2 => LogLevel::Warning,
        4 => LogLevel::Debug,
        5 => LogLevel::Verbose,
        _ => LogLevel::Info,
    }
}

fn log_source(source: u8) -> LogSource {
    match source {
        1 => LogSource::StdOut,
        2 => LogSource::StdErr,
        3 => LogSource::PlatformLog,
        4 => LogSource::Bugsee,
        5 => LogSource::WebView,
        98 => LogSource::Custom,
        99 => LogSource::Internal,
        _ => LogSource::Unknown,
    }
}

fn breadcrumb_level(level: u8) -> BreadcrumbLevel {
    match level {
        0 => BreadcrumbLevel::Debug,
        2 => BreadcrumbLevel::Warning,
        3 => BreadcrumbLevel::Error,
        4 => BreadcrumbLevel::Fatal,
        _ => BreadcrumbLevel::Info,
    }
}

/// The times the capture window can hold, as of `now`.
#[derive(Clone, Copy)]
struct Clock {
    now: i64,
    window_ms: i64,
}

impl Clock {
    fn holds(self, timestamp: i64) -> bool {
        timestamp >= self.now.saturating_sub(self.window_ms) && timestamp <= self.now
    }
}

/// The network entry of one stage. `None` without an object with an `id` and a
/// known `stage`.
fn network(
    event: &[u8],
    body: Option<&[u8]>,
    body_too_large: bool,
    timestamp: i64,
    clock: Clock,
) -> Option<NetworkEntry> {
    let Some(Value::Object(mut event)) = parse_json(event) else {
        return None;
    };
    let mut take = |key: &str| event.remove(key).filter(|v| !v.is_null());
    let string = |v: Value| match v {
        Value::String(s) => s,
        other => other.to_string(),
    };
    let id = string(take("id")?);
    let stage: NetworkStage = serde_json::from_value(take("stage")?).ok()?;
    let (body, reason) = match body {
        _ if body_too_large => (None, Some("size_too_large".to_string())),
        Some(bytes) if !bytes.is_empty() => match std::str::from_utf8(bytes) {
            Ok(body) => (Some(body.to_string()), None),
            Err(_) => (None, Some("cant_read_data".to_string())),
        },
        _ => (
            None,
            Some(take("body_absent_reason").map_or_else(|| "no_data".to_string(), string)),
        ),
    };
    let size = take("size").and_then(|v| v.as_i64()).unwrap_or(0);
    let status = take("status")
        .and_then(|v| v.as_i64())
        .and_then(|v| i32::try_from(v).ok())
        .unwrap_or(0);
    // The entry has no place for the new address itself.
    let redirected = take("redirect_url").is_some();
    let custom = NetworkCustom {
        headers: take("headers"),
        body,
        error: take("error").map(string),
        no_body_reason: reason,
        timings: take("timings"),
    };
    Some(NetworkEntry {
        timestamp: take("timestamp")
            .and_then(|v| v.as_i64())
            .filter(|&t| clock.holds(t))
            .unwrap_or(timestamp),
        id,
        mechanism: take("mechanism").map_or_else(|| "custom".to_string(), string),
        // On a redirect stage, the address that answered with the redirect.
        url: take("url").map(string).unwrap_or_default(),
        method: take("method").map(string).unwrap_or_default(),
        stage,
        size,
        redirect: stage == NetworkStage::Redirect || redirected,
        status,
        status_text: take("status_text").map(string),
        custom_error: None,
        event: take("websocket_event").map(string),
        custom,
        is_override: false,
    })
}

#[cfg(test)]
#[path = "record_queue_tests.rs"]
mod tests;
