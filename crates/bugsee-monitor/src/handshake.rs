//
//  handshake.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The monitor's side of the handshake with next-launch recovery.
//!
//! The host can die within milliseconds of a crash and be started again at once,
//! while the monitor is still writing. Recovery (`bugsee-core`) therefore looks
//! in the generation's `crash/` directory for a live writer before it reads or
//! deletes anything, and what it looks for is what a [`Session`] provides:
//!
//! * **`monitor.bgslock`**, an OS lock taken when the monitor starts (before it
//!   tells the host it is ready) and held until its last write. The kernel drops
//!   it however the monitor dies. A second monitor for a session that has one finds
//!   it held and does not start ([`OpenError::Held`]), so two never write into one
//!   session (on a filesystem that enforces locks, see below). A directory whose
//!   lock cannot be taken at all ([`OpenError::Unavailable`]) gets no monitor:
//!   recovery could not tell it was there.
//! * **`monitor_progress.bgsmeta`**, a counter that moves only when the monitor
//!   does work ([`Session::progress`] is the [`Progress`] a dump reports into: the
//!   capped writer ticks it on every write, and an engine ticks it per thread or
//!   memory chunk), and a death handled without a dump moves it once. It is never
//!   driven by a timer, so a dump that is wedged stops it, and recovery, which
//!   gives up on a lock whose counter stood still for ten seconds (and in any case
//!   thirty seconds after it first saw the lock held), stops waiting. Writes of the
//!   file are rate limited, never the counter, so a long dump costs a few writes a
//!   second.
//! * **`monitor_done.bgsmeta`**, written by [`Session::finish`] as the very last
//!   write, after every artifact; the lock is released after it. A write that
//!   follows it is refused ([`WriteError::Finished`]). A monitor that
//!   dies, or is stopped before that, leaves none: recovery reads that as a monitor
//!   that did not finish.
//!
//! Nothing here creates a directory. Every artifact is written through
//! [`Session::write`] or the dump, which first check that the session directory
//! still exists (a dump checks again while it writes, and ends at its next write
//! through the capped writer once the directory is gone, see
//! [`Progress::aborted`]; the progress counter and the heartbeat are rewritten
//! files that cannot create the directory, and are not checked): recovery
//! may have collected it while the monitor was wedged, and a late write must not
//! bring a dead session back (the monitor's late evidence is simply not reported).
//! A session that recovery only *released* (its pending marker removed, the
//! directory kept because this monitor's lock is held) still exists, so a monitor
//! that resumes writes into it, and nothing is deleted under it.
//!
//! **Descriptors.** POSIX drops a process's locks on a file when it closes any
//! descriptor of it, so nothing in the monitor process may open `monitor.bgslock`
//! except the claim itself (recovery's probe is another process's business). The
//! evidence crate's registry enforces this for threads of this process too.
//!
//! **Lock-less filesystems.** Where byte-range locks are rejected the claim is
//! thread-only and recovery cannot see it ([`Session::os_locked`] is `false`). Then
//! the monitor keeps the session heartbeat (`alive_beat.bgsmeta`) fresh from the
//! same working loop, so the session is not judged dead while the monitor is
//! still writing. There the lock does not exclude another monitor process either;
//! the host kills the monitor it replaces before it starts the next, which is what
//! keeps two apart on such a filesystem.

#![forbid(unsafe_code)]

use std::fmt;
use std::fs::OpenOptions;
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use bugsee_evidence::layout;
use bugsee_evidence::lock::Claim;
use bugsee_evidence::parse::{self, ExitRecord};
use bugsee_evidence::store::{self, ClaimResult, Published, Skip};
use bugsee_native_api::DumpLevel;

use crate::engine::{run_capped, DumpOutcome, DumpRequest, DumpSizeCap, OopEngine, Progress};
use crate::proto::{AckStatus, CrashRecord};
use crate::server::CrashHandler;

/// The evidence crate's spelling of a dump level and the SDK's own enum are two
/// types for one thing; the monitor converts at the edge.
pub(crate) fn evidence_level(level: DumpLevel) -> bugsee_evidence::format::DumpLevel {
    use bugsee_evidence::format::DumpLevel as E;
    match level {
        DumpLevel::Off => E::Off,
        DumpLevel::Minimal => E::Minimal,
        DumpLevel::Stacks => E::Stacks,
    }
}

/// The inverse of [`evidence_level`].
pub(crate) fn sdk_level(level: bugsee_evidence::format::DumpLevel) -> DumpLevel {
    use bugsee_evidence::format::DumpLevel as E;
    match level {
        E::Off => DumpLevel::Off,
        E::Minimal => DumpLevel::Minimal,
        E::Stacks => DumpLevel::Stacks,
    }
}

/// Whether `dir` is there. Only "not found" says it is gone: any other failure to
/// look (a permission error, a network filesystem hiccup) is not evidence that the
/// session was collected, and must not abandon a dump or skip the done marker.
fn dir_present(dir: &Path) -> bool {
    match std::fs::metadata(dir) {
        Ok(m) => m.is_dir(),
        Err(e) => e.kind() != io::ErrorKind::NotFound,
    }
}

/// The least time between two writes of the progress file. A count of ticks is
/// kept regardless; this only bounds how often the file is rewritten.
pub const PROGRESS_WRITE_INTERVAL: Duration = Duration::from_millis(100);

/// Why a session was not opened.
#[derive(Debug)]
#[non_exhaustive]
pub enum OpenError {
    /// A live monitor already holds this session's lock.
    Held,
    /// The lock could not be taken at all (a missing directory, a permission
    /// failure, a full disk). The monitor must not run without it.
    Unavailable(String),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::Held => f.write_str("another monitor holds this session"),
            OpenError::Unavailable(why) => write!(f, "the session lock is unavailable: {why}"),
        }
    }
}

impl std::error::Error for OpenError {}

/// Why a guarded write did not happen.
#[derive(Debug)]
#[non_exhaustive]
pub enum WriteError {
    /// The session directory is gone (recovery collected it): nothing was written.
    SessionGone,
    /// The session already finished: nothing is written after the done marker.
    Finished,
    /// The write failed.
    Io(io::Error),
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WriteError::SessionGone => f.write_str("the session directory is gone"),
            WriteError::Finished => f.write_str("the session already finished"),
            WriteError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for WriteError {}

/// What became of one dump.
#[derive(Debug)]
#[non_exhaustive]
pub enum DumpResult {
    /// The dump is complete and published as `dump-monitor/`.
    Published {
        /// Its size.
        bytes: u64,
    },
    /// The level was [`DumpLevel::Off`]: the engine did not run.
    Skipped,
    /// The engine produced nothing: there is no dump, and nothing was published.
    Empty,
    /// The dump crossed the size cap and was discarded.
    Dropped,
    /// A complete dump of this generation already exists (another writer's, or
    /// this one's before a restart).
    AlreadyDone,
    /// A live writer holds the dump claim.
    Busy,
    /// The claim could not be taken at all, so no dump may be written.
    Unavailable,
    /// The session directory is gone: nothing was written.
    SessionGone,
    /// The session already finished: nothing is written after the done marker.
    Finished,
    /// The engine or a write failed.
    Failed(String),
}

/// The progress counter, and the rate-limited file it is published through.
struct Stamp {
    crash: PathBuf,
    counter: AtomicU64,
    /// Whether the heartbeat is touched too (a lock-less filesystem).
    beat: bool,
    last: Mutex<Option<Instant>>,
    /// Set once the session directory was found gone, and never cleared.
    gone: AtomicBool,
    /// Set when the session finished: nothing is written after the done marker.
    closed: AtomicBool,
    /// When the session directory was last looked for.
    checked: Mutex<Option<Instant>>,
}

impl Stamp {
    fn publish(&self, force: bool) {
        // One writer at a time; a tick that finds another writing leaves the work
        // to it. A tick suppressed by the interval, or by another writer, is only
        // published by a later tick, or by the forced write that ends a dump: what
        // recovery needs is a counter that moves while work goes on, not every value.
        let mut last = if force {
            self.last.lock().unwrap_or_else(|e| e.into_inner())
        } else {
            match self.last.try_lock() {
                Ok(g) => g,
                Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => return,
            }
        };
        if !force && last.is_some_and(|t| t.elapsed() < PROGRESS_WRITE_INTERVAL) {
            return;
        }
        if self.gone.load(Ordering::Acquire) || self.closed.load(Ordering::Acquire) {
            // Nothing will read it, and nothing is recreated or written after the
            // done marker.
            return;
        }
        let counter = self.counter.load(Ordering::Acquire);
        // A failed write is retried by a tick after the interval (the counter is
        // still in memory), so a full disk costs a write attempt per interval, not
        // one per tick.
        *last = Some(Instant::now());
        let _ = store::write_monitor_progress(&self.crash, counter);
        if self.beat {
            let _ = std::fs::write(self.crash.join(layout::ALIVE_BEAT_NAME), b"");
        }
    }

    fn advance(&self, force: bool) {
        self.counter.fetch_add(1, Ordering::AcqRel);
        self.publish(force);
    }
}

/// How often the session directory is looked for while a dump writes.
const EXISTENCE_CHECK_INTERVAL: Duration = Duration::from_millis(50);

impl Progress for Stamp {
    fn tick(&self) {
        self.advance(false);
    }

    /// The session was collected: nobody will read what this dump writes. Looked
    /// for at most every [`EXISTENCE_CHECK_INTERVAL`], and remembered.
    fn aborted(&self) -> bool {
        if self.gone.load(Ordering::Acquire) {
            return true;
        }
        let mut checked = self.checked.lock().unwrap_or_else(|e| e.into_inner());
        if checked.is_some_and(|t| t.elapsed() < EXISTENCE_CHECK_INTERVAL) {
            return false;
        }
        *checked = Some(Instant::now());
        if dir_present(&self.crash) {
            return false;
        }
        self.gone.store(true, Ordering::Release);
        true
    }
}

/// Remove a done marker a dead predecessor left, retrying a failure for a moment.
fn remove_stale_done(crash: &Path) -> Result<(), OpenError> {
    let path = crash.join(layout::MONITOR_DONE_NAME);
    let mut last = None;
    for _ in 0..20 {
        match std::fs::remove_file(&path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => last = Some(e),
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err(OpenError::Unavailable(format!(
        "a stale done marker cannot be removed: {}",
        last.map(|e| e.to_string()).unwrap_or_default()
    )))
}

/// One monitor's hold on one session's `crash/` directory.
pub struct Session {
    crash: PathBuf,
    /// The monitor lock. Every write holds it for reading, and [`Session::finish`]
    /// takes it for writing, so the done marker waits for writes in flight and no
    /// write follows it.
    claim: RwLock<Option<Claim>>,
    os_locked: bool,
    stamp: Stamp,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("crash", &self.crash)
            .field("os_locked", &self.os_locked)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Take `monitor.bgslock` of the generation whose `crash/` directory is `crash`.
    ///
    /// Takes the lock first and touches nothing else until it holds it, so a
    /// second monitor for a live session changes nothing of the first one's. A
    /// predecessor that died (a killed monitor the host replaced) left its lock
    /// free, perhaps a stale done marker, and a counter; the done marker is
    /// removed, and the counter carries on from where it stood, so that recovery
    /// sees it move whatever it last read.
    pub fn open(crash: &Path) -> Result<Session, OpenError> {
        let claim = match store::claim_monitor_lock(crash) {
            Ok(c) => c,
            Err(Skip::Held) => return Err(OpenError::Held),
            Err(other) => return Err(OpenError::Unavailable(format!("{other:?}"))),
        };
        // A stale done marker beside a held lock would tell recovery this monitor
        // had finished while it is about to write: if it cannot be removed (on
        // Windows a reader may hold the file open for a moment), this monitor does
        // not run.
        remove_stale_done(crash)?;
        let start = parse::read_progress(&crash.join(layout::MONITOR_PROGRESS_NAME)).unwrap_or(0);
        let os_locked = claim.is_os_locked();
        let session = Session {
            crash: crash.to_path_buf(),
            claim: RwLock::new(Some(claim)),
            os_locked,
            stamp: Stamp {
                crash: crash.to_path_buf(),
                counter: AtomicU64::new(start),
                beat: !os_locked,
                last: Mutex::new(None),
                gone: AtomicBool::new(false),
                closed: AtomicBool::new(false),
                checked: Mutex::new(None),
            },
        };
        if !os_locked {
            let _ = std::fs::write(crash.join(layout::ALIVE_BEAT_NAME), b"");
        }
        Ok(session)
    }

    /// The `crash/` directory.
    pub fn crash_dir(&self) -> &Path {
        &self.crash
    }

    /// Whether the kernel enforces this monitor's lock against other processes.
    pub fn os_locked(&self) -> bool {
        self.os_locked
    }

    /// Whether the session directory still exists.
    pub fn exists(&self) -> bool {
        dir_present(&self.crash)
    }

    /// The progress counter's current value.
    pub fn counter(&self) -> u64 {
        self.stamp.counter.load(Ordering::Acquire)
    }

    /// Where a dump or any other work reports that it is advancing.
    pub fn progress(&self) -> &dyn Progress {
        &self.stamp
    }

    /// Run `f` while the lock is held and the session has not finished, so that a
    /// write cannot follow the done marker. `None` when it has finished.
    fn while_open<T>(&self, f: impl FnOnce() -> T) -> Option<T> {
        let claim = self.claim.read().unwrap_or_else(|e| e.into_inner());
        claim.as_ref().map(|_| f())
    }

    /// The monitor starts handling a death: the counter moves once, at once, so
    /// recovery sees a monitor that has begun even before its first chunk.
    pub fn begin(&self) {
        let _ = self.while_open(|| self.stamp.advance(true));
    }

    /// Run `f` on the `crash/` directory, if it still exists. `f` must create files
    /// by atomic rename of a temporary name, as [`store`] does, and must not create
    /// the directory. `f` runs while the session cannot finish: it must not call
    /// back into this `Session` (a nested call can deadlock against a waiting
    /// [`Session::finish`]), and neither may an engine run by [`Session::dump`].
    pub fn write<T>(&self, f: impl FnOnce(&Path) -> io::Result<T>) -> Result<T, WriteError> {
        self.while_open(|| self.write_inner(f))
            .unwrap_or(Err(WriteError::Finished))
    }

    fn write_inner<T>(&self, f: impl FnOnce(&Path) -> io::Result<T>) -> Result<T, WriteError> {
        if !self.exists() {
            return Err(WriteError::SessionGone);
        }
        match f(&self.crash) {
            Ok(v) => Ok(v),
            Err(e) if e.kind() == io::ErrorKind::NotFound && !self.exists() => {
                Err(WriteError::SessionGone)
            }
            Err(e) => Err(WriteError::Io(e)),
        }
    }

    /// Write `crash_exit.bgsfile` (the evidence of a death that left no crash), as
    /// one atomic file, and move the counter.
    pub fn write_exit(&self, record: &ExitRecord) -> Result<(), WriteError> {
        self.while_open(|| {
            self.stamp.advance(true);
            self.write_inner(|dir| store::write_crash_exit(dir, record))
        })
        .unwrap_or(Err(WriteError::Finished))
    }

    /// Take the dump of this generation and write it.
    ///
    /// Claims `dump_claim.bgsmeta` as `monitor`, stages the engine's output in the
    /// private `dump-monitor-tmp/`, and publishes it with one directory rename,
    /// `crash_done.bgsmeta` last inside. Nothing of a dump that did not finish
    /// stays: the staging directory goes with it. The counter moves when the work
    /// starts and on every write the engine makes through the capped writer.
    pub fn dump(
        &self,
        engine: &mut dyn OopEngine,
        req: &DumpRequest,
        cap: DumpSizeCap,
    ) -> DumpResult {
        if req.level == DumpLevel::Off {
            // Accepted and handled: no dump, but the counter shows a monitor that
            // has begun.
            if self.while_open(|| self.stamp.advance(true)).is_none() {
                return DumpResult::Finished;
            }
            return DumpResult::Skipped;
        }
        self.while_open(|| self.dump_inner(engine, req, cap))
            .unwrap_or(DumpResult::Finished)
    }

    fn dump_inner(
        &self,
        engine: &mut dyn OopEngine,
        req: &DumpRequest,
        cap: DumpSizeCap,
    ) -> DumpResult {
        if !self.exists() {
            return DumpResult::SessionGone;
        }
        self.stamp.advance(true);
        let failed = |e: io::Error, this: &Session| {
            if e.kind() == io::ErrorKind::NotFound && !this.exists() {
                DumpResult::SessionGone
            } else {
                DumpResult::Failed(e.to_string())
            }
        };
        let claim = match store::claim_dump(&self.crash, layout::MONITOR_CLAIMANT) {
            Ok(ClaimResult::Won(c)) => c,
            Ok(ClaimResult::Skipped(Skip::Complete { .. })) => return DumpResult::AlreadyDone,
            Ok(ClaimResult::Skipped(Skip::Held)) => return DumpResult::Busy,
            // `Unavailable`, and anything a later version adds: not a claim, so no dump.
            Ok(_) => return DumpResult::Unavailable,
            Err(e) => return failed(e, self),
        };
        let staging = match claim.stage() {
            Ok(s) => s,
            Err(e) => return failed(e, self),
        };
        let mut file = match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(staging.path().join(layout::MINIDUMP_NAME))
        {
            Ok(f) => f,
            Err(e) => return failed(e, self),
        };
        let outcome = run_capped(engine, req, cap, &mut file, &self.stamp);
        // The last ticks may have been held back by the write interval.
        self.stamp.publish(true);
        // The directory is renamed next: no handle may be open inside it (Windows).
        drop(file);
        match outcome {
            DumpOutcome::Written { bytes } => {
                if !self.exists() {
                    return DumpResult::SessionGone;
                }
                match claim.publish(staging, evidence_level(req.level)) {
                    Ok(Published::Done(_)) => DumpResult::Published { bytes },
                    Ok(_) => DumpResult::AlreadyDone,
                    Err(e) => failed(e, self),
                }
            }
            DumpOutcome::Skipped => DumpResult::Skipped,
            DumpOutcome::Empty => DumpResult::Empty,
            DumpOutcome::Dropped { .. } => DumpResult::Dropped,
            // An abandoned dump surfaces as a failed write: say why.
            DumpOutcome::Failed(_) if self.stamp.gone.load(Ordering::Acquire) => {
                DumpResult::SessionGone
            }
            DumpOutcome::Failed(e) => DumpResult::Failed(e.to_string()),
        }
    }

    /// The monitor's last act: write `monitor_done.bgsmeta` (when the session
    /// directory still exists), then release the lock. It waits for any write in
    /// flight, and every write after it is refused ([`WriteError::Finished`]), so
    /// the marker is the last write whichever threads are still working. Returns
    /// whether the marker was written. A second call does nothing.
    pub fn finish(&self) -> bool {
        let mut claim = self.claim.write().unwrap_or_else(|e| e.into_inner());
        if claim.is_none() {
            return false;
        }
        // A progress tick may come from any holder of `progress()`, outside the
        // claim: taking the stamp's write lock here waits for one in flight, and
        // none that follows passes the `closed` check.
        let _stamp = self.stamp.last.lock().unwrap_or_else(|e| e.into_inner());
        let written = self.write_inner(store::write_monitor_done).is_ok();
        // No tick publishes after the marker; the lock goes after it, never before.
        self.stamp.closed.store(true, Ordering::Release);
        *claim = None;
        written
    }
}

/// Handles the host's fatal record: runs the engine under the session's claim and
/// reports what became of the dump.
///
/// The monitor cannot tell a fault the host survives (a managed runtime that
/// recovers from a signal) from a fatal one: it dumps the first record it accepts.
/// Withdrawing that dump when the host carries on is the retract message of the
/// wire protocol, which comes with the engine steps; until then a monitor holds at
/// most one dump per generation, and a survived fault's dump would be the one.
///
/// A panicking engine is caught and answered as a failure, so the host gets an
/// answer. That needs unwinding: a monitor built with `panic = "abort"` ends
/// instead, which recovery handles like any monitor that died (the kernel drops
/// the lock, the unfinished staging directory is ignored).
pub struct EngineHandler {
    session: Arc<Session>,
    engine: Mutex<Box<dyn OopEngine>>,
    level: DumpLevel,
    cap: DumpSizeCap,
}

impl EngineHandler {
    /// A handler that dumps at `level` under `cap` with `engine`.
    pub fn new(
        session: Arc<Session>,
        engine: Box<dyn OopEngine>,
        level: DumpLevel,
        cap: DumpSizeCap,
    ) -> EngineHandler {
        EngineHandler {
            session,
            engine: Mutex::new(engine),
            level,
            cap,
        }
    }
}

impl CrashHandler for EngineHandler {
    fn handle(&self, record: &CrashRecord) -> AckStatus {
        let req = DumpRequest::new(record.pid, self.level);
        // An engine that panics must not take the connection thread with it: the
        // host is waiting for an answer, and "failed" is one it can act on.
        let result = catch_unwind(AssertUnwindSafe(|| {
            let mut engine = self.engine.lock().unwrap_or_else(|e| e.into_inner());
            self.session.dump(&mut **engine, &req, self.cap)
        }));
        match result {
            Ok(DumpResult::Published { .. }) => AckStatus::Dumped,
            Ok(
                DumpResult::Skipped
                | DumpResult::Empty
                | DumpResult::Dropped
                | DumpResult::AlreadyDone
                | DumpResult::Busy
                | DumpResult::Unavailable,
            ) => AckStatus::NoDump,
            _ => AckStatus::Failed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{DumpDest, EngineError, NoopEngine};
    use bugsee_evidence::lock::{probe, Probe};
    use std::io::Write;
    use std::sync::atomic::AtomicU32;

    struct Tmp(PathBuf);
    impl Tmp {
        fn new(tag: &str) -> Tmp {
            static N: AtomicU32 = AtomicU32::new(0);
            let p = std::env::temp_dir().join(format!(
                "bgs-handshake-{tag}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Tmp(p)
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn counter_on_disk(dir: &Path) -> Option<u64> {
        parse::read_progress(&dir.join(layout::MONITOR_PROGRESS_NAME))
    }

    /// Writes `chunks` chunks of `size` bytes through the capped writer.
    struct Writes {
        chunks: usize,
        size: usize,
    }
    impl OopEngine for Writes {
        fn name(&self) -> &'static str {
            "writes"
        }
        fn write_dump(
            &mut self,
            _req: &DumpRequest,
            dest: &mut DumpDest<'_>,
        ) -> Result<(), EngineError> {
            let mut out = dest.writer();
            for _ in 0..self.chunks {
                out.write_all(&vec![7u8; self.size])?;
            }
            Ok(())
        }
    }

    struct Panics;
    impl OopEngine for Panics {
        fn name(&self) -> &'static str {
            "panics"
        }
        fn write_dump(&mut self, _: &DumpRequest, _: &mut DumpDest<'_>) -> Result<(), EngineError> {
            panic!("an engine bug");
        }
    }

    fn req() -> DumpRequest {
        DumpRequest::new(1, DumpLevel::Minimal)
    }

    #[test]
    fn the_lock_is_held_from_open_until_finish_and_a_second_session_is_refused() {
        let t = Tmp::new("lock");
        let lock = t.0.join(layout::MONITOR_LOCK_NAME);
        let s = Session::open(&t.0).unwrap();
        // Sentinels the refused attempt would remove or rewrite if it touched them.
        store::write_monitor_done(&t.0).unwrap();
        store::write_monitor_progress(&t.0, 77).unwrap();
        assert!(matches!(Session::open(&t.0), Err(OpenError::Held)));
        // The refused attempt changed nothing of the first one's.
        assert!(t.0.join(layout::MONITOR_DONE_NAME).is_file());
        assert_eq!(counter_on_disk(&t.0), Some(77));
        assert!(s.exists());
        assert!(s.finish());
        assert!(t.0.join(layout::MONITOR_DONE_NAME).is_file());
        // Released only after the marker: the lock is free now, and can be reused.
        assert_eq!(probe(&lock), Probe::Free);
        assert!(!s.finish(), "a second finish does nothing");
        drop(Session::open(&t.0).unwrap());
    }

    #[test]
    fn nothing_is_written_after_the_done_marker() {
        let t = Tmp::new("after-done");
        let s = Session::open(&t.0).unwrap();
        s.begin();
        assert!(s.finish());
        let at = counter_on_disk(&t.0);
        assert!(matches!(
            s.write_exit(&ExitRecord {
                time: 1,
                ..Default::default()
            }),
            Err(WriteError::Finished)
        ));
        assert!(!t.0.join(layout::CRASH_EXIT_NAME).exists());
        assert!(matches!(s.write(|_| Ok(())), Err(WriteError::Finished)));
        let r = s.dump(
            &mut Writes { chunks: 1, size: 8 },
            &req(),
            DumpSizeCap::default(),
        );
        assert!(matches!(r, DumpResult::Finished), "{r:?}");
        s.begin();
        s.progress().tick();
        assert_eq!(counter_on_disk(&t.0), at, "no stamp after the marker");
        for entry in std::fs::read_dir(&t.0).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!name.starts_with(layout::DUMP_PREFIX), "{name}");
        }
    }

    #[test]
    fn a_finish_waits_for_a_dump_in_flight_and_comes_after_it() {
        let t = Tmp::new("finish-waits");
        let s = Arc::new(Session::open(&t.0).unwrap());
        // An engine that holds the dump until the test says so.
        struct Holds(Arc<std::sync::atomic::AtomicBool>);
        impl OopEngine for Holds {
            fn name(&self) -> &'static str {
                "holds"
            }
            fn write_dump(
                &mut self,
                _: &DumpRequest,
                dest: &mut DumpDest<'_>,
            ) -> Result<(), EngineError> {
                let mut out = dest.writer();
                out.write_all(b"a")?;
                while !self.0.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                out.write_all(b"b")?;
                Ok(())
            }
        }
        let release = Arc::new(AtomicBool::new(false));
        let worker = {
            let (s, release) = (s.clone(), release.clone());
            std::thread::spawn(move || s.dump(&mut Holds(release), &req(), DumpSizeCap::default()))
        };
        assert!(wait_until(|| s.counter() >= 1));
        let finisher = {
            let s = s.clone();
            std::thread::spawn(move || s.finish())
        };
        std::thread::sleep(Duration::from_millis(150));
        assert!(
            !finisher.is_finished(),
            "finish waits for the dump in flight"
        );
        assert!(
            !t.0.join(layout::MONITOR_DONE_NAME).exists(),
            "the done marker waits for the dump in flight"
        );
        release.store(true, Ordering::Release);
        let r = worker.join().unwrap();
        assert!(matches!(r, DumpResult::Published { .. }), "{r:?}");
        assert!(finisher.join().unwrap());
        assert!(layout::dump_dir(&t.0, layout::MONITOR_CLAIMANT)
            .join(layout::CRASH_DONE_NAME)
            .is_file());
        assert!(t.0.join(layout::MONITOR_DONE_NAME).is_file());
    }

    fn wait_until(mut done: impl FnMut() -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs(60);
        while Instant::now() < end {
            if done() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    }

    #[test]
    fn a_dropped_session_releases_the_lock_and_writes_no_done_marker() {
        let t = Tmp::new("drop");
        drop(Session::open(&t.0).unwrap());
        assert!(!t.0.join(layout::MONITOR_DONE_NAME).exists());
        assert_eq!(probe(&t.0.join(layout::MONITOR_LOCK_NAME)), Probe::Free);
    }

    #[test]
    fn a_missing_session_directory_is_unavailable_and_creates_nothing() {
        let t = Tmp::new("missing");
        let gone = t.0.join("not-there");
        assert!(matches!(
            Session::open(&gone),
            Err(OpenError::Unavailable(_))
        ));
        assert!(!gone.exists());
    }

    #[test]
    fn a_successor_removes_the_stale_done_marker_and_continues_the_counter() {
        let t = Tmp::new("successor");
        store::write_monitor_done(&t.0).unwrap();
        store::write_monitor_progress(&t.0, 41).unwrap();
        let s = Session::open(&t.0).unwrap();
        assert!(!t.0.join(layout::MONITOR_DONE_NAME).exists());
        // Opening writes nothing of the counter; the first work moves it past the
        // value the dead predecessor left, so a recovery that last read 41 sees a
        // change.
        assert_eq!(counter_on_disk(&t.0), Some(41));
        s.begin();
        assert_eq!(counter_on_disk(&t.0), Some(42));
    }

    #[test]
    fn the_counter_moves_with_work_and_the_file_is_rate_limited() {
        let t = Tmp::new("counter");
        let s = Session::open(&t.0).unwrap();
        assert_eq!(counter_on_disk(&t.0), None);
        let burst = Instant::now();
        s.begin();
        assert_eq!(counter_on_disk(&t.0), Some(1));
        // A burst of ticks counts every one, and rewrites the file at most once
        // inside the interval.
        for _ in 0..1000 {
            s.progress().tick();
        }
        assert_eq!(s.counter(), 1001);
        if burst.elapsed() < PROGRESS_WRITE_INTERVAL / 2 {
            // (A burst that a loaded machine stretched past the interval is allowed
            // to have published its last tick.)
            assert!(counter_on_disk(&t.0).unwrap() < 1001);
        }
        // The next tick after the interval publishes the latest value.
        std::thread::sleep(PROGRESS_WRITE_INTERVAL + Duration::from_millis(50));
        s.progress().tick();
        assert_eq!(counter_on_disk(&t.0), Some(1002));
    }

    #[test]
    fn a_stale_done_marker_that_cannot_be_removed_stops_the_monitor_from_running() {
        let t = Tmp::new("stale-done");
        // A directory in the marker's place cannot be removed as a file, on every
        // platform: the stand-in for a marker that something holds open.
        std::fs::create_dir(t.0.join(layout::MONITOR_DONE_NAME)).unwrap();
        assert!(matches!(
            Session::open(&t.0),
            Err(OpenError::Unavailable(_))
        ));
        // The lock was not left held by the refusal.
        assert_eq!(probe(&t.0.join(layout::MONITOR_LOCK_NAME)), Probe::Free);
    }

    #[test]
    fn nothing_moves_the_counter_but_work() {
        let t = Tmp::new("idle");
        let s = Session::open(&t.0).unwrap();
        s.begin();
        let at = counter_on_disk(&t.0);
        std::thread::sleep(Duration::from_millis(400));
        assert_eq!(counter_on_disk(&t.0), at, "no timer advances the stamp");
        assert_eq!(s.counter(), 1);
    }

    #[test]
    fn a_write_to_a_collected_session_writes_nothing_and_resurrects_nothing() {
        let t = Tmp::new("gone");
        let crash = t.0.join("crash");
        std::fs::create_dir(&crash).unwrap();
        let s = Session::open(&crash).unwrap();
        // The directory goes while the monitor still holds its lock: the real case.
        std::fs::remove_dir_all(&crash).unwrap();
        let wrote = std::cell::Cell::new(false);
        assert!(matches!(
            s.write(|_| {
                wrote.set(true);
                Ok(())
            }),
            Err(WriteError::SessionGone)
        ));
        assert!(!wrote.get());
        assert!(matches!(
            s.write_exit(&ExitRecord {
                time: 1,
                ..Default::default()
            }),
            Err(WriteError::SessionGone)
        ));
        assert!(matches!(
            s.dump(
                &mut Writes { chunks: 1, size: 8 },
                &req(),
                DumpSizeCap::default()
            ),
            DumpResult::SessionGone
        ));
        s.progress().tick();
        assert!(!s.finish(), "no done marker for a session that is gone");
        assert!(!crash.exists(), "nothing was brought back");
    }

    #[test]
    fn a_dump_ends_at_its_next_write_once_its_session_is_collected() {
        let t = Tmp::new("abandon");
        let crash = t.0.join("crash");
        std::fs::create_dir(&crash).unwrap();
        let s = Session::open(&crash).unwrap();
        assert!(!s.progress().aborted());
        // Removes the session after the first chunk, then keeps writing.
        struct Collects {
            dir: PathBuf,
            written: usize,
        }
        impl OopEngine for Collects {
            fn name(&self) -> &'static str {
                "collects"
            }
            fn write_dump(
                &mut self,
                _: &DumpRequest,
                dest: &mut DumpDest<'_>,
            ) -> Result<(), EngineError> {
                let mut out = dest.writer();
                for i in 0..50 {
                    out.write_all(&[1u8; 32])?;
                    self.written += 1;
                    if i == 0 {
                        let _ = std::fs::remove_dir_all(&self.dir);
                        // Past the interval at which the monitor looks again.
                        std::thread::sleep(EXISTENCE_CHECK_INTERVAL * 2);
                    }
                }
                Ok(())
            }
        }
        let mut engine = Collects {
            dir: crash.clone(),
            written: 0,
        };
        let r = s.dump(&mut engine, &req(), DumpSizeCap::default());
        assert!(matches!(r, DumpResult::SessionGone), "{r:?}");
        assert_eq!(engine.written, 1, "the second write was refused");
        assert!(s.progress().aborted());
        assert!(!crash.exists(), "nothing was brought back");
        // Not read as gone: a directory that is there, and one that never was.
        assert!(dir_present(&t.0));
        assert!(!dir_present(&t.0.join("never-there")));
    }

    #[test]
    fn a_dump_is_staged_then_published_with_the_done_marker_inside() {
        let t = Tmp::new("dump");
        let s = Session::open(&t.0).unwrap();
        let r = s.dump(
            &mut Writes {
                chunks: 3,
                size: 64,
            },
            &req(),
            DumpSizeCap::default(),
        );
        assert!(matches!(r, DumpResult::Published { bytes: 192 }), "{r:?}");
        let dir = layout::dump_dir(&t.0, layout::MONITOR_CLAIMANT);
        assert_eq!(
            std::fs::read(dir.join(layout::MINIDUMP_NAME))
                .unwrap()
                .len(),
            192
        );
        assert!(dir.join(layout::CRASH_DONE_NAME).is_file());
        assert!(!layout::dump_tmp(&t.0, layout::MONITOR_CLAIMANT).exists());
        // The done marker of the session comes later, from `finish`.
        assert!(!t.0.join(layout::MONITOR_DONE_NAME).exists());
        // The writing moved the counter.
        assert!(s.counter() > 3);
        // A second dump of the generation is refused.
        assert!(matches!(
            s.dump(
                &mut Writes { chunks: 1, size: 8 },
                &req(),
                DumpSizeCap::default()
            ),
            DumpResult::AlreadyDone
        ));
    }

    #[test]
    fn a_dump_that_is_empty_over_the_cap_failed_or_off_leaves_nothing_published() {
        let t = Tmp::new("nodump");
        let s = Session::open(&t.0).unwrap();
        let dump = |e: &mut dyn OopEngine, level, cap| s.dump(e, &DumpRequest::new(1, level), cap);
        assert!(matches!(
            dump(&mut NoopEngine, DumpLevel::Minimal, DumpSizeCap::default()),
            DumpResult::Empty
        ));
        assert!(matches!(
            dump(
                &mut Writes {
                    chunks: 4,
                    size: 100
                },
                DumpLevel::Minimal,
                DumpSizeCap::new(150)
            ),
            DumpResult::Dropped
        ));
        assert!(matches!(
            dump(
                &mut Writes { chunks: 1, size: 1 },
                DumpLevel::Off,
                DumpSizeCap::default()
            ),
            DumpResult::Skipped
        ));
        let boom = std::panic::catch_unwind(AssertUnwindSafe(|| {
            dump(&mut Panics, DumpLevel::Minimal, DumpSizeCap::default())
        }));
        assert!(
            boom.is_err(),
            "the engine's panic reaches the handler's catch"
        );
        // None of it published anything, and no staging directory is left.
        for entry in std::fs::read_dir(&t.0).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!name.starts_with(layout::DUMP_PREFIX), "{name}");
        }
    }

    #[test]
    fn the_handler_answers_for_every_outcome_and_survives_a_panicking_engine() {
        let t = Tmp::new("handler");
        let s = Arc::new(Session::open(&t.0).unwrap());
        let rec = CrashRecord {
            pid: 1,
            tid: 2,
            fault_seq: 3,
            kind: 0,
            origin: 0,
            signo: 11,
            code: 0,
            native_code: 0,
            address: 0,
            pc: 0,
            fp: 0,
            sp: 0,
            time_ms: 0,
        };
        let h = |e: Box<dyn OopEngine>, level| {
            EngineHandler::new(s.clone(), e, level, DumpSizeCap::default()).handle(&rec)
        };
        assert_eq!(h(Box::new(Panics), DumpLevel::Minimal), AckStatus::Failed);
        assert_eq!(
            h(Box::new(NoopEngine), DumpLevel::Minimal),
            AckStatus::NoDump
        );
        assert_eq!(
            h(Box::new(Writes { chunks: 1, size: 8 }), DumpLevel::Off),
            AckStatus::NoDump
        );
        assert_eq!(
            h(Box::new(Writes { chunks: 1, size: 8 }), DumpLevel::Stacks),
            AckStatus::Dumped
        );
        // A complete dump exists: nothing more to do, and the host's evidence stands.
        assert_eq!(
            h(Box::new(Writes { chunks: 1, size: 8 }), DumpLevel::Stacks),
            AckStatus::NoDump
        );
    }

    #[test]
    fn the_exit_record_is_one_atomic_file_and_moves_the_counter() {
        let t = Tmp::new("exit");
        let s = Session::open(&t.0).unwrap();
        s.write_exit(&ExitRecord {
            time: 5,
            exit_code: Some(3),
            ..Default::default()
        })
        .unwrap();
        let text = std::fs::read_to_string(t.0.join(layout::CRASH_EXIT_NAME)).unwrap();
        assert!(text.contains("exit_code=3"), "{text}");
        assert_eq!(counter_on_disk(&t.0), Some(1));
        // No temporary name is left beside it.
        for entry in std::fs::read_dir(&t.0).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!name.ends_with(".tmp"), "{name}");
        }
    }
}
