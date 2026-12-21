//
//  writers.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Is a process other than the crashed one still writing into a generation's
//! `crash/` directory? A monitor that outlives its host finishes its dump after the
//! host is gone, and a WER helper writes its own, so recovery must not read, and
//! above all must not delete, evidence a live writer is producing.
//!
//! The rules are the handshake of `docs/design/crash-pipeline.md` (3.4, 3.5):
//!
//! * A writer is live when `monitor.bgslock` is `Held`; or a `monitor_start.bgsmeta`
//!   younger than the 3 s startup grace stands in for a monitor that has not yet
//!   taken its lock (consulted when the lock probes `Vanished` or `Free` and
//!   `monitor_done.bgsmeta` does not exist); or `dump_claim.bgsmeta` is `Held`, or
//!   empty and freshly created (a probe between a helper's create and its lock
//!   reads `Free`).
//! * An `Unknown` lock is not a live writer for the wait, but the session is
//!   released, never deleted. A lock that is `Vanished` (no monitor ever ran,
//!   which is every session today) with no young reservation and no live claim
//!   means no writer: the session is deleted as before, unless an earlier pass
//!   left a stall record (a writer was seen) or a first-`Unknown` stamp (a lock
//!   could not be read), which makes it released.
//! * Two caps keep a wedged writer from holding recovery up for ever, measured
//!   from `recover_stall_<kind>.bgsmeta` on the reader's own clock
//!   ([`bugsee_evidence::bootclock`]): a held monitor lock, and a held claim
//!   whose recorded claimant is the monitor, count as free once its
//!   `monitor_progress.bgsmeta` counter has stood still for 10 s; any held writer
//!   lock counts as free 30 s after it was first seen, whatever its counter does.
//!   A claim held by another claimant (the helper writes no counter), or a fresh
//!   empty one whose claimant is not known yet, has the 30 s ceiling only. A
//!   writer a cap has given up on is handled as a release, never a delete.
//!
//! **A lock that cannot be read as held or free is never read as "no writer".**
//! `Unknown` keeps the session (released, never deleted), and a claim that cannot
//! be made at all is the writers' [`Skip::Unavailable`], never permission to write.
//! What *is* read as "no lock" is a lock file that does not exist (`Vanished`):
//! writers create theirs before they lock it and never remove it, so a missing file
//! means no monitor ever ran in this generation, which is every session today. The
//! one thing this does not defend against is a lock file unlinked from under a
//! live writer (only a sweep of the whole generation does that, and it takes the
//! generation's own lock first). The probe and the act that follows it (a discard,
//! a sweep) are not atomic: a writer that begins in between is not one of a
//! generation whose process has already died, which is the only kind scanned.
//!
//! [`Skip::Unavailable`]: bugsee_evidence::store::Skip::Unavailable

use crate::fork::ForkMutex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use bugsee_evidence::bootclock::{since, Since, Stamp};
use bugsee_evidence::layout;
use bugsee_evidence::parse::{self, Claimant, StallRecord};
use bugsee_evidence::store;

use crate::claim::{probe, Probe};

use super::liveness::DiscardMode;
use super::PendingSession;

/// How long a `monitor_start.bgsmeta` reserves the monitor's startup window.
pub const STARTUP_GRACE_MS: u64 = 3_000;
/// A monitor's lock, or its claim, counts as free once the progress counter has
/// stood still this long.
pub const NO_PROGRESS_CAP_MS: u64 = 10_000;
/// Any held writer lock counts as free this long after it was first seen.
pub const CEILING_MS: u64 = 30_000;
/// How long a dump claim that is empty and freshly created is taken for a writer
/// between its create and its lock.
pub const FRESH_CLAIM_MS: u64 = 30_000;
/// How long a session whose writer lock probes `Unknown` is kept before the
/// orphan sweep may delete it, from the first time a lock read `Unknown` (a
/// readable probe in between starts it over).
pub const UNKNOWN_GRACE_MS: u64 = 600_000;

/// What the writers of a generation are doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WriterState {
    /// No writer, and nothing to wait for: the evidence is final, and may be
    /// deleted once it is spent.
    Gone,
    /// A writer is live and no cap has fired: wait for it, or defer.
    Active,
    /// A writer holds a lock but a cap has given up on it: use what is on disk,
    /// and release the session rather than delete it.
    Stalled,
    /// A writer lock could not be read: use what is on disk, and release rather
    /// than delete.
    Unknown,
}

/// A live writer, and what bounds how long to wait for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Live {
    /// A young `monitor_start.bgsmeta`: bounded by the grace itself.
    MonitorStarting,
    /// `monitor.bgslock` is held.
    MonitorHeld,
    /// `dump_claim.bgsmeta` is held by the monitor, which also advances the counter.
    ClaimHeldByMonitor,
    /// `dump_claim.bgsmeta` is held by another claimant, or by one not yet named.
    ClaimHeldOther,
    /// `dump_claim.bgsmeta` is empty and freshly created.
    ClaimFresh,
}

struct Raw {
    live: Vec<Live>,
    unknown: bool,
}

fn young_start(crash: &Path, now: &Stamp) -> bool {
    parse::read_monitor_start(&crash.join(layout::MONITOR_START_NAME)).is_some_and(
        |s| matches!(since(now, &s.stamp), Since::Elapsed(ms) if ms < STARTUP_GRACE_MS),
    )
}

/// An empty claim file created within [`FRESH_CLAIM_MS`]. A modification time later
/// than now is fresh here; the 30 s ceiling from the first observation is what
/// ends it.
fn fresh_empty(claim: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(claim) else {
        return false;
    };
    if meta.len() != 0 {
        return false;
    }
    match meta.modified().map(|t| t.elapsed()) {
        Ok(Ok(age)) => age.as_millis() < u128::from(FRESH_CLAIM_MS),
        _ => true,
    }
}

fn probe_writers(crash: &Path, now: &Stamp) -> Raw {
    let mut raw = Raw {
        live: Vec::new(),
        unknown: false,
    };
    match probe(&crash.join(layout::MONITOR_LOCK_NAME)) {
        Probe::Held => raw.live.push(Live::MonitorHeld),
        Probe::Free | Probe::Vanished => {
            if !crash.join(layout::MONITOR_DONE_NAME).exists() && young_start(crash, now) {
                raw.live.push(Live::MonitorStarting);
            }
        }
        Probe::Unknown => raw.unknown = true,
    }
    let claim = crash.join(layout::DUMP_CLAIM_NAME);
    match probe(&claim) {
        Probe::Held => match parse::read_claimant(&claim) {
            Claimant::Named(r) if r.claimant == layout::MONITOR_CLAIMANT => {
                raw.live.push(Live::ClaimHeldByMonitor)
            }
            _ => raw.live.push(Live::ClaimHeldOther),
        },
        Probe::Free => {
            if fresh_empty(&claim) {
                raw.live.push(Live::ClaimFresh);
            }
        }
        Probe::Vanished => {}
        Probe::Unknown => raw.unknown = true,
    }
    raw
}

/// How long the writer has been watched and whether the counter has moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Observation {
    since_first_ms: u64,
    since_change_ms: u64,
    /// The machine rebooted since the writer was first seen: it is gone.
    reboot: bool,
}

/// Records that could not be written (a full or read-only volume), kept for the
/// life of the process so a cap still fires. A remembered record wins over the file
/// (it is only kept while the file cannot be brought up to date), and is dropped
/// as soon as a write succeeds. A [`ForkMutex`], so a forked child never inherits
/// it locked.
static MEMORY: ForkMutex<HashMap<PathBuf, StallRecord>> = ForkMutex::new(HashMap::new);
const MEMORY_CAP: usize = 256;

fn remember(path: &Path, rec: &StallRecord) {
    let mut map = MEMORY.lock();
    if map.len() >= MEMORY_CAP && !map.contains_key(path) {
        // One entry goes, not all of them: the others still stand for sessions.
        if let Some(old) = map.keys().next().cloned() {
            map.remove(&old);
        }
    }
    map.insert(path.to_path_buf(), rec.clone());
}

fn remembered(path: &Path) -> Option<StallRecord> {
    MEMORY.lock().get(path).cloned()
}

fn forget(path: &Path) {
    MEMORY.lock().remove(path);
}

/// Whether a record that could not be written is remembered under `crash/` with a
/// name that starts with one of `prefixes`.
fn remembered_under(crash: &Path, prefixes: &[&str]) -> bool {
    MEMORY.lock().keys().any(|k| {
        k.parent() == Some(crash)
            && k.file_name().is_some_and(|n| {
                let n = n.to_string_lossy();
                prefixes.iter().any(|p| n.starts_with(p))
            })
    })
}

/// Record that a held writer lock is being watched, and say for how long.
///
/// Reads and updates `recover_stall_<kind>.bgsmeta` for the clock kind of `now`.
/// A record of another boot id, or one stamped later than now on the same clock
/// (a backwards wall-clock step, or a fixture), starts a new observation, as does a
/// tick count lower than the stored one, which also reports `reboot`.
fn observe(crash: &Path, now: &Stamp, progress: Option<u64>) -> Observation {
    let path = crash.join(layout::recover_stall_name(now.kind.as_str()));
    let fresh = StallRecord {
        first: now.clone(),
        progress,
        changed: now.clone(),
    };
    let save = |rec: &StallRecord| {
        // Kept in memory only while the file cannot be written.
        if store::write_stall(crash, rec).is_err() {
            remember(&path, rec);
        } else {
            forget(&path);
        }
    };
    let mut reboot = false;
    let stored = remembered(&path).or_else(|| parse::read_stall(&path));
    let (rec, since_first) = match stored {
        None => {
            save(&fresh);
            (fresh, 0)
        }
        Some(rec) => match since(now, &rec.first) {
            Since::Elapsed(first) => (rec, first),
            Since::Reboot => {
                reboot = true;
                save(&fresh);
                (fresh, 0)
            }
            Since::Foreign | Since::Future => {
                save(&fresh);
                (fresh, 0)
            }
        },
    };
    // The counter: a change restarts the no-progress interval.
    let mut rec = rec;
    let since_change = if rec.progress != progress {
        rec.progress = progress;
        rec.changed = now.clone();
        save(&rec);
        0
    } else {
        match since(now, &rec.changed) {
            Since::Elapsed(ms) => ms,
            _ => {
                rec.changed = now.clone();
                save(&rec);
                0
            }
        }
    };
    Observation {
        since_first_ms: since_first,
        since_change_ms: since_change,
        reboot,
    }
}

/// The first time a lock of this generation read `Unknown`, on the clock of `now`:
/// `(ms since then, a reboot was seen)`. Kept apart from the stall record, whose
/// first observation may be of a writer that was merely `Held`: the grace for an
/// unreadable lock runs from the first time it was unreadable.
fn observe_unknown(crash: &Path, now: &Stamp) -> (u64, bool) {
    let path = crash.join(layout::recover_unknown_name(now.kind.as_str()));
    let fresh = StallRecord {
        first: now.clone(),
        progress: None,
        changed: now.clone(),
    };
    let save = |rec: &StallRecord| {
        if store::write_unknown_seen(crash, rec).is_err() {
            remember(&path, rec);
        } else {
            forget(&path);
        }
    };
    match remembered(&path).or_else(|| parse::read_stall(&path)) {
        None => {
            save(&fresh);
            (0, false)
        }
        Some(rec) => match since(now, &rec.first) {
            Since::Elapsed(ms) => (ms, false),
            Since::Reboot => {
                save(&fresh);
                (0, true)
            }
            Since::Foreign | Since::Future => {
                save(&fresh);
                (0, false)
            }
        },
    }
}

/// Forget the first-`Unknown` stamp (a probe read every lock this time).
fn clear_unknown(crash: &Path, _now: &Stamp) {
    // Every clock kind: readers of different kinds may share the directory, and a
    // cleared stamp of another kind only restarts its grace (the safe direction).
    for kind in ["boot", "tick", "wall"] {
        let path = crash.join(layout::recover_unknown_name(kind));
        let _ = std::fs::remove_file(&path);
        forget(&path);
    }
}

fn counter(crash: &Path) -> Option<u64> {
    parse::read_progress(&crash.join(layout::MONITOR_PROGRESS_NAME))
}

/// The state of the writers of the generation whose `crash/` directory is
/// `crash`, at clock reading `now`. Records the observation a held lock needs.
pub(super) fn state_at(crash: &Path, now: &Stamp) -> WriterState {
    let raw = probe_writers(crash, now);
    if raw.live.is_empty() {
        return if raw.unknown {
            // Recorded, so that the discard that follows (the lock may read `Free`
            // by then, with a dump published meanwhile) is a release.
            observe_unknown(crash, now);
            WriterState::Unknown
        } else {
            WriterState::Gone
        };
    }
    // A reservation is bounded by its own grace and needs no observation.
    if raw.live.iter().all(|l| *l == Live::MonitorStarting) {
        return WriterState::Active;
    }
    let obs = observe(crash, now, counter(crash));
    let active = raw.live.iter().any(|l| match l {
        Live::MonitorStarting => true,
        Live::MonitorHeld | Live::ClaimHeldByMonitor => {
            !(obs.reboot
                || obs.since_change_ms >= NO_PROGRESS_CAP_MS
                || obs.since_first_ms >= CEILING_MS)
        }
        Live::ClaimHeldOther | Live::ClaimFresh => {
            !(obs.reboot || obs.since_first_ms >= CEILING_MS)
        }
    });
    if active {
        WriterState::Active
    } else {
        WriterState::Stalled
    }
}

/// The state of the writers of a pending session, on the reader's clock. Records
/// the first observation of a held lock, so the caps hold across passes and
/// processes.
pub fn writer_state(pending: &PendingSession) -> WriterState {
    state_at(&pending.crash_dir(), &Stamp::now())
}

/// [`writer_state`] at a given clock reading, for tests that move the clock.
#[doc(hidden)]
pub fn writer_state_at(pending: &PendingSession, now: &Stamp) -> WriterState {
    state_at(&pending.crash_dir(), now)
}

/// Whether any writer may still be alive or unreadable: no cap is applied and
/// nothing is recorded. The question at a discard site is only whether deleting
/// could pull evidence out from under a writer.
pub(super) fn writer_may_exist(crash: &Path) -> bool {
    let raw = probe_writers(crash, &Stamp::now());
    !raw.live.is_empty() || raw.unknown || writer_was_observed(crash)
}

/// Whether a pass of recovery ever saw a writer here, or a lock it could not read
/// (it leaves a stall record, or a first-`Unknown` stamp).
/// A writer that a cap gave up on, or that ended while recovery was building, may
/// have published a dump nobody has read: such a session is released, never
/// deleted, whatever the probe says now (the orphan sweep takes the directory
/// once it is quiet).
fn writer_was_observed(crash: &Path) -> bool {
    // A record that could not be written is still remembered in this process.
    // A listing that fails says nothing, so the names are asked for one by one, and
    // a failure counts as "seen" (the unreadable case is never a reason to delete).
    remembered_under(
        crash,
        &[layout::RECOVER_STALL_PREFIX, layout::RECOVER_UNKNOWN_PREFIX],
    ) || ["boot", "tick", "wall"].iter().any(|kind| {
        [
            layout::recover_stall_name(kind),
            layout::recover_unknown_name(kind),
        ]
        .iter()
        .any(|name| crash.join(name).try_exists().unwrap_or(true))
    })
}

/// The mode a discard of `pending` must use: [`DiscardMode::Delete`] only when no
/// writer is, or may be, alive; otherwise [`DiscardMode::Release`], which keeps the
/// evidence directory for the orphan sweep.
pub fn discard_mode(pending: &PendingSession) -> DiscardMode {
    if writer_may_exist(&pending.crash_dir()) {
        DiscardMode::Release
    } else {
        DiscardMode::Delete
    }
}

/// Whether the orphan sweep must leave the generation with `crash/` directory
/// `crash` alone for now: a live writer holds a lock or is starting, or a lock
/// reads `Unknown` and the grace period (from the first time it read so, in
/// `recover_unknown_<kind>.bgsmeta`) has not run
/// out. A lock that is `Held` is skipped whatever its age: the caps are recovery's,
/// and the retention sweep's exception is a later step's.
pub(super) fn sweep_must_skip(crash: &Path, now: &Stamp) -> bool {
    let raw = probe_writers(crash, now);
    // The first time a lock was unreadable is stamped whenever one is, even while
    // another writer is what keeps the sweep away.
    let unknown = if raw.unknown {
        Some(observe_unknown(crash, now))
    } else {
        // Every lock reads now: an earlier unreadable stretch is over, and a later
        // one starts its own grace.
        clear_unknown(crash, now);
        None
    };
    if !raw.live.is_empty() {
        // Written if missing, so a later pass can see how long it has been held.
        if raw.live.iter().any(|l| *l != Live::MonitorStarting) {
            let obs = observe(crash, now, counter(crash));
            // A fresh empty claim is only the gap between a helper's create and its
            // lock: it lapses at the ceiling from the first sighting, here as in
            // recovery (a modification time in the future, from a skewed server
            // clock, would otherwise keep a creator that died there for ever).
            let only_fresh = raw.live.iter().all(|l| matches!(l, Live::ClaimFresh));
            if only_fresh && (obs.reboot || obs.since_first_ms >= CEILING_MS) {
                // Lapsed. With nothing else unreadable that ends the wait; with
                // an unreadable lock beside it the grace for that lock applies.
                if !raw.unknown {
                    return false;
                }
                if let Some((ms, reboot)) = unknown {
                    return !reboot && ms < UNKNOWN_GRACE_MS;
                }
                return false;
            }
        }
        return true;
    }
    if let Some((ms, reboot)) = unknown {
        return !reboot && ms < UNKNOWN_GRACE_MS;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use bugsee_evidence::bootclock::ClockKind;
    use bugsee_evidence::layout::GenerationId;
    use bugsee_evidence::parse::MonitorStart;

    struct Gen {
        root: PathBuf,
    }
    impl Gen {
        fn new() -> Gen {
            let root = std::env::temp_dir().join(format!(
                "bugsee-writers-{}-{}",
                std::process::id(),
                crate::util::random_hex(6)
            ));
            std::fs::create_dir_all(root.join("crash")).unwrap();
            Gen { root }
        }
        fn crash(&self) -> PathBuf {
            self.root.join("crash")
        }
    }
    impl Drop for Gen {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn wall(ms: u64) -> Stamp {
        Stamp {
            kind: ClockKind::Wall,
            boot_id: String::new(),
            ms,
        }
    }
    fn tick(ms: u64) -> Stamp {
        Stamp {
            kind: ClockKind::Tick,
            boot_id: String::new(),
            ms,
        }
    }
    fn boot(id: &str, ms: u64) -> Stamp {
        Stamp {
            kind: ClockKind::Boot,
            boot_id: id.into(),
            ms,
        }
    }
    fn pending(g: &Gen) -> PendingSession {
        PendingSession {
            generation: GenerationId::new(1, 1),
            generation_dir: g.root.clone(),
            minidump: None,
            crash_info: None,
            panic_info: None,
        }
    }
    fn start_at(g: &Gen, stamp: Stamp) {
        store::write_monitor_start_record(&g.crash(), &MonitorStart { stamp, wall_ms: 0 }).unwrap();
    }

    #[test]
    fn nothing_on_disk_means_no_writer() {
        let g = Gen::new();
        let now = wall(1_000_000);
        assert_eq!(state_at(&g.crash(), &now), WriterState::Gone);
        assert!(!writer_may_exist(&g.crash()));
        assert_eq!(discard_mode(&pending(&g)), DiscardMode::Delete);
        assert!(!sweep_must_skip(&g.crash(), &now));
    }

    #[test]
    fn a_young_reservation_is_a_live_writer_until_its_grace_ends() {
        let g = Gen::new();
        start_at(&g, wall(1_000_000));
        assert_eq!(state_at(&g.crash(), &wall(1_001_000)), WriterState::Active);
        assert!(sweep_must_skip(&g.crash(), &wall(1_001_000)));
        // Aged past 3 s: no writer, and the directory is cleaned as before.
        assert_eq!(state_at(&g.crash(), &wall(1_003_000)), WriterState::Gone);
        assert!(!sweep_must_skip(&g.crash(), &wall(1_003_000)));
        // A reservation consulted by the real clock is old by now: a stale one.
        assert_eq!(writer_state(&pending(&g)), WriterState::Gone);
    }

    #[test]
    fn a_reservation_with_monitor_done_present_is_not_a_writer() {
        let g = Gen::new();
        start_at(&g, wall(1_000_000));
        store::write_monitor_done(&g.crash()).unwrap();
        assert_eq!(state_at(&g.crash(), &wall(1_000_100)), WriterState::Gone);
    }

    #[test]
    fn a_reservation_of_another_kind_boot_or_the_future_is_not_young() {
        let g = Gen::new();
        for stored in [
            boot("b1", 1_000_000),
            tick(1_000_000),
            wall(2_000_000), // later than now
        ] {
            start_at(&g, stored);
            assert_eq!(
                state_at(&g.crash(), &wall(1_000_100)),
                WriterState::Gone,
                "the reservation lapses"
            );
        }
        start_at(&g, boot("b1", 1_000_000));
        assert_eq!(
            state_at(&g.crash(), &boot("b2", 1_000_100)),
            WriterState::Gone
        );
    }

    #[test]
    fn a_held_monitor_lock_waits_then_gives_up_at_the_ceiling() {
        let g = Gen::new();
        let lock = g.crash().join(layout::MONITOR_LOCK_NAME);
        let _held = crate::claim::try_claim(&lock).unwrap();
        // First seen: active, and the observation is persisted.
        assert_eq!(state_at(&g.crash(), &wall(1_000_000)), WriterState::Active);
        let stall = g.crash().join(layout::recover_stall_name("wall"));
        assert!(stall.is_file());
        // A counter that keeps moving restarts the 10 s interval, but not the 30 s
        // ceiling.
        for (t, c) in [(1_008_000u64, 1u64), (1_016_000, 2), (1_024_000, 3)] {
            store::write_monitor_progress(&g.crash(), c).unwrap();
            assert_eq!(state_at(&g.crash(), &wall(t)), WriterState::Active, "t={t}");
        }
        store::write_monitor_progress(&g.crash(), 4).unwrap();
        assert_eq!(state_at(&g.crash(), &wall(1_030_000)), WriterState::Stalled);
        assert_eq!(discard_mode(&pending(&g)), DiscardMode::Release);
    }

    #[test]
    fn a_monitor_whose_counter_stands_still_is_given_up_after_ten_seconds() {
        let g = Gen::new();
        let _held = crate::claim::try_claim(&g.crash().join(layout::MONITOR_LOCK_NAME)).unwrap();
        store::write_monitor_progress(&g.crash(), 5).unwrap();
        assert_eq!(state_at(&g.crash(), &wall(1_000_000)), WriterState::Active);
        assert_eq!(state_at(&g.crash(), &wall(1_009_999)), WriterState::Active);
        assert_eq!(state_at(&g.crash(), &wall(1_010_000)), WriterState::Stalled);
        // The counter moving again makes it live again: the cap is from the last
        // change.
        store::write_monitor_progress(&g.crash(), 6).unwrap();
        assert_eq!(state_at(&g.crash(), &wall(1_011_000)), WriterState::Active);
    }

    #[test]
    fn a_missing_counter_never_changes_so_only_the_stall_runs_from_first_sight() {
        let g = Gen::new();
        let _held = crate::claim::try_claim(&g.crash().join(layout::MONITOR_LOCK_NAME)).unwrap();
        assert_eq!(state_at(&g.crash(), &wall(1_000_000)), WriterState::Active);
        assert_eq!(state_at(&g.crash(), &wall(1_010_000)), WriterState::Stalled);
    }

    #[test]
    fn a_held_claim_of_another_claimant_has_only_the_ceiling() {
        let g = Gen::new();
        let _held = crate::claim::try_claim(&g.crash().join(layout::DUMP_CLAIM_NAME)).unwrap();
        // Held by this very process: the record cannot be read, so the claimant
        // is not known and only the 30 s ceiling applies.
        assert_eq!(state_at(&g.crash(), &wall(1_000_000)), WriterState::Active);
        assert_eq!(state_at(&g.crash(), &wall(1_020_000)), WriterState::Active);
        assert_eq!(state_at(&g.crash(), &wall(1_030_000)), WriterState::Stalled);
    }

    #[test]
    fn a_fresh_empty_claim_counts_as_a_writer_until_the_ceiling() {
        let g = Gen::new();
        std::fs::write(g.crash().join(layout::DUMP_CLAIM_NAME), b"").unwrap();
        assert_eq!(state_at(&g.crash(), &wall(1_000_000)), WriterState::Active);
        assert!(sweep_must_skip(&g.crash(), &wall(1_000_100)));
        assert_eq!(state_at(&g.crash(), &wall(1_030_000)), WriterState::Stalled);
        // Once old it is not a writer at all: a creator that died before locking.
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(120);
        let f = std::fs::File::options()
            .write(true)
            .open(g.crash().join(layout::DUMP_CLAIM_NAME))
            .unwrap();
        f.set_modified(old).unwrap();
        drop(f);
        let g2 = &g;
        assert_eq!(state_at(&g2.crash(), &wall(5_000_000)), WriterState::Gone);
    }

    #[test]
    fn a_stall_record_that_could_not_be_written_still_forces_release() {
        let g = Gen::new();
        // The record cannot be written: the directory has a directory of that name.
        let name = layout::recover_stall_name(Stamp::now().kind.as_str());
        std::fs::create_dir(g.crash().join(&name)).unwrap();
        let claim = g.crash().join(layout::DUMP_CLAIM_NAME);
        let _held = crate::claim::try_claim(&claim).unwrap();
        let _ = writer_state(&pending(&g));
        drop(_held);
        // The writer is gone and left nothing to probe: only the remembered
        // observation stands between this session and a delete.
        std::fs::remove_file(&claim).unwrap();
        std::fs::remove_dir(g.crash().join(&name)).unwrap();
        assert_eq!(discard_mode(&pending(&g)), DiscardMode::Release);
    }

    #[test]
    fn a_lapsed_fresh_claim_alone_no_longer_blocks_the_sweep() {
        let g = Gen::new();
        // An empty fresh claim whose first sighting is long past: the ceiling applies.
        let claim = g.crash().join(layout::DUMP_CLAIM_NAME);
        std::fs::write(&claim, b"").unwrap();
        let now = Stamp::now();
        let mut first = now.clone();
        first.ms = first.ms.saturating_sub(60_000);
        store::write_stall(
            &g.crash(),
            &StallRecord {
                first: first.clone(),
                progress: None,
                changed: first,
            },
        )
        .unwrap();
        assert!(
            !sweep_must_skip(&g.crash(), &now),
            "fresh claim alone lapses"
        );
    }

    #[test]
    fn a_session_whose_writer_was_ever_observed_is_released_even_once_it_is_gone() {
        let g = Gen::new();
        assert_eq!(discard_mode(&pending(&g)), DiscardMode::Delete);
        // A pass saw a writer (a cap gave up on it); it has since finished and
        // published a dump nobody read.
        let now = Stamp::now();
        store::write_stall(
            &g.crash(),
            &StallRecord {
                first: now.clone(),
                progress: None,
                changed: now,
            },
        )
        .unwrap();
        assert_eq!(discard_mode(&pending(&g)), DiscardMode::Release);
    }

    #[test]
    fn a_fresh_empty_claim_with_a_future_mtime_does_not_block_the_sweep_for_ever() {
        let g = Gen::new();
        let claim = g.crash().join(layout::DUMP_CLAIM_NAME);
        std::fs::write(&claim, b"").unwrap();
        let ahead = std::time::SystemTime::now() + std::time::Duration::from_secs(86_400);
        let f = std::fs::File::options().write(true).open(&claim).unwrap();
        f.set_modified(ahead).unwrap();
        drop(f);
        assert!(sweep_must_skip(&g.crash(), &wall(1_000_000)));
        assert!(sweep_must_skip(&g.crash(), &wall(1_029_999)));
        assert!(!sweep_must_skip(&g.crash(), &wall(1_030_000)));
        // A held claim never lapses by age.
        let g2 = Gen::new();
        let _held = crate::claim::try_claim(&g2.crash().join(layout::DUMP_CLAIM_NAME)).unwrap();
        assert!(sweep_must_skip(&g2.crash(), &wall(1_000_000)));
        assert!(sweep_must_skip(&g2.crash(), &wall(9_000_000)));
    }

    #[test]
    fn a_claim_with_a_record_and_no_holder_is_not_a_writer() {
        let g = Gen::new();
        match store::claim_dump(&g.crash(), "wer").unwrap() {
            store::ClaimResult::Won(c) => drop(c),
            other => panic!("{other:?}"),
        }
        assert_eq!(state_at(&g.crash(), &wall(1_000_000)), WriterState::Gone);
    }

    #[test]
    fn a_future_stamp_on_the_same_clock_starts_a_new_observation() {
        let g = Gen::new();
        let _held = crate::claim::try_claim(&g.crash().join(layout::MONITOR_LOCK_NAME)).unwrap();
        // A record stamped an hour ahead of the reader's clock (a backwards step).
        store::write_stall(
            &g.crash(),
            &StallRecord {
                first: wall(1_000_000 + 3_600_000),
                progress: None,
                changed: wall(1_000_000 + 3_600_000),
            },
        )
        .unwrap();
        assert_eq!(state_at(&g.crash(), &wall(1_000_000)), WriterState::Active);
        // The first observation was rewritten to now: the ceiling is one cap away,
        // not an hour.
        assert_eq!(state_at(&g.crash(), &wall(1_030_000)), WriterState::Stalled);
    }

    #[test]
    fn a_lower_tick_is_a_reboot_and_ends_the_wait_at_once() {
        let g = Gen::new();
        let _held = crate::claim::try_claim(&g.crash().join(layout::MONITOR_LOCK_NAME)).unwrap();
        store::write_stall(
            &g.crash(),
            &StallRecord {
                first: tick(900_000),
                progress: None,
                changed: tick(900_000),
            },
        )
        .unwrap();
        assert_eq!(state_at(&g.crash(), &tick(5_000)), WriterState::Stalled);
        // And the next look starts from the reboot: waiting again.
        assert_eq!(state_at(&g.crash(), &tick(6_000)), WriterState::Active);
    }

    #[test]
    fn another_boot_id_or_kind_is_a_new_first_observation() {
        let g = Gen::new();
        // A claim of a helper has the ceiling only, so the 10 s counter rule stays out.
        let _held = crate::claim::try_claim(&g.crash().join(layout::DUMP_CLAIM_NAME)).unwrap();
        assert_eq!(
            state_at(&g.crash(), &boot("b1", 1_000)),
            WriterState::Active
        );
        // 29 s later on the same boot: still within the ceiling.
        assert_eq!(
            state_at(&g.crash(), &boot("b1", 30_000)),
            WriterState::Active
        );
        // After a reboot the old observation is void: a new one starts.
        assert_eq!(
            state_at(&g.crash(), &boot("b2", 31_000)),
            WriterState::Active
        );
        assert_eq!(
            state_at(&g.crash(), &boot("b2", 60_999)),
            WriterState::Active
        );
        assert_eq!(
            state_at(&g.crash(), &boot("b2", 61_000)),
            WriterState::Stalled
        );
        // Each kind has its own file, so another reader does not disturb it.
        assert_eq!(state_at(&g.crash(), &wall(5_000_000)), WriterState::Active);
        assert!(g.crash().join(layout::recover_stall_name("boot")).is_file());
        assert!(g.crash().join(layout::recover_stall_name("wall")).is_file());
        assert_eq!(
            state_at(&g.crash(), &boot("b2", 61_500)),
            WriterState::Stalled
        );
    }

    #[test]
    fn the_sweep_skips_a_held_lock_and_records_when_it_first_saw_it() {
        let g = Gen::new();
        let _held = crate::claim::try_claim(&g.crash().join(layout::DUMP_CLAIM_NAME)).unwrap();
        assert!(sweep_must_skip(&g.crash(), &wall(1_000_000)));
        assert!(g.crash().join(layout::recover_stall_name("wall")).is_file());
        // The sweep never gives up on a held lock by age.
        assert!(sweep_must_skip(&g.crash(), &wall(9_000_000)));
    }

    #[cfg(unix)]
    #[test]
    fn an_unknown_lock_keeps_the_session_for_a_grace_period_then_lets_the_sweep_take_it() {
        use std::os::unix::fs::PermissionsExt;
        let g = Gen::new();
        let lock = g.crash().join(layout::MONITOR_LOCK_NAME);
        std::fs::write(&lock, b"").unwrap();
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Running as root can read it anyway: nothing to test then.
        if std::fs::File::open(&lock).is_ok() {
            return;
        }
        assert_eq!(state_at(&g.crash(), &wall(1_000_000)), WriterState::Unknown);
        assert_eq!(discard_mode(&pending(&g)), DiscardMode::Release);
        assert!(sweep_must_skip(&g.crash(), &wall(1_000_000)));
        assert!(sweep_must_skip(
            &g.crash(),
            &wall(1_000_000 + UNKNOWN_GRACE_MS - 1)
        ));
        assert!(!sweep_must_skip(
            &g.crash(),
            &wall(1_000_000 + UNKNOWN_GRACE_MS)
        ));
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_lapsed_fresh_claim_does_not_cut_short_the_unknown_grace_of_another_lock() {
        use std::os::unix::fs::PermissionsExt;
        let g = Gen::new();
        let lock = g.crash().join(layout::MONITOR_LOCK_NAME);
        std::fs::write(&lock, b"").unwrap();
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&lock).is_ok() {
            return;
        }
        std::fs::write(g.crash().join(layout::DUMP_CLAIM_NAME), b"").unwrap();
        let now = wall(1_000_000);
        assert!(sweep_must_skip(&g.crash(), &now));
        // Past the 30 s ceiling of the fresh claim, but inside the Unknown grace.
        // (The claim's modification time is real, so it is fresh for the sweep.)
        assert!(sweep_must_skip(
            &g.crash(),
            &wall(1_000_000 + CEILING_MS + 1)
        ));
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_monitor_seen_held_long_ago_is_not_swept_after_one_unknown_probe() {
        use std::os::unix::fs::PermissionsExt;
        let g = Gen::new();
        let lock = g.crash().join(layout::MONITOR_LOCK_NAME);
        std::fs::write(&lock, b"").unwrap();
        // The monitor was seen Held at T0: the stall record's first observation.
        let held = crate::claim::try_claim(&lock).unwrap();
        assert!(sweep_must_skip(&g.crash(), &wall(1_000_000)));
        drop(held);
        // Eleven minutes later one probe reads Unknown.
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&lock).is_ok() {
            return;
        }
        let later = 1_000_000 + UNKNOWN_GRACE_MS + 60_000;
        assert!(
            sweep_must_skip(&g.crash(), &wall(later)),
            "the grace runs from the first Unknown, not from the first Held"
        );
        assert!(sweep_must_skip(
            &g.crash(),
            &wall(later + UNKNOWN_GRACE_MS - 1)
        ));
        assert!(!sweep_must_skip(
            &g.crash(),
            &wall(later + UNKNOWN_GRACE_MS)
        ));
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_future_dated_fresh_claim_beside_an_unknown_lock_still_ends_at_the_unknown_grace() {
        use std::os::unix::fs::PermissionsExt;
        let g = Gen::new();
        let lock = g.crash().join(layout::MONITOR_LOCK_NAME);
        std::fs::write(&lock, b"").unwrap();
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&lock).is_ok() {
            return;
        }
        let claim = g.crash().join(layout::DUMP_CLAIM_NAME);
        std::fs::write(&claim, b"").unwrap();
        let f = std::fs::File::options().write(true).open(&claim).unwrap();
        f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(86_400))
            .unwrap();
        drop(f);
        assert!(sweep_must_skip(&g.crash(), &wall(1_000_000)));
        assert!(sweep_must_skip(
            &g.crash(),
            &wall(1_000_000 + UNKNOWN_GRACE_MS - 1)
        ));
        assert!(!sweep_must_skip(
            &g.crash(),
            &wall(1_000_000 + UNKNOWN_GRACE_MS)
        ));
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_readable_probe_between_two_unknowns_starts_the_grace_over() {
        use std::os::unix::fs::PermissionsExt;
        let g = Gen::new();
        let lock = g.crash().join(layout::MONITOR_LOCK_NAME);
        std::fs::write(&lock, b"").unwrap();
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&lock).is_ok() {
            return;
        }
        // A transient Unknown at T0, then readable probes (a held lock), then
        // another Unknown eleven minutes on: that one is a new stretch.
        assert!(sweep_must_skip(&g.crash(), &wall(1_000_000)));
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
        let held = crate::claim::try_claim(&lock).unwrap();
        let later = 1_000_000 + UNKNOWN_GRACE_MS + 60_000;
        assert!(sweep_must_skip(&g.crash(), &wall(later - 1)));
        drop(held);
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert!(sweep_must_skip(&g.crash(), &wall(later)));
        assert!(!sweep_must_skip(
            &g.crash(),
            &wall(later + UNKNOWN_GRACE_MS)
        ));
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_that_read_unknown_during_the_wait_is_released_not_deleted_later() {
        use std::os::unix::fs::PermissionsExt;
        let g = Gen::new();
        let lock = g.crash().join(layout::MONITOR_LOCK_NAME);
        std::fs::write(&lock, b"").unwrap();
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&lock).is_ok() {
            return;
        }
        assert_eq!(state_at(&g.crash(), &wall(1_000_000)), WriterState::Unknown);
        // By the discard the lock reads Free (and a dump may have been published
        // meanwhile): the earlier sighting still forces a release.
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(discard_mode(&pending(&g)), DiscardMode::Release);
    }

    #[test]
    fn a_stale_stall_file_does_not_defeat_the_remembered_record() {
        let g = Gen::new();
        let claim = g.crash().join(layout::DUMP_CLAIM_NAME);
        let _held = crate::claim::try_claim(&claim).unwrap();
        // A stored record dated far in the future (a clock step back); the volume
        // then refuses to replace it, so the fresh record is only remembered.
        let now = wall(1_000_000);
        let mut future = now.clone();
        future.ms += 3_600_000;
        store::write_stall(
            &g.crash(),
            &StallRecord {
                first: future.clone(),
                progress: None,
                changed: future,
            },
        )
        .unwrap();
        let path = g.crash().join(layout::recover_stall_name("wall"));
        remember(
            &path,
            &StallRecord {
                first: now.clone(),
                progress: None,
                changed: now.clone(),
            },
        );
        // The remembered record is the observation, so the ceiling is reached.
        assert_eq!(state_at(&g.crash(), &wall(1_030_000)), WriterState::Stalled);
        forget(&path);
    }
}
