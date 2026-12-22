//
//  liveness.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Which sessions died, and the bookkeeping around recovering them: the pending
//! scan, marker and heartbeat rules, the recovery claim, attempt counting,
//! discarding and the orphan sweep.
//!
//! Everything about a generation that is not captured data lives in its `crash/`
//! directory (`layout`): the liveness marker, lock and heartbeat, the recovery
//! claim and its attempt counter, and the crash evidence.

use std::path::{Path, PathBuf};

use bugsee_evidence::layout::{self, GenerationId};

use crate::claim::ClaimOutcome;
use crate::panic_info::PanicInfo;
use crate::session::Session;

use super::resolve::{resolve, resolve_dir, ResolvedEvidence};
use super::PendingSession;

/// How many peers found live (`Held`) one scan probes before it stops looking.
/// They do not spend the `limit * 16` candidate slots, so a crowd of live peers
/// (after a backwards clock step they may carry later ids than any crashed
/// generation) cannot push a crashed generation out of the bounded scan, and
/// this cap keeps that scan itself bounded.
const HELD_PROBE_CAP: usize = 1024;

#[cfg(test)]
thread_local! {
    /// Test override of the cap, so a test needs a handful of peers, not 1024.
    pub(super) static HELD_CAP_FOR_TEST: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

/// How many `Held` peers a scan probes before it stops. Only the bounded (launch
/// path) scan has a cap: the worker's pass (`limit == usize::MAX`) must reach every
/// marker, or a crash behind that many newer live peers would never be recovered.
fn held_cap(limit: usize) -> usize {
    if limit == usize::MAX {
        return usize::MAX;
    }
    #[cfg(test)]
    if let Some(cap) = HELD_CAP_FOR_TEST.with(|c| c.get()) {
        return cap;
    }
    HELD_PROBE_CAP
}

/// Find prior generations other than `own` whose liveness marker survived, i.e.
/// that ended abnormally. `own` is the caller's generation (`None` when it has
/// none): the only one excluded, since an order filter on ids would postpone a
/// dead generation stamped after a backwards clock step for as long as the clock
/// lags.
///
/// A surviving marker whose owning process is **still alive** is skipped: with a
/// shared data dir, a concurrently-running peer has a live marker that is *not* a
/// crash. Its marker is left in place for a future launch to recover once the
/// peer is gone.
pub fn find_pending(data_dir: &Path, own: Option<GenerationId>) -> Vec<PendingSession> {
    find_pending_bounded(data_dir, own, usize::MAX)
}

/// Like [`find_pending`], for the launch path: newest generation first, and
/// bounded in what it probes. Every generation directory NAME is read (cheap, and
/// the newest cannot be known without reading them all: `readdir` order is not
/// generation order), those without a liveness marker are dropped (a clean exit
/// or a released session is neither probed nor counted), the rest sorted, and only
/// then are locks probed: the newest `limit` pending sessions, plus up to `limit`
/// older ones that already have a recovery-attempt counter. The latter keep a
/// session that faults during recovery itself moving toward
/// `MAX_RECOVERY_ATTEMPTS`, instead of being starved by the newer sessions each
/// failed recovery leaves behind. At most `limit * 16` candidates are probed, and
/// a peer whose lock is `Held` is skipped on a cap of its own
/// ([`HELD_PROBE_CAP`]) instead. The unbounded pass ([`find_pending`]) has no cap
/// on either.
pub fn find_pending_bounded(
    data_dir: &Path,
    own: Option<GenerationId>,
    limit: usize,
) -> Vec<PendingSession> {
    let mut pending = Vec::new();
    let read = match std::fs::read_dir(layout::generations_dir(data_dir)) {
        Ok(r) => r,
        Err(_) => return pending,
    };
    let self_pid = std::process::id();
    let mut candidates: Vec<GenerationId> = Vec::new();
    for entry in read.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(id) = GenerationId::parse(&name) else {
            continue;
        };
        if Some(id) != own && Session::marker_path(data_dir, id).exists() {
            candidates.push(id);
        }
    }
    candidates.sort_unstable_by(|a, b| b.cmp(a));
    let slots = limit.saturating_mul(16);
    let held_cap = held_cap(limit);
    let mut retried = Vec::new();
    let (mut fresh, mut retries) = (0usize, 0usize);
    let (mut spent, mut held) = (0usize, 0usize);
    for id in candidates {
        if (fresh >= limit && retries >= limit) || spent >= slots || held >= held_cap {
            break;
        }
        let generation_dir = layout::generation_dir(data_dir, id);
        let crash = layout::crash_dir(&generation_dir);
        let retrying = attempts_path(&crash).exists();
        if (retrying && retries >= limit) || (!retrying && fresh >= limit) {
            spent += 1;
            continue;
        }
        match liveness(&crash, self_pid) {
            Liveness::Held => {
                held += 1;
                continue;
            }
            Liveness::Alive => {
                spent += 1;
                continue;
            }
            Liveness::Dead => spent += 1,
        }
        let ev = resolve_dir(&generation_dir);
        let session = PendingSession {
            generation: id,
            generation_dir: ev.generation_dir,
            minidump: ev.minidump,
            crash_info: ev.crash_info,
            panic_info: ev.panic_info,
        };
        if retrying {
            retries += 1;
            retried.push(session);
        } else {
            fresh += 1;
            pending.push(session);
        }
    }
    // Sessions already tried come FIRST. If recovering the newest keeps killing
    // the process, each death leaves another newer session behind and the older
    // one would never get its next attempt counted (and never be queued, or
    // abandoned at the cap).
    retried.extend(pending);
    retried
}

/// The recovery-attempt-counter path in a generation's `crash/` directory.
pub(super) fn attempts_path(crash: &Path) -> PathBuf {
    crash.join(layout::RECOVER_ATTEMPTS_NAME)
}

/// Give back the attempt [`bump_attempts`] just counted, for a session that was
/// refused for a reason that says nothing about its evidence (the launch path had
/// no queue room), so such refusals cannot use up `MAX_RECOVERY_ATTEMPTS`.
pub fn undo_attempt(_data_dir: &Path, pending: &PendingSession) {
    let path = attempts_path(&pending.crash_dir());
    let current = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    if current <= 1 {
        let _ = std::fs::remove_file(&path);
    } else {
        let _ = std::fs::write(&path, (current - 1).to_string());
    }
}

/// What the liveness rules say about a generation whose marker survives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Liveness {
    /// Its session ended abnormally.
    Dead,
    /// A peer is alive, by the heartbeat, the pid or a launch in progress.
    Alive,
    /// A peer is alive and holds its liveness lock.
    Held,
}

/// Whether the generation whose `crash/` directory is `crash` has ended
/// abnormally (its marker is assumed to exist).
///
/// A session whose `alive.bgslock` exists is arbitrated by that OS lock: held means
/// a live process (in any pid namespace), free means it died. The marker's pid is
/// not consulted, since it is only meaningful inside the writer's own pid
/// namespace and can be reused. Otherwise (no lock file, or the filesystem cannot
/// say) the marker is judged by [`legacy_marker_is_dead`].
pub(super) fn liveness(crash: &Path, self_pid: u32) -> Liveness {
    let marker = crash.join(layout::ALIVE_NAME);
    let lock = crash.join(layout::ALIVE_LOCK_NAME);
    if lock.exists() {
        match crate::claim::probe(&lock) {
            crate::claim::Probe::Held => return Liveness::Held,
            // A launching session locks BEFORE it writes its pid, and a marker
            // still empty and fresh may be one that is between creating the lock
            // file and locking it.
            crate::claim::Probe::Free => {
                return if marker_is_empty(&marker) && marker_is_fresh(&marker) {
                    Liveness::Alive
                } else {
                    Liveness::Dead
                };
            }
            // No lock file after all (it vanished since `exists`, e.g. a session
            // without kernel locks removing it), or the filesystem cannot say:
            // that is not evidence of death. Use the heartbeat / pid.
            crate::claim::Probe::Vanished | crate::claim::Probe::Unknown => {}
        }
    }
    if legacy_marker_is_dead(&marker, self_pid) {
        Liveness::Dead
    } else {
        Liveness::Alive
    }
}

fn session_is_crashed(crash: &Path, self_pid: u32) -> bool {
    liveness(crash, self_pid) == Liveness::Dead
}

/// Claim a pending session for recovery, so that of several processes sharing the
/// data directory exactly one recovers it. The claim lives in the generation's
/// `crash/` directory and is released when the returned guard drops.
///
/// Lenient (see [`crate::claim::try_claim_lenient`]): a full or read-only
/// directory cannot take a claim file, and that is exactly when a stranded crash
/// most needs recovering. `None` if a peer holds the claim or has already
/// recovered the session; `Some(None)` means proceed without a claim.
///
/// Never re-creates a directory a peer has just deleted: an absent marker or
/// `crash/` directory answers `None`.
pub fn claim_pending(
    _data_dir: &Path,
    pending: &PendingSession,
) -> Option<Option<crate::claim::Claim>> {
    let crash = pending.crash_dir();
    let marker = crash.join(layout::ALIVE_NAME);
    if !marker.exists() {
        return None;
    }
    let claim = match crate::claim::try_claim_cause(&crash.join(layout::RECOVER_LOCK_NAME)) {
        ClaimOutcome::Got(claim) => Some(claim),
        ClaimOutcome::Held => return None,
        // The directory vanished since the check: a peer deleted the session.
        ClaimOutcome::Unavailable(cause) if cause.is_missing_parent() => return None,
        ClaimOutcome::Unavailable(_) => None,
    };
    // The listing that produced `pending` may be stale: a peer that held this
    // claim before us can have recovered and discarded the session in between
    // (its claim released, the marker gone). Recovering it now would deliver a
    // phantom second report for it. The marker is removed first by `discard`, so
    // its absence, re-checked while holding the claim, is conclusive.
    //
    // It also re-evaluates liveness under the claim: between the scan and now a
    // launching session may have finished taking its lock (the scan saw it free,
    // then the pid appeared), and a live session must not be torn down.
    (marker.exists() && session_is_crashed(&crash, std::process::id())).then_some(claim)
}

/// How long a generation directory must have been untouched before the orphan
/// sweep considers it. A directory with no marker may be one that is being created
/// (the directory exists before its marker), so this only reduces churn:
/// correctness rests on the lock and the marker re-check.
const SWEEP_GRACE: std::time::Duration = std::time::Duration::from_secs(30);

/// Whether `dir` was modified within [`SWEEP_GRACE`]. A modification time later
/// than now counts as long ago (a skewed server clock can start a sweep early,
/// which costs a creator one restart at worst, never a lost session).
fn touched_recently(dir: &Path) -> bool {
    std::fs::metadata(dir)
        .and_then(|m| m.modified())
        .map(|t| t.elapsed().is_ok_and(|age| age < SWEEP_GRACE))
        .unwrap_or(false)
}

/// Reap generations that no longer have a liveness marker (already recovered,
/// cleanly shut down, or released), and the health leftovers of those. Bounds
/// unbounded disk growth from clean-exit generations and crash-interrupted
/// discards (DESIGN.md §5).
///
/// **Never removes a live generation.** A generation is removed only if it is not
/// `own`, has no marker, no out-of-process writer is at work in it (a held
/// `monitor.bgslock` or `dump_claim.bgsmeta`, a young `monitor_start.bgsmeta`, a
/// fresh empty claim; a lock that reads `Unknown` waits out a grace period), has
/// not been touched for [`SWEEP_GRACE`] and its liveness lock can be taken (a
/// `Held` lock is a live peer). The order is: take the lock,
/// rename the directory to a `.gc` name, re-check the marker inside it (renaming
/// back if a non-empty one appeared), then remove it. A late creator's next step
/// then fails on its vanished parent and restarts with a fresh id. On Windows the
/// lock is released just before the rename, since a lock file held open cannot be
/// renamed or removed.
///
/// A disk so full that the lock file cannot be created takes no lock (no live
/// creator can hold one there): the sweep then frees only the contents of
/// `parts/`, and leaves the small shell to a later locked sweep.
pub fn gc_orphans(data_dir: &Path, own: Option<GenerationId>) {
    let alive = |id: GenerationId| Session::marker_path(data_dir, id).exists();
    if let Ok(read) = std::fs::read_dir(layout::generations_dir(data_dir)) {
        for entry in read.flatten() {
            if crate::crash_flush::is_dying() {
                return;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            // A sweep's own transient name, left by one that did not finish.
            if let Some(id) = name
                .strip_suffix(layout::GC_SUFFIX)
                .and_then(GenerationId::parse)
            {
                finish_sweep(data_dir, id);
                continue;
            }
            let Some(id) = GenerationId::parse(&name) else {
                continue;
            };
            if Some(id) == own || alive(id) {
                continue;
            }
            // A writer other than the dead session may still be at work in the
            // directory (a monitor finishing its dump, a helper): leave it alone.
            let crash = layout::crash_dir(&layout::generation_dir(data_dir, id));
            if super::writers::sweep_must_skip(&crash, &bugsee_evidence::bootclock::Stamp::now()) {
                continue;
            }
            sweep(data_dir, id);
        }
    }
    crate::health::gc(data_dir, own, alive);
}

/// The marker inside `dir` is a session's: non-empty (or unreadable, which is kept
/// as evidence). An empty one is the leftover of a creator that restarts.
fn has_session_marker(dir: &Path) -> bool {
    // Only a missing or empty marker means "none": a read that failed for another
    // reason (`EMFILE`, `EACCES`, `EIO`) is not known to be empty, and the caller
    // then keeps the evidence rather than deleting it.
    match std::fs::read(layout::crash_dir(dir).join(layout::ALIVE_NAME)) {
        Ok(b) => !b.is_empty(),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

#[cfg(test)]
type Hook = std::cell::RefCell<Option<Box<dyn Fn(&Path)>>>;

#[cfg(test)]
thread_local! {
    /// Test hook: runs once the sweep holds the lock and before it renames, with
    /// the generation directory, so a test can play a creator that gets in late.
    pub(super) static AFTER_CLAIM: Hook = const { std::cell::RefCell::new(None) };
    /// Test hook: runs after the rename to `.gc`, with the generation's own path,
    /// so a test can play a second sweep that restores the directory first.
    pub(super) static AFTER_RENAME: Hook = const { std::cell::RefCell::new(None) };
}

/// Remove generation `id`, if nobody can be using it.
fn sweep(data_dir: &Path, id: GenerationId) {
    let dir = layout::generation_dir(data_dir, id);
    let crash = layout::crash_dir(&dir);
    if touched_recently(&dir) || touched_recently(&crash) {
        return;
    }
    // A leftover `.gc` of this id is `finish_sweep`'s to settle first.
    if layout::gc_dir(data_dir, id).exists() {
        return;
    }
    // A generation with no `crash/` takes the same path as any other: the sweeper
    // makes the directory and locks there, so a creator resuming later either finds
    // it and fails its lock as `Held`, or loses its parent to the rename.
    // (`create_dir`, not `create_dir_all`: a generation another sweeper or a
    // restarting creator just removed is not ours to bring back.)
    if let Err(e) = std::fs::create_dir(&crash).or_else(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            Ok(())
        } else {
            Err(e)
        }
    }) {
        if is_out_of_space(&e) {
            clear_parts(&dir);
        }
        return;
    }
    let lock_path = crash.join(layout::ALIVE_LOCK_NAME);
    // Whether the sweep's own claim creates the lock file: if it then finds a
    // session in the directory it hands back, that file must not stay behind, free,
    // for peers to read as "that session died".
    let lock_preexisted = lock_path.exists();
    let claim = match crate::claim::try_claim_cause(&lock_path) {
        ClaimOutcome::Got(claim) => claim,
        // A live peer.
        ClaimOutcome::Held => return,
        ClaimOutcome::Unavailable(cause) => {
            // No live creator can hold a lock that does not exist and cannot be
            // created: only then is an unlocked sweep safe. Any other cause (a
            // permission failure on an existing file, a per-process descriptor
            // limit) may hide a live holder.
            if !cause.existed && cause.is_out_of_space() {
                clear_parts(&dir);
            }
            return;
        }
    };
    // The identity of the lock file we hold, so a cleanup at a path never removes
    // another file that has since taken that name.
    let ident = lock_identity(&lock_path);
    #[cfg(test)]
    AFTER_CLAIM.with(|h| {
        if let Some(hook) = h.borrow().as_ref() {
            hook(&dir);
        }
    });
    let gc = layout::gc_dir(data_dir, id);
    // Windows cannot rename a directory with an open file in it.
    #[cfg(windows)]
    drop(claim);
    if std::fs::rename(&dir, &gc).is_err() {
        // The directory stays where it was (a leftover `.gc` in the way, say). A
        // marker may still appear in it, so the lock file we made goes.
        // A free lock beside a marker reads as "that session died", so it goes even
        // when a marker has appeared. On Unix the identity check and the creator's
        // own re-check after locking make that safe; Windows has neither, so there a
        // lock file is not unlinked once a marker exists (a creator may have it open).
        let marker_seen = layout::crash_dir(&dir).join(layout::ALIVE_NAME).exists();
        if !lock_preexisted && (cfg!(unix) || !marker_seen) {
            remove_lock_if_ours(&lock_path, ident);
        }
        return;
    }
    #[cfg(test)]
    AFTER_RENAME.with(|h| {
        if let Some(hook) = h.borrow().as_ref() {
            hook(&dir);
        }
    });
    // The marker, re-checked inside the renamed directory, where no creator can
    // add one any more.
    if has_session_marker(&gc) {
        let lock_in = |d: &Path| layout::crash_dir(d).join(layout::ALIVE_LOCK_NAME);
        // A free lock file beside a live marker reads as "that session died",
        // whether or not the sweep made it. Unix: our claim is still held, so the
        // file is the one we hold. Windows: the claim was dropped before the
        // rename, so only a free file goes.
        #[cfg(not(windows))]
        let _ = std::fs::remove_file(lock_in(&gc));
        #[cfg(windows)]
        if lock_in(&gc).exists() {
            crate::claim::remove_if_free(&lock_in(&gc));
        }
        let _ = std::fs::rename(&gc, &dir);
        // Another sweep may have restored the directory first (`finish_sweep` leaves
        // a lock that is held, ours): the file is then under the original name.
        remove_lock_if_ours(&lock_in(&dir), ident);
        return;
    }
    let _ = std::fs::remove_dir_all(&gc);
    // Another sweep may have restored the directory under its own name while we
    // were between the rename and this check (its `finish_sweep` cannot take a
    // lock this sweep still holds): the file we made is then under the original
    // name, and must go before we let go of it.
    // (After a removal with no marker the lock is in the removed tree already, or
    // the directory was restored by another sweep: the check is by identity.)
    remove_lock_if_ours(&lock_path, ident);
    #[cfg(not(windows))]
    drop(claim);
}

/// The `(device, inode)` of the file at `path`, where the OS has such a thing.
fn lock_identity(path: &Path) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Remove the lock file at `path` only if it is still the file identified by
/// `ident` (taken while we held it): a replacement session that reused the name
/// keeps its own. Where there is no identity (Windows, where the sweep has let go
/// of its claim before the rename) the file goes only if it is free.
fn remove_lock_if_ours(path: &Path, ident: Option<(u64, u64)>) {
    if ident.is_some() {
        if lock_identity(path) == ident {
            let _ = std::fs::remove_file(path);
        }
    } else {
        // No identity (Windows, where the claim is already dropped): take the file
        // away only if it is there and nobody holds it, so a replacement session's
        // lock stays and no file is made just to be removed.
        if path.exists() {
            crate::claim::remove_if_free(path);
        }
    }
}

/// Finish a sweep that was cut short: a `.gc` directory left over.
fn finish_sweep(data_dir: &Path, id: GenerationId) {
    let gc = layout::gc_dir(data_dir, id);
    if has_session_marker(&gc) {
        // Renamed away from under a session that did not take its lock. A free
        // lock file in it may be the interrupted sweep's own, and would read as
        // "that session died" beside the live marker: take it away (a lock that
        // is held is the session's, and `remove_if_free` leaves it).
        let lock = layout::crash_dir(&gc).join(layout::ALIVE_LOCK_NAME);
        if lock.exists() {
            crate::claim::remove_if_free(&lock);
        }
        let original = layout::generation_dir(data_dir, id);
        if std::fs::rename(&gc, &original).is_err() && original.exists() {
            // The name is taken again. A directory with a `crash/` was rebuilt by the
            // session itself (`ensure_marker` makes it): the leftover is that session's
            // first moments and goes. Otherwise it is another incarnation's evidence:
            // it moves to the next free id of the process, where recovery finds it like
            // any session, or stays if none is free.
            if layout::crash_dir(&original).is_dir() {
                let _ = std::fs::remove_dir_all(&gc);
            } else if touched_recently(&original) {
                // A bare directory made moments ago is most likely the live session
                // rebuilding: leave the leftover for a later pass to settle.
            } else {
                for k in 1..=16u64 {
                    let Some(ms) = id.ms.checked_add(k) else {
                        break;
                    };
                    let next = layout::GenerationId { ms, pid: id.pid };
                    let target = layout::generation_dir(data_dir, next);
                    if !target.exists()
                        && !layout::gc_dir(data_dir, next).exists()
                        && !crate::health::has_record(data_dir, next)
                        && std::fs::rename(&gc, &target).is_ok()
                    {
                        break;
                    }
                }
            }
        }
    } else {
        let _ = std::fs::remove_dir_all(&gc);
    }
}

/// Remove only the contents of a generation's `parts/`, the bulk of its bytes.
fn clear_parts(generation_dir: &Path) {
    let Ok(read) = std::fs::read_dir(layout::parts_dir(generation_dir)) else {
        return;
    };
    for entry in read.flatten() {
        let path = entry.path();
        let _ = if entry.file_type().is_ok_and(|t| t.is_dir()) {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
    }
}

fn is_out_of_space(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
    )
}

/// Increment and return a pending session's recovery-attempt count. Bumped
/// **before** each attempt so a pending that repeatedly panics the build/assemble
/// path (a corrupt-parts poison pill) still converges to the cap and is abandoned
/// instead of re-running — and aborting the whole recovery loop — every launch.
pub fn bump_attempts(_data_dir: &Path, pending: &PendingSession) -> u32 {
    let path = attempts_path(&pending.crash_dir());
    let next = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0)
        .saturating_add(1);
    let _ = std::fs::write(&path, next.to_string());
    next
}

/// How recently a lock-less session's heartbeat file must have been touched for
/// the session to count as alive. Generous because network filesystems cache file
/// attributes (Linux NFS `acregmax` defaults to 60 s), so a live beat can look much
/// older than it is.
pub(super) const HEARTBEAT_STALE: std::time::Duration = std::time::Duration::from_secs(180);

/// The heartbeat file beside a marker. A session that could not take a lock (the
/// filesystem rejects them) keeps one, as does any session whose data directory
/// was wiped under it: it is touched every couple of seconds.
pub(crate) fn heartbeat_path(marker: &Path) -> PathBuf {
    marker.with_file_name(layout::ALIVE_BEAT_NAME)
}

/// Whether a marker with no usable lock beside it (a session on a filesystem
/// without locks, or one whose data directory was wiped under it) is a crashed session rather than a live peer.
///
/// A fresh heartbeat file means alive, whatever pid the marker names: that is the
/// only signal that works across pid namespaces when there are no locks. Without
/// one, the recorded pid is probed, which is only meaningful within one pid
/// namespace. A crash is therefore recovered only once the heartbeat has gone
/// quiet for [`HEARTBEAT_STALE`] (three minutes; a restart faster than that defers recovery to a
/// later launch).
fn legacy_marker_is_dead(marker: &Path, self_pid: u32) -> bool {
    // A beat whose age cannot be established (a modification time in the future:
    // the file server's clock runs ahead of ours) counts as fresh, like
    // `marker_is_fresh`: only a beat demonstrably quiet condemns a session.
    if std::fs::metadata(heartbeat_path(marker))
        .and_then(|m| m.modified())
        .is_ok_and(|t| t.elapsed().map(|age| age < HEARTBEAT_STALE).unwrap_or(true))
    {
        return false;
    }
    let owner = std::fs::read_to_string(marker).unwrap_or_default();
    let owner = owner.trim();
    if owner.is_empty() {
        // Present but not yet populated: `Session::begin` creates the marker
        // (exclusively) and writes the pid a moment later, so a peer launching
        // concurrently can observe this empty window. Skip only while the
        // marker is FRESH. An empty marker older than the grace window is a
        // session that died in the create-to-write gap (or whose pid write failed
        // on a full disk); recover it so its crash is surfaced and its
        // generation reclaimed instead of being re-scanned on every launch.
        return !marker_is_fresh(marker);
    }
    match owner.parse::<u32>() {
        // Our own pid is never skipped (a live process cannot share our pid, so a
        // marker bearing it is a dead prior incarnation).
        Ok(pid) => pid == self_pid || !crate::process::is_alive(pid),
        // Non-empty but unparseable content: the owner is gone.
        Err(_) => true,
    }
}

fn marker_is_empty(marker: &Path) -> bool {
    std::fs::read_to_string(marker).is_ok_and(|s| s.trim().is_empty())
}

/// Grace window for an empty (pid-not-yet-written) liveness marker: a launching
/// peer writes its pid within microseconds of the O_EXCL create, so a marker
/// still empty after this is a dead session, not a live peer mid-launch.
const EMPTY_MARKER_GRACE: std::time::Duration = std::time::Duration::from_secs(30);

/// Whether `marker` was last modified within [`EMPTY_MARKER_GRACE`] of now (so it
/// could still be a peer that just created it). An unreadable/absent or
/// future-dated mtime is treated as fresh — the conservative choice never
/// disturbs a possibly-live peer.
fn marker_is_fresh(marker: &Path) -> bool {
    std::fs::metadata(marker)
        .and_then(|m| m.modified())
        .map(|modified| {
            modified
                .elapsed()
                .map(|age| age < EMPTY_MARKER_GRACE)
                .unwrap_or(true)
        })
        .unwrap_or(true)
}

/// What [`discard_with`] does with a session's on-disk state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscardMode {
    /// Settle the health record, then remove the marker, heartbeat, attempt
    /// counter and the generation directory: the evidence is spent. This is what
    /// [`discard`] does.
    Delete,
    /// Settle the health record and remove the marker, heartbeat and attempt
    /// counter, so the session is neither recovered nor delivered twice, but
    /// **keep** the generation directory, for a writer that may still be alive.
    /// [`gc_orphans`] collects the directory once no writer holds its liveness
    /// lock.
    Release,
    /// Leave everything in place (marker, heartbeat, evidence, the live health
    /// record), write no finished health record, and give back the attempt that
    /// [`bump_attempts`] counted, so the session is found again by the next scan.
    /// The caller must have bumped in the same pass: this decrements whatever the
    /// counter holds.
    Defer,
}

/// Remove a recovered session's on-disk state. The liveness marker is removed
/// **first**: a crash between the steps then leaks a generation directory (later
/// collected by [`gc_orphans`]) rather than leaving a marker that would re-recover
/// a phantom empty report or duplicate the already-delivered one.
///
/// Equivalent to [`discard_with`] with [`DiscardMode::Delete`].
pub fn discard(data_dir: &Path, pending: &PendingSession) {
    discard_with(data_dir, pending, DiscardMode::Delete);
}

/// Discard a session whose evidence is spent, in the mode its writers allow:
/// [`DiscardMode::Delete`] if no out-of-process writer is, or may be, alive in
/// it, otherwise [`DiscardMode::Release`], which settles the session and keeps the
/// evidence directory for [`gc_orphans`]. This is what every post-decision site
/// uses (delivery, a report dropped by `before_send` or a blacklist, a duplicate,
/// the attempts cap).
pub fn settle(data_dir: &Path, pending: &PendingSession) {
    discard_with(data_dir, pending, super::writers::discard_mode(pending));
}

/// [`discard`] with a choice of what is kept; see [`DiscardMode`].
pub fn discard_with(data_dir: &Path, pending: &PendingSession, mode: DiscardMode) {
    if mode == DiscardMode::Defer {
        undo_attempt(data_dir, pending);
        return;
    }
    // The session's health record is settled here, whatever became of its report
    // (delivered, deduplicated, dropped by `before_send`): the session crashed
    // either way. Callers hold the recovery claim, and `discard` runs only once
    // the evidence is spent, so this is the one place a dead session is counted;
    // the finished record is written before the marker goes (see `health`).
    crate::health::finalize_dead(
        data_dir,
        pending.generation,
        dead_status(pending),
        crate::health::last_activity(&pending.generation_dir),
    );
    let crash = pending.crash_dir();
    let _ = std::fs::remove_file(crash.join(layout::ALIVE_NAME));
    let _ = std::fs::remove_file(crash.join(layout::ALIVE_BEAT_NAME));
    let _ = std::fs::remove_file(attempts_path(&crash));
    if mode == DiscardMode::Delete {
        remove_all_but_claim(pending);
    }
}

/// Remove everything of the generation except `crash/recover.bgslock`, which the
/// caller may hold open: Windows cannot remove a file that is open. The lock file
/// is removed too when nobody holds it; otherwise [`collect_remainder`] (after the
/// caller has dropped its claim) or the orphan sweep takes what is left.
fn remove_all_but_claim(pending: &PendingSession) {
    let crash = pending.crash_dir();
    if let Ok(read) = std::fs::read_dir(&pending.generation_dir) {
        for entry in read.flatten() {
            let path = entry.path();
            if path == crash {
                continue;
            }
            let _ = if entry.file_type().is_ok_and(|t| t.is_dir()) {
                std::fs::remove_dir_all(&path)
            } else {
                std::fs::remove_file(&path)
            };
        }
    }
    if let Ok(read) = std::fs::read_dir(&crash) {
        for entry in read.flatten() {
            if entry.file_name() == layout::RECOVER_LOCK_NAME {
                continue;
            }
            let path = entry.path();
            let _ = if entry.file_type().is_ok_and(|t| t.is_dir()) {
                std::fs::remove_dir_all(&path)
            } else {
                std::fs::remove_file(&path)
            };
        }
    }
    let lock = crash.join(layout::RECOVER_LOCK_NAME);
    if lock.exists() {
        crate::claim::remove_if_free(&lock);
    }
    let _ = std::fs::remove_dir(&crash);
    let _ = std::fs::remove_dir(&pending.generation_dir);
}

/// Remove what [`discard_with`] left of a deleted generation because the caller
/// held the recovery claim: the claim's own file and the empty directories. The
/// caller drops its claim first. Does nothing while the generation has a marker,
/// and only removes empty directories, so it can never take a generation's data.
pub fn collect_remainder(pending: &PendingSession) {
    let crash = pending.crash_dir();
    if crash.join(layout::ALIVE_NAME).exists() {
        return;
    }
    // Through a claim of its own, like the rest: a peer that holds it (the lenient
    // path) keeps its lock on this file.
    let lock = crash.join(layout::RECOVER_LOCK_NAME);
    if lock.exists() {
        crate::claim::remove_if_free(&lock);
    }
    let _ = std::fs::remove_dir(&crash);
    let _ = std::fs::remove_dir(&pending.generation_dir);
}

/// How a dead session ended: `Crashed` when the crash handlers left evidence (a
/// native signal, a minidump or an uncaught panic's snapshot, the same evidence
/// [`super::build_report`] reports as a crash), `Abnormal` when the process just
/// vanished (SIGKILL, OOM kill, power loss).
pub(super) fn dead_status(pending: &PendingSession) -> crate::health::SessionStatus {
    let evidence = resolve(pending);
    let lone_panic = evidence
        .panic_info
        .as_ref()
        .and_then(|p| PanicInfo::read_from(p))
        .is_some_and(|info| panic_is_recent(&evidence, &info));
    if evidence.minidump.is_some() || evidence.crash_info.is_some() || lone_panic {
        crate::health::SessionStatus::Crashed
    } else {
        crate::health::SessionStatus::Abnormal
    }
}

/// How long after a panic snapshot the session may keep capturing on the app's
/// behalf and still be the one the panic killed: unwinding out of `main` and the
/// recorder's final flush take well under this.
const PANIC_TAIL_MS: i64 = 5_000;

/// How long after a panic snapshot the capture worker alone (its periodic
/// telemetry sample and part rotation, see [`crate::health::last_app_activity`])
/// may keep running and still be the process dying of that panic. Longer than
/// [`PANIC_TAIL_MS`] because on Windows an aborting panic ends in a fast-fail
/// that has been seen to take about ten seconds to finish the process, and the
/// worker runs throughout. Not unbounded: a session that sat idle for this long
/// after a panic it survived (caught by foreign code) was not killed by it.
const PANIC_WORKER_TAIL_MS: i64 = 30_000;

/// Whether a panic snapshot with no native crash beside it can be what ended
/// this session. A snapshot is written for every panic and deleted only when a
/// boundary of ours catches it (or the hook reports a worker-thread panic), so
/// one left by a panic the app survived, caught by a foreign `catch_unwind`, is
/// still there when the process is later SIGKILLed. A session that kept
/// capturing long after the snapshot was not killed by it. A slow unwind keeps
/// the worker capturing too, so the recorder marks that case explicitly
/// ([`crate::panic_info::PANIC_UNWINDING_NAME`]) and the clock only decides when
/// there is no such mark.
///
/// The clock has two tiers, because the two kinds of later writes prove
/// different things. Capture the app drove (a log, an event, a network record, a
/// user trace, the scope) means app code ran after the panic: it survived it,
/// after [`PANIC_TAIL_MS`]. The capture worker's own periodic telemetry sample
/// only means the process was still alive, which a slow death also is, so it
/// takes the longer [`PANIC_WORKER_TAIL_MS`].
pub(super) fn panic_is_recent(evidence: &ResolvedEvidence, info: &PanicInfo) -> bool {
    // The recorder was dropped while unwinding from a panic: the process died of
    // it, however long the unwind took.
    if evidence
        .crash_dir()
        .join(crate::panic_info::PANIC_UNWINDING_NAME)
        .exists()
    {
        return true;
    }
    if info.timestamp == 0 {
        return true;
    }
    let within = |last: Option<i64>, tail: i64| last.is_none_or(|t| t - info.timestamp <= tail);
    within(
        crate::health::last_app_activity(&evidence.generation_dir),
        PANIC_TAIL_MS,
    ) && within(
        crate::health::last_activity(&evidence.generation_dir),
        PANIC_WORKER_TAIL_MS,
    )
}

#[cfg(test)]
pub(super) fn gc_orphans_sweep_for_test(data_dir: &Path, id: GenerationId) {
    sweep(data_dir, id);
}

#[cfg(test)]
pub(super) fn lock_identity_for_test(path: &Path) -> Option<(u64, u64)> {
    lock_identity(path)
}

#[cfg(test)]
pub(super) fn remove_lock_if_ours_for_test(path: &Path, ident: Option<(u64, u64)>) {
    remove_lock_if_ours(path, ident);
}
