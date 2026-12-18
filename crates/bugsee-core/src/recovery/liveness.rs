//
//  liveness.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Which sessions died, and the bookkeeping around recovering them: the pending
//! scan, marker and heartbeat rules, the recovery claim, attempt counting,
//! discarding and the orphan sweep.

use std::path::{Path, PathBuf};

use crate::panic_info::PanicInfo;

use super::resolve::{resolve, resolve_root, ResolvedEvidence};
use super::PendingSession;

/// Find prior generations (`< current_generation`) whose liveness marker
/// survived — i.e. that ended abnormally.
///
/// A surviving marker whose owning process is **still alive** is skipped: with a
/// shared data dir, a concurrently-running peer (which claimed a lower generation
/// because it launched earlier) has a live marker that is *not* a crash. Its
/// marker is left in place for a future launch to recover once the peer is gone.
pub fn find_pending(data_dir: &Path, current_generation: u64) -> Vec<PendingSession> {
    find_pending_bounded(data_dir, current_generation, usize::MAX)
}

/// Like [`find_pending`], for the launch path: newest generation first, and
/// bounded in what it probes. Every session marker NAME is read (cheap, and the
/// newest cannot be known without reading them all: `readdir` order is not
/// generation order), sorted, and only then are files touched: the newest `limit`
/// pending sessions, plus up to `limit` older ones that already have an
/// `.attempts` sidecar. The latter keep a session that faults during recovery
/// itself moving toward `MAX_RECOVERY_ATTEMPTS`, instead of being starved by the
/// newer sessions each failed recovery leaves behind. At most `limit * 16`
/// candidates are probed.
pub fn find_pending_bounded(
    data_dir: &Path,
    current_generation: u64,
    limit: usize,
) -> Vec<PendingSession> {
    let mut pending = Vec::new();
    let sessions = data_dir.join("sessions");
    let read = match std::fs::read_dir(&sessions) {
        Ok(r) => r,
        Err(_) => return pending,
    };
    let self_pid = std::process::id();
    let mut candidates: Vec<u64> = Vec::new();
    for entry in read.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(gen_str) = name.strip_suffix(".alive") else {
            continue;
        };
        let Ok(generation) = gen_str.parse::<u64>() else {
            continue;
        };
        if generation < current_generation {
            candidates.push(generation);
        }
    }
    candidates.sort_unstable_by(|a, b| b.cmp(a));
    let mut retried = Vec::new();
    let (mut fresh, mut retries) = (0usize, 0usize);
    for generation in candidates.into_iter().take(limit.saturating_mul(16)) {
        if fresh >= limit && retries >= limit {
            break;
        }
        let retrying = attempts_path(data_dir, generation).exists();
        if (retrying && retries >= limit) || (!retrying && fresh >= limit) {
            continue;
        }
        let marker = sessions.join(format!("{generation}.alive"));
        if !session_is_crashed(data_dir, generation, &marker, self_pid) {
            continue;
        }
        let ev = resolve_root(&data_dir.join("parts").join(generation.to_string()));
        let session = PendingSession {
            generation,
            parts_dir: ev.parts_dir,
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

/// Give back the attempt [`bump_attempts`] just counted, for a session that was
/// refused for a reason that says nothing about its evidence (the launch path had
/// no queue room), so such refusals cannot use up `MAX_RECOVERY_ATTEMPTS`.
pub fn undo_attempt(data_dir: &Path, pending: &PendingSession) {
    let path = attempts_path(data_dir, pending.generation);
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

/// Whether the session `generation`, whose marker survives, has ended abnormally.
///
/// A session whose `<gen>.lock` exists is arbitrated by that OS lock: held means a
/// live process (in any pid namespace), free means it died. The marker's pid is
/// not consulted, since it is only meaningful inside the writer's own pid
/// namespace and can be reused. Otherwise (no lock file, or the filesystem cannot
/// say) the marker is judged by [`legacy_marker_is_dead`].
fn session_is_crashed(data_dir: &Path, generation: u64, marker: &Path, self_pid: u32) -> bool {
    let lock = crate::session::Session::lock_path(data_dir, generation);
    if lock.exists() {
        match crate::claim::probe(&lock) {
            crate::claim::Probe::Held => return false,
            // A launching session locks BEFORE it writes its pid, and a marker
            // still empty and fresh may be one that is between creating the lock
            // file and locking it.
            crate::claim::Probe::Free => {
                return !(marker_is_empty(marker) && marker_is_fresh(marker));
            }
            // No lock file after all (it vanished since `exists`, e.g. a session
            // without kernel locks removing it), or the filesystem cannot say:
            // that is not evidence of death. Use the heartbeat / pid.
            crate::claim::Probe::Vanished | crate::claim::Probe::Unknown => {}
        }
    }
    legacy_marker_is_dead(marker, self_pid)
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
    marker.with_extension("beat")
}

/// Whether a marker with no usable lock beside it (written by an older SDK build,
/// or by a session on a filesystem without locks, or one whose data directory was
/// wiped under it) is a crashed session rather than a live peer.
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
        // (O_EXCL) and writes the pid a moment later, so a peer launching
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
    /// counter and the evidence directory: the evidence is spent. This is what
    /// [`discard`] does.
    Delete,
    /// Settle the health record and remove the marker, heartbeat and attempt
    /// counter, so the session is neither recovered nor delivered twice, but
    /// **keep** the evidence directory, for a writer that may still be alive.
    /// Today's [`gc_orphans`] still removes a marker-less evidence directory on
    /// its next pass; guarding it (so a released directory survives while its
    /// writer is alive) is part of the work that first uses this mode.
    Release,
    /// Leave everything in place (marker, heartbeat, evidence, the live health
    /// record), write no finished health record, and give back the attempt that
    /// [`bump_attempts`] counted, so the session is found again by the next scan.
    /// The caller must have bumped in the same pass: this decrements whatever the
    /// counter holds.
    Defer,
}

/// Remove a recovered session's on-disk state. The liveness marker is removed
/// **first**: a crash between the steps then leaks a parts directory (later
/// GC'able via [`gc_orphans`]) rather than leaving a marker that would re-recover
/// a phantom empty report or duplicate the already-delivered one.
///
/// Equivalent to [`discard_with`] with [`DiscardMode::Delete`].
pub fn discard(data_dir: &Path, pending: &PendingSession) {
    discard_with(data_dir, pending, DiscardMode::Delete);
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
        crate::health::newest_mtime(&pending.parts_dir, 3),
    );
    let sessions = data_dir.join("sessions");
    let _ = std::fs::remove_file(sessions.join(format!("{}.alive", pending.generation)));
    let _ = std::fs::remove_file(sessions.join(format!("{}.beat", pending.generation)));
    let _ = std::fs::remove_file(sessions.join(format!("{}.attempts", pending.generation)));
    if mode == DiscardMode::Delete {
        let _ = std::fs::remove_dir_all(&pending.parts_dir);
    }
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

/// How long after a panic snapshot the session may keep writing and still be
/// the one the panic killed: unwinding out of `main` and the recorder's final
/// flush take well under this.
const PANIC_TAIL_MS: i64 = 5_000;

/// Whether a panic snapshot with no native crash beside it can be what ended
/// this session. A snapshot is written for every panic and deleted only when a
/// boundary of ours catches it (or the hook reports a worker-thread panic), so
/// one left by a panic the app survived, caught by a foreign `catch_unwind`, is
/// still there when the process is later SIGKILLed. A session that kept
/// capturing long after the snapshot was not killed by it. A slow unwind keeps
/// the worker capturing too, so the recorder marks that case explicitly
/// ([`crate::panic_info::PANIC_UNWINDING_NAME`]) and the clock only decides when
/// there is no such mark.
pub(super) fn panic_is_recent(evidence: &ResolvedEvidence, info: &PanicInfo) -> bool {
    // The recorder was dropped while unwinding from a panic: the process died of
    // it, however long the unwind took.
    if evidence
        .parts_dir
        .join(crate::panic_info::PANIC_UNWINDING_NAME)
        .exists()
    {
        return true;
    }
    match crate::health::newest_mtime(&evidence.parts_dir, 3) {
        Some(last) => info.timestamp == 0 || last - info.timestamp <= PANIC_TAIL_MS,
        None => true,
    }
}

/// The recovery-attempt-counter sidecar path for a generation.
pub(super) fn attempts_path(data_dir: &Path, generation: u64) -> PathBuf {
    data_dir
        .join("sessions")
        .join(format!("{generation}.attempts"))
}

/// Increment and return a pending session's recovery-attempt count. Bumped
/// **before** each attempt so a pending that repeatedly panics the build/assemble
/// path (a corrupt-parts poison pill) still converges to the cap and is abandoned
/// instead of re-running — and aborting the whole recovery loop — every launch.
pub fn bump_attempts(data_dir: &Path, pending: &PendingSession) -> u32 {
    let path = attempts_path(data_dir, pending.generation);
    let next = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0)
        .saturating_add(1);
    let _ = std::fs::write(&path, next.to_string());
    next
}

/// Claim a pending session for recovery, so that of several processes sharing the
/// data directory exactly one recovers it. The claim lives beside the liveness
/// marker and is released when the returned guard drops.
///
/// Lenient (see [`crate::claim::try_claim_lenient`]): a full or read-only
/// directory cannot take a claim file, and that is exactly when a stranded crash
/// most needs recovering. `None` if a peer holds the claim or has already
/// recovered the session; `Some(None)` means proceed without a claim.
pub fn claim_pending(
    data_dir: &Path,
    pending: &PendingSession,
) -> Option<Option<crate::claim::Claim>> {
    let claim = crate::claim::try_claim_lenient(
        &data_dir
            .join("sessions")
            .join(format!("{}.recover.lock", pending.generation)),
    )?;
    // The listing that produced `pending` may be stale: a peer that held this
    // claim before us can have recovered and discarded the session in between
    // (its claim released, the marker gone). Recovering it now would deliver a
    // phantom second report for it. The marker is removed first by `discard`, so
    // its absence, re-checked while holding the claim, is conclusive.
    //
    // It also re-evaluates liveness under the claim: between the scan and now a
    // launching session may have finished taking its lock (the scan saw it free,
    // then the pid appeared), and a live session must not be torn down.
    let marker = crate::session::Session::marker_path(data_dir, pending.generation);
    (marker.exists()
        && session_is_crashed(data_dir, pending.generation, &marker, std::process::id()))
    .then_some(claim)
}

/// Reap leftover on-disk state from generations that no longer have a liveness
/// marker — already recovered, or cleanly shut down: orphan `parts/<n>` dirs and
/// stray `.attempts` sidecars for `n < current_generation`. Bounds unbounded disk
/// growth from clean-exit part dirs and crash-interrupted discards (DESIGN.md §5).
///
/// Only marker-less generations are touched, so a live shared-dir peer's session
/// (marker present) and any pending awaiting recovery are never disturbed.
pub fn gc_orphans(data_dir: &Path, current_generation: u64) {
    let sessions = data_dir.join("sessions");
    let alive = |generation: u64| sessions.join(format!("{generation}.alive")).exists();

    if let Ok(read) = std::fs::read_dir(data_dir.join("parts")) {
        for entry in read.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Ok(generation) = name.parse::<u64>() {
                if generation < current_generation && !alive(generation) {
                    let _ = std::fs::remove_dir_all(entry.path());
                }
            }
        }
    }
    crate::health::gc(data_dir, current_generation, alive);
    if let Ok(read) = std::fs::read_dir(&sessions) {
        for entry in read.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(gen_str) = name
                .strip_suffix(".attempts")
                .or_else(|| name.strip_suffix(".beat"))
            {
                if let Ok(generation) = gen_str.parse::<u64>() {
                    if generation < current_generation && !alive(generation) {
                        let _ = std::fs::remove_file(entry.path());
                    }
                }
            }
            // Lock files of a generation with no marker: the session lock of a
            // crashed process (its marker already recovered) and the recovery
            // claim. Removed only if free, so a live holder's is left alone.
            let lock_gen = name
                .strip_suffix(".recover.lock")
                .or_else(|| name.strip_suffix(".lock"))
                .and_then(|g| g.parse::<u64>().ok());
            if let Some(generation) = lock_gen {
                if generation < current_generation && !alive(generation) {
                    crate::claim::remove_if_free(&entry.path());
                }
            }
            // Leftovers of an earlier claim scheme, once they are plainly dead.
            let old_gen = name
                .strip_suffix(".claim.takeover")
                .or_else(|| name.strip_suffix(".claim"))
                .and_then(|g| g.parse::<u64>().ok());
            if let Some(generation) = old_gen {
                if generation < current_generation
                    && !alive(generation)
                    && crate::queue::untouched_for(
                        &entry.path(),
                        std::time::Duration::from_secs(60),
                    )
                {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
    }
}
