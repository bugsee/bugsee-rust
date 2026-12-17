//
//  recovery.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Next-launch recovery: find prior generations that ended abnormally (their
//! liveness marker survived) and build a crash report from their captured
//! window. A native minidump, when present, produces the thin native variant;
//! otherwise the exit is reported as an abnormal termination (DESIGN.md §5).

use std::path::{Path, PathBuf};

use serde_json::Map;

use crate::model::crash::{CrashReport, ExceptionInfo, SOURCE_SDK};
use crate::model::enums::{IssueType, Severity, TriggerType};
use crate::model::environment::{source_arch, source_platform};
use crate::model::report::Source;
use crate::panic_info::{PanicInfo, PANIC_INFO_NAME};
use crate::reporting::{ExtraFile, ReportMeta};
use crate::signature::panic_signature;

/// The native minidump file name written by the crash handler under a part dir.
pub const MINIDUMP_NAME: &str = "crash.minidump";
/// The async-signal-safe crash-info marker written by the native handler.
pub const CRASH_INFO_NAME: &str = "crash.info";
/// The install-time module map (`base→name`) written by the native handler.
/// MUST match `bugsee_native`'s `MODULES_NAME`.
pub const MODULES_NAME: &str = "crash.modules";
/// POSIX `SIGABRT` — the signal an aborting Rust panic raises.
const SIGABRT: i32 = 6;

/// A prior generation awaiting recovery.
pub struct PendingSession {
    pub generation: u64,
    /// `<data>/parts/<gen>` — the crashed session's captured parts.
    pub parts_dir: PathBuf,
    /// Path to a native minidump, if the crash handler wrote one.
    pub minidump: Option<PathBuf>,
    /// Path to the native crash-info marker, if present.
    pub crash_info: Option<PathBuf>,
    /// Path to a persisted panic snapshot, if the observer wrote one.
    pub panic_info: Option<PathBuf>,
}

/// A report built from a pending session, ready to assemble + deliver.
pub struct RecoveredReport {
    pub meta: ReportMeta,
    pub crash_json: Vec<u8>,
    /// Native artifacts (e.g. minidump) to bundle alongside.
    pub extra_files: Vec<ExtraFile>,
    /// The application identity of the session that died, when the report is an
    /// abnormal exit and the session left one. The caller reports the release
    /// that actually ended, not the one now running.
    pub session_app: Option<crate::model::environment::App>,
}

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
        let parts_dir = data_dir.join("parts").join(generation.to_string());
        let minidump = exists_opt(parts_dir.join(MINIDUMP_NAME));
        let crash_info = exists_opt(parts_dir.join(CRASH_INFO_NAME));
        let panic_info = exists_opt(parts_dir.join(PANIC_INFO_NAME));
        let session = PendingSession {
            generation,
            parts_dir,
            minidump,
            crash_info,
            panic_info,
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

fn exists_opt(p: PathBuf) -> Option<PathBuf> {
    p.exists().then_some(p)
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
const HEARTBEAT_STALE: std::time::Duration = std::time::Duration::from_secs(180);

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

/// Build the crash report for a pending session. Precedence: a *fresh* aborting
/// panic (`SIGABRT` + a recent panic snapshot) correlates into one managed event;
/// any other native signal yields the thin native variant; a lone panic snapshot
/// is a fatal **unwinding** panic; and a session with neither is an abnormal
/// termination.
pub fn build_report(pending: &PendingSession, timestamp: i64) -> RecoveredReport {
    let has_native = pending.minidump.is_some() || pending.crash_info.is_some();
    let signal = read_signal_info(pending);
    let panic = pending
        .panic_info
        .as_ref()
        .and_then(|p| PanicInfo::read_from(p));

    match (has_native, panic) {
        // Correlate ONLY a fresh panic snapshot with a SIGABRT — a stale snapshot
        // left by a caught/foreign-contained panic must not be welded onto an
        // unrelated later crash.
        (true, Some(info))
            if signal.as_ref().map(|s| s.number) == Some(SIGABRT)
                && signal.as_ref().map(|s| is_fresh(s, &info)).unwrap_or(false) =>
        {
            build_correlated(pending, info, timestamp)
        }
        (true, _) => build_native(pending, timestamp),
        // A lone panic snapshot with NO native signal is an uncaught UNWINDING
        // panic — the Rust default, and the case that previously went entirely
        // unreported. Two invariants make this unambiguous:
        //   1. `report_caught` DELETES the snapshot for a contained panic, so a
        //      surviving snapshot means nothing caught it;
        //   2. the session's liveness marker is only kept across a clean
        //      shutdown when `Recorder::drop` sees `thread::panicking()`, i.e.
        //      the process was unwinding out of `main` because of this panic.
        // So we report the panic itself rather than a generic abnormal exit.
        //
        // ...unless the session kept capturing long after the snapshot, in
        // which case the panic was survived and something else ended it.
        (false, Some(info)) if panic_is_recent(pending, &info) => {
            build_fatal_panic(info, timestamp)
        }
        (false, Some(_)) | (false, None) => build_abnormal_exit(pending, timestamp),
    }
}

/// A fatal uncaught **unwinding** panic, recovered on the next launch. Same
/// managed shape as the aborting-panic path ([`build_correlated`]) — the two
/// differ only in how the process died, which the contract does not encode for
/// a managed variant.
fn build_fatal_panic(info: PanicInfo, timestamp: i64) -> RecoveredReport {
    let frame_sigs: Vec<String> = info
        .frames
        .iter()
        .filter(|f| !f.hidden)
        .map(|f| f.trace.clone())
        .collect();
    let signature = panic_signature("panic", &info.reason, &frame_sigs, false, None);
    let crash = CrashReport {
        source_sdk: SOURCE_SDK.to_string(),
        source_platform: source_platform().to_string(),
        source_arch: source_arch().to_string(),
        uuid: None,
        timestamp,
        handled: false,
        obfuscated: false,
        ndk_crash: false,
        exception_type: "exception".into(),
        signatures: vec![signature.clone()],
        exception: ExceptionInfo {
            name: "panic".into(),
            reason: reason_with_location(&info),
            domain: None,
            frames: info.frames,
            cause: None,
        },
    };
    RecoveredReport {
        meta: crash_meta(vec![signature], TriggerType::Crash),
        crash_json: crash.to_bytes().unwrap_or_default(),
        extra_files: Vec::new(),
        session_app: None,
    }
}

fn read_signal_info(pending: &PendingSession) -> Option<SignalInfo> {
    let path = pending.crash_info.as_ref()?;
    let text = std::fs::read_to_string(path).ok()?;
    Some(parse_crash_info(&text))
}

/// A Rust panic that aborted into `SIGABRT` — one managed crash event carrying
/// the panic frames/message, with the signal recorded via the exception
/// `domain` (the contract reserves the `signal` object for the native variant,
/// so a managed variant must not emit it).
fn build_correlated(pending: &PendingSession, info: PanicInfo, timestamp: i64) -> RecoveredReport {
    let frame_sigs: Vec<String> = info
        .frames
        .iter()
        .filter(|f| !f.hidden)
        .map(|f| f.trace.clone())
        .collect();
    // A plain managed crash: `domain` is null (matches the live `build_panic`
    // path and the contract; the SIGABRT is implied by the aborting panic).
    let signature = panic_signature("panic", &info.reason, &frame_sigs, false, None);
    let crash = CrashReport {
        source_sdk: SOURCE_SDK.to_string(),
        source_platform: source_platform().to_string(),
        source_arch: source_arch().to_string(),
        uuid: None,
        timestamp,
        handled: false,
        obfuscated: false,
        ndk_crash: false,
        exception_type: "exception".into(),
        signatures: vec![signature.clone()],
        exception: ExceptionInfo {
            name: "panic".into(),
            reason: reason_with_location(&info),
            domain: None,
            frames: info.frames,
            cause: None,
        },
    };
    RecoveredReport {
        meta: crash_meta(vec![signature], TriggerType::Crash),
        crash_json: crash.to_bytes().unwrap_or_default(),
        extra_files: read_minidump(pending),
        session_app: None,
    }
}

fn reason_with_location(info: &PanicInfo) -> String {
    match &info.file {
        Some(file) => format!("{} ({}:{}:{})", info.reason, file, info.line, info.column),
        None => info.reason.clone(),
    }
}

fn read_minidump(pending: &PendingSession) -> Vec<ExtraFile> {
    let mut extra = Vec::new();
    if let Some(dump) = &pending.minidump {
        if let Ok(data) = std::fs::read(dump) {
            extra.push(ExtraFile {
                filename: format!("{}.minidump", crate::util::random_hex(10)),
                file_type: "minidump".into(),
                data,
            });
        }
    }
    extra
}

/// Remove a recovered session's on-disk state. The liveness marker is removed
/// **first**: a crash between the steps then leaks a parts directory (later
/// GC'able via [`gc_orphans`]) rather than leaving a marker that would re-recover
/// a phantom empty report or duplicate the already-delivered one.
pub fn discard(data_dir: &Path, pending: &PendingSession) {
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
    let _ = std::fs::remove_dir_all(&pending.parts_dir);
}

/// How a dead session ended: `Crashed` when the crash handlers left evidence (a
/// native signal, a minidump or an uncaught panic's snapshot, the same evidence
/// [`build_report`] reports as a crash), `Abnormal` when the process just
/// vanished (SIGKILL, OOM kill, power loss).
fn dead_status(pending: &PendingSession) -> crate::health::SessionStatus {
    let lone_panic = pending
        .panic_info
        .as_ref()
        .and_then(|p| PanicInfo::read_from(p))
        .is_some_and(|info| panic_is_recent(pending, &info));
    if pending.minidump.is_some() || pending.crash_info.is_some() || lone_panic {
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
fn panic_is_recent(pending: &PendingSession, info: &PanicInfo) -> bool {
    // The recorder was dropped while unwinding from a panic: the process died of
    // it, however long the unwind took.
    if pending
        .parts_dir
        .join(crate::panic_info::PANIC_UNWINDING_NAME)
        .exists()
    {
        return true;
    }
    match crate::health::newest_mtime(&pending.parts_dir, 3) {
        Some(last) => info.timestamp == 0 || last - info.timestamp <= PANIC_TAIL_MS,
        None => true,
    }
}

/// The recovery-attempt-counter sidecar path for a generation.
fn attempts_path(data_dir: &Path, generation: u64) -> PathBuf {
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

/// Attribute keys of the last-known context on an abnormal-exit report. They
/// live in the report's attributes (the crash document has no place for them),
/// under a prefix a host's own attributes do not use.
pub const EXIT_ATTR_PREFIX: &str = "bugsee.exit.";

/// An abnormal termination: the process just stopped. The crash document and its
/// signature stay the same for every such exit (they group together); what the
/// dead session left on disk rides alongside, as report attributes (when it
/// started, how long it ran, what its capture window held, its last handled
/// errors, each as a scalar) and as the application identity of the release that died.
fn build_abnormal_exit(pending: &PendingSession, timestamp: i64) -> RecoveredReport {
    let signature = panic_signature(
        "AppExit",
        "Application terminated abnormally",
        &[],
        true,
        Some("AppExit::Unknown"),
    );
    let crash = CrashReport {
        source_sdk: SOURCE_SDK.to_string(),
        source_platform: source_platform().to_string(),
        source_arch: source_arch().to_string(),
        uuid: None,
        timestamp,
        handled: true,
        obfuscated: false,
        ndk_crash: false,
        exception_type: "exception".into(),
        signatures: vec![signature.clone()],
        exception: ExceptionInfo {
            name: "AppExit".into(),
            reason: "Application terminated abnormally".into(),
            domain: Some("AppExit::Unknown".into()),
            frames: Vec::new(),
            cause: None,
        },
    };
    let context = crate::context::SessionContext::read(&pending.parts_dir);
    let counts = crate::capture::export::channel_counts(&pending.parts_dir);
    let mut meta = crash_meta(vec![signature], TriggerType::Crash);
    // Scalars only: nothing nested, so no consumer has to guess at the shape.
    let mut put = |key: String, value: serde_json::Value| {
        meta.attrs.insert(format!("{EXIT_ATTR_PREFIX}{key}"), value);
    };
    // The newest thing the session captured is the last sign of life. Without a
    // single record `timestamp` is just when recovery ran, so say nothing.
    let captured = !counts.is_empty();
    if captured {
        put("last_activity".into(), serde_json::Value::from(timestamp));
    }
    if let Some(ctx) = &context {
        if ctx.started_at > 0 {
            put(
                "session_started".into(),
                serde_json::Value::from(ctx.started_at),
            );
            if captured {
                put(
                    "session_duration_ms".into(),
                    serde_json::Value::from(timestamp.saturating_sub(ctx.started_at).max(0)),
                );
            }
        }
        for (i, e) in ctx.errors.iter().enumerate() {
            let n = i + 1;
            put(
                format!("last_error.{n}"),
                serde_json::Value::from(e.summary.clone()),
            );
            put(
                format!("last_error.{n}.timestamp"),
                serde_json::Value::from(e.ts),
            );
        }
    }
    for (channel, n) in counts {
        put(format!("capture.{channel}"), serde_json::Value::from(n));
    }
    RecoveredReport {
        meta,
        crash_json: crash.to_bytes().unwrap_or_default(),
        extra_files: Vec::new(),
        // An identity with neither a version nor a build says nothing.
        session_app: context
            .map(|c| c.app)
            .filter(|a| a.version.is_some() || a.build.is_some()),
    }
}

fn build_native(pending: &PendingSession, timestamp: i64) -> RecoveredReport {
    // Thin native variant: frames/threads are reconstructed server-side from the
    // minidump. When the crash handler captured the crashing thread's frames, we
    // ALSO compute a stable client-side dedup signature from module-relative
    // offsets (mirroring the iOS/Android native feed) — this is what lets the
    // local blacklist suppress a native crash-on-launch loop.
    let signal = read_signal_info(pending);
    let signature = native_frame_signature(pending, signal.as_ref());
    let signatures: Vec<String> = signature.clone().into_iter().collect();

    let mut crash = serde_json::json!({
        // Same self-describing marker the managed variants carry — this document
        // is hand-built rather than serialized from `CrashReport`, so it must be
        // set explicitly here too.
        "source_sdk": SOURCE_SDK,
        "source_platform": source_platform(),
        "source_arch": source_arch(),
        "uuid": serde_json::Value::Null,
        "timestamp": timestamp,
        "handled": false,
        "obfuscated": false,
        "ndkCrash": true,
        "exception_type": "native",
        "signatures": signatures,
    });

    // The loaded-module map + the crashing thread's module-relative frames. This
    // is what lets the backend symbolicate: it looks each module up in the
    // symbol store by `code_id` (Mach-O LC_UUID / GNU build-id) and resolves
    // `reladdr` within it. Modules without a code id are still reported (they
    // give the crash address context) but can never resolve — an ELF needs
    // `-Wl,--build-id` to be symbolicatable.
    let modules = read_modules(&pending.parts_dir.join(MODULES_NAME));
    if !modules.is_empty() {
        crash["modules"] = serde_json::Value::Array(
            modules
                .iter()
                .map(|m| {
                    let mut entry = serde_json::json!({
                        "base_addr": format!("0x{:x}", m.base),
                        "filename": m.name,
                    });
                    if m.size != usize::MAX {
                        entry["end_addr"] = serde_json::Value::from(format!(
                            "0x{:x}",
                            m.base.saturating_add(m.size)
                        ));
                    }
                    if !m.code_id.is_empty() {
                        entry["code_id"] = serde_json::Value::from(m.code_id.clone());
                    }
                    entry
                })
                .collect(),
        );
    }
    if let Some(info) = signal.as_ref() {
        if !info.frames.is_empty() {
            crash["frames"] = serde_json::Value::Array(
                info.frames
                    .iter()
                    .map(|&pc| {
                        let mut frame = serde_json::json!({ "addr": format!("0x{pc:x}") });
                        if let Some((name, offset)) = resolve_module_offset(pc, &modules) {
                            frame["module"] = serde_json::Value::from(name);
                            frame["reladdr"] = serde_json::Value::from(offset);
                        }
                        frame
                    })
                    .collect(),
            );
        }
    }
    // The native variant always carries a `signal` object (part of its thin
    // shape). If no crash-info marker was written (e.g. a minidump-only session),
    // emit it with unknown/nulled fields rather than omitting it entirely.
    let number = signal.as_ref().map(|s| s.number).unwrap_or(0);
    crash["signal"] = serde_json::json!({
        "number": number,
        "name": signal_name(number),
        "code": signal.as_ref().map(|s| s.code).unwrap_or(0),
        "addr": signal.as_ref().map(|s| s.addr.clone()).unwrap_or_else(|| "0x0".into()),
        "code_name": serde_json::Value::Null,
        "abort_message": serde_json::Value::Null,
        "cause": serde_json::Value::Null,
    });
    let crash_json = serde_json::to_vec(&crash).unwrap_or_default();

    RecoveredReport {
        meta: crash_meta(signature.into_iter().collect(), TriggerType::Crash),
        crash_json,
        extra_files: read_minidump(pending),
        session_app: None,
    }
}

/// Compute a native crash dedup signature from the crashing thread's frame PCs
/// resolved to `(module, offset)` via the install-time module map. Returns `None`
/// when no frames or module map are available (recovery then sends no client
/// signature, leaving dedup to the server, rather than a too-coarse one).
fn native_frame_signature(pending: &PendingSession, signal: Option<&SignalInfo>) -> Option<String> {
    let signal = signal?;
    if signal.frames.is_empty() {
        return None;
    }
    let modules = read_modules(&pending.parts_dir.join(MODULES_NAME));
    if modules.is_empty() {
        return None;
    }
    // Absolute PC → (module, pc - base); frames in modules loaded after the
    // install-time snapshot resolve to nothing and are skipped.
    let frames: Vec<(String, u64)> = signal
        .frames
        .iter()
        .filter_map(|&pc| resolve_module_offset(pc, &modules))
        .collect();
    if frames.is_empty() {
        return None;
    }
    Some(crate::signature::native_signature(
        signal_name(signal.number),
        &frames,
    ))
}

/// A module from the install-time map.
#[derive(Clone)]
pub struct ModuleEntry {
    pub base: usize,
    /// Loaded address extent; `usize::MAX` when unknown (legacy map).
    pub size: usize,
    /// Mach-O `LC_UUID` / GNU build-id, lowercase hex. Empty when the module
    /// carries none — the backend symbol store is keyed on this, so such a
    /// module can never be symbolicated.
    pub code_id: String,
    pub name: String,
}

/// The module whose loaded range `[base, base + size)` contains `pc` (the one
/// with the largest such base), and the offset within it. A PC outside every
/// module's range yields `None` — it is SKIPPED rather than misattributed to the
/// nearest-below module with a bogus, ASLR-unstable offset that would defeat the
/// crash-loop blacklist (F25).
fn resolve_module_offset(pc: usize, modules: &[ModuleEntry]) -> Option<(String, u64)> {
    modules
        .iter()
        .filter(|m| m.base <= pc && pc - m.base < m.size)
        .max_by_key(|m| m.base)
        .map(|m| (m.name.clone(), (pc - m.base) as u64))
}

/// Read the install-time module map. Current format is
/// `<base_hex>\t<size_hex>\t<code_id>\t<name>`; two older shapes are still
/// accepted so a marker written by a previous SDK build (and recovered after an
/// upgrade) still yields a report:
/// - `base \t size \t name` — no code id (pre-symbolication builds)
/// - `base \t name`         — no size either; treated as unbounded, preserving
///   the old nearest-module behavior for that entry only.
fn read_modules(path: &Path) -> Vec<ModuleEntry> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    text.lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.splitn(4, '\t').collect();
            let base = usize::from_str_radix(parts.first()?.trim(), 16).ok()?;
            let size_of = |s: &str| usize::from_str_radix(s.trim(), 16).unwrap_or(usize::MAX);
            match parts.len() {
                4 => Some(ModuleEntry {
                    base,
                    size: size_of(parts[1]),
                    code_id: parts[2].trim().to_string(),
                    name: parts[3].to_string(),
                }),
                3 => Some(ModuleEntry {
                    base,
                    size: size_of(parts[1]),
                    code_id: String::new(),
                    name: parts[2].to_string(),
                }),
                2 => Some(ModuleEntry {
                    base,
                    size: usize::MAX,
                    code_id: String::new(),
                    name: parts[1].to_string(),
                }),
                _ => None,
            }
        })
        .collect()
}

/// Parsed native crash-info marker.
struct SignalInfo {
    number: i32,
    code: i32,
    addr: String,
    /// Crash time (epoch ms) written by the native handler; `0` if unknown.
    time: i64,
    /// Absolute PCs of the crashing thread's frames (resolved to module offsets
    /// at signature time); empty if the handler captured none.
    frames: Vec<usize>,
}

/// Parse the async-signal-safe `key=value` crash-info marker.
fn parse_crash_info(text: &str) -> SignalInfo {
    let mut number = 0;
    let mut code = 0;
    let mut addr = "0x0".to_string();
    let mut time = 0;
    let mut frames = Vec::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k.trim() {
            "signal" => number = v.trim().parse().unwrap_or(0),
            "code" => code = v.trim().parse().unwrap_or(0),
            "address" | "addr" => addr = v.trim().to_string(),
            "time" => time = v.trim().parse().unwrap_or(0),
            "frame" => {
                let hex = v.trim().trim_start_matches("0x");
                if let Ok(pc) = usize::from_str_radix(hex, 16) {
                    frames.push(pc);
                }
            }
            _ => {}
        }
    }
    SignalInfo {
        number,
        code,
        addr,
        time,
        frames,
    }
}

/// Max gap (ms) between a native crash and a panic snapshot for them to be
/// treated as the same event. Prevents a stale `panic.info` (from a caught /
/// foreign-contained panic) from being welded onto an unrelated later crash.
const CORRELATION_WINDOW_MS: i64 = 10_000;

/// Whether a panic snapshot is fresh enough (vs. the crash time) to correlate.
fn is_fresh(signal: &SignalInfo, info: &PanicInfo) -> bool {
    signal.time != 0
        && info.timestamp != 0
        && (signal.time - info.timestamp).abs() <= CORRELATION_WINDOW_MS
}

/// POSIX signal name for a number, in the numbering of the platform this build
/// runs on.
///
/// Recovery runs at the next launch of the same application on the same OS that
/// wrote the marker, so the build's own numbering is the right one. Windows
/// exception codes are translated to the Linux numbering by the native crate
/// (so `7` is `SIGBUS` there). Apple numbers `SIGBUS` as `10` (and `7` is
/// `SIGEMT`); the native marker records an Apple `SIGBUS` as `SIGSEGV`, so `10`
/// is named only for completeness. `0` (no marker) and anything else is
/// `UNKNOWN`.
fn signal_name(number: i32) -> &'static str {
    // Numbering family by the platform's own `SIGBUS` (10 on Apple/BSD/illumos and Linux on mips/sparc,
    // 7 on Linux); Windows uses the Linux numbers the native crate translates to.
    #[cfg(unix)]
    let bsd = libc::SIGBUS == 10;
    #[cfg(not(unix))]
    let bsd = false;
    signal_name_for(number, bsd)
}

/// [`signal_name`] with the numbering family explicit: `bsd` selects the
/// Apple/BSD numbering (`SIGBUS` is `10`), otherwise the Linux/Windows one
/// (`SIGBUS` is `7`).
fn signal_name_for(number: i32, bsd: bool) -> &'static str {
    match number {
        4 => "SIGILL",
        5 => "SIGTRAP",
        6 => "SIGABRT",
        7 if !bsd => "SIGBUS",
        8 => "SIGFPE",
        10 if bsd => "SIGBUS",
        11 => "SIGSEGV",
        _ => "UNKNOWN",
    }
}

#[cfg(test)]
mod signal_name_tests {
    use super::{signal_name, signal_name_for};

    #[test]
    fn linux_and_windows_numbering() {
        for (n, name) in [
            (4, "SIGILL"),
            (5, "SIGTRAP"),
            (6, "SIGABRT"),
            (7, "SIGBUS"),
            (8, "SIGFPE"),
            (11, "SIGSEGV"),
        ] {
            assert_eq!(signal_name_for(n, false), name);
        }
        assert_eq!(signal_name_for(10, false), "UNKNOWN");
        assert_eq!(signal_name_for(0, false), "UNKNOWN");
    }

    #[test]
    fn apple_and_bsd_numbering() {
        for (n, name) in [
            (4, "SIGILL"),
            (5, "SIGTRAP"),
            (6, "SIGABRT"),
            (8, "SIGFPE"),
            (10, "SIGBUS"),
            (11, "SIGSEGV"),
        ] {
            assert_eq!(signal_name_for(n, true), name);
        }
        // SIGEMT on Apple/BSD, never SIGBUS.
        assert_eq!(signal_name_for(7, true), "UNKNOWN");
        assert_eq!(signal_name_for(0, true), "UNKNOWN");
    }

    /// The build-host table names every signal the SDK can select, by the
    /// platform's own `libc` number.
    #[cfg(unix)]
    #[test]
    fn host_table_names_every_selectable_signal() {
        for (sig, name) in [
            (libc::SIGABRT, "SIGABRT"),
            (libc::SIGSEGV, "SIGSEGV"),
            (libc::SIGBUS, "SIGBUS"),
            (libc::SIGILL, "SIGILL"),
            (libc::SIGFPE, "SIGFPE"),
            (libc::SIGTRAP, "SIGTRAP"),
        ] {
            assert_eq!(signal_name(sig), name);
        }
    }

    #[cfg(windows)]
    #[test]
    fn host_table_names_windows_numbers() {
        assert_eq!(signal_name(5), "SIGTRAP");
        assert_eq!(signal_name(7), "SIGBUS");
    }
}

fn crash_meta(signatures: Vec<String>, trigger: TriggerType) -> ReportMeta {
    ReportMeta {
        issue_type: IssueType::Crash,
        summary: None,
        description: None,
        labels: Vec::new(),
        severity: Severity::default(),
        email: None,
        signatures,
        source: Source {
            trigger,
            origin: None,
        },
        attrs: Map::new(),
        attachments: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claim::{try_claim, FORCE_UNSUPPORTED};
    use crate::session::Session;

    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("bugsee-rec-{}", crate::util::random_hex(8)));
        std::fs::create_dir_all(p.join("sessions")).unwrap();
        p
    }

    fn marker(dir: &Path, generation: u64, content: &str) -> PathBuf {
        let m = Session::marker_path(dir, generation);
        std::fs::write(&m, content).unwrap();
        m
    }

    fn gens(dir: &Path) -> Vec<u64> {
        find_pending(dir, u64::MAX)
            .iter()
            .map(|p| p.generation)
            .collect()
    }

    #[test]
    fn discarding_a_dead_session_settles_its_health_by_the_evidence_exactly_once() {
        use crate::health::{finished, HealthTracker, SessionStatus};
        let dir = tmp();
        let env = crate::model::environment::Environment::detect_with(
            "0",
            &Default::default(),
            &Default::default(),
        );
        for (generation, panic_info) in [(1u64, true), (2, false)] {
            marker(&dir, generation, "0");
            HealthTracker::start(&dir, generation, &env).unwrap();
            let parts = dir.join("parts").join(generation.to_string());
            std::fs::create_dir_all(&parts).unwrap();
            let pending = PendingSession {
                generation,
                parts_dir: parts,
                minidump: None,
                crash_info: None,
                panic_info: panic_info.then(|| dir.join("panic.info")),
            };
            if panic_info {
                crate::panic_info::PanicInfo {
                    reason: "fatal".into(),
                    file: None,
                    line: 0,
                    column: 0,
                    timestamp: crate::util::epoch_ms(),
                    frames: Vec::new(),
                }
                .write_to(&dir.join("panic.info"))
                .unwrap();
            }
            discard(&dir, &pending);
            // A repeat (the same session recovered again) changes nothing.
            discard(&dir, &pending);
        }
        let got: Vec<_> = finished(&dir)
            .iter()
            .map(|r| (r.generation, r.status))
            .collect();
        assert_eq!(
            got,
            vec![(1, SessionStatus::Crashed), (2, SessionStatus::Abnormal)]
        );
    }

    #[test]
    fn a_stale_panic_snapshot_does_not_turn_a_later_kill_into_a_crash() {
        use crate::health::SessionStatus;
        let dir = tmp();
        let parts = dir.join("parts").join("1");
        std::fs::create_dir_all(&parts).unwrap();
        // A worker-thread panic long ago (its snapshot was never deleted), then
        // the session kept capturing until it was killed.
        let snapshot = dir.join("panic.info");
        PanicInfo {
            reason: "old".into(),
            file: None,
            line: 0,
            column: 0,
            timestamp: 1_000,
            frames: Vec::new(),
        }
        .write_to(&snapshot)
        .unwrap();
        std::fs::write(parts.join("part"), b"x").unwrap();
        let pending = PendingSession {
            generation: 1,
            parts_dir: parts.clone(),
            minidump: None,
            crash_info: None,
            panic_info: Some(snapshot.clone()),
        };
        assert_eq!(dead_status(&pending), SessionStatus::Abnormal);
        let report = build_report(&pending, 5_000);
        assert!(String::from_utf8_lossy(&report.crash_json).contains("AppExit"));

        // A slow unwind (the recorder dropped while panicking, long after the
        // panic) is marked, and the mark settles it without the clock.
        std::fs::write(parts.join(crate::panic_info::PANIC_UNWINDING_NAME), b"").unwrap();
        assert_eq!(dead_status(&pending), SessionStatus::Crashed);
        std::fs::remove_file(parts.join(crate::panic_info::PANIC_UNWINDING_NAME)).unwrap();

        // A fresh snapshot (the panic that killed it) is still a crash.
        PanicInfo {
            reason: "fatal".into(),
            file: None,
            line: 0,
            column: 0,
            timestamp: crate::util::epoch_ms(),
            frames: Vec::new(),
        }
        .write_to(&snapshot)
        .unwrap();
        assert_eq!(dead_status(&pending), SessionStatus::Crashed);
    }

    #[test]
    fn the_bounded_scan_is_newest_first_and_capped() {
        let dir = tmp();
        for g in [3u64, 9, 1, 7, 5] {
            marker(&dir, g, "0");
        }
        let got = |current, limit| -> Vec<u64> {
            find_pending_bounded(&dir, current, limit)
                .iter()
                .map(|p| p.generation)
                .collect()
        };
        assert_eq!(got(u64::MAX, 100), vec![9, 7, 5, 3, 1]);
        assert_eq!(got(u64::MAX, 2), vec![9, 7]);
        // Only older generations than the caller's own are candidates.
        assert_eq!(got(7, 100), vec![5, 3, 1]);
        assert!(got(u64::MAX, 0).is_empty());
    }

    #[test]
    fn an_undone_attempt_is_not_counted() {
        let dir = tmp();
        marker(&dir, 1, "0");
        let pending = find_pending(&dir, u64::MAX).pop().unwrap();
        assert_eq!(bump_attempts(&dir, &pending), 1);
        assert_eq!(bump_attempts(&dir, &pending), 2);
        undo_attempt(&dir, &pending);
        assert_eq!(bump_attempts(&dir, &pending), 2);
        undo_attempt(&dir, &pending);
        undo_attempt(&dir, &pending);
        assert_eq!(bump_attempts(&dir, &pending), 1);
    }

    #[test]
    fn a_session_with_failed_attempts_is_not_starved_by_newer_ones() {
        let dir = tmp();
        for g in 1..=6u64 {
            marker(&dir, g, "0");
        }
        // Session 2 was tried before (and the process died doing it).
        std::fs::write(attempts_path(&dir, 2), "1").unwrap();
        let got: Vec<u64> = find_pending_bounded(&dir, u64::MAX, 2)
            .iter()
            .map(|p| p.generation)
            .collect();
        // The one already tried comes first, so it advances even if the newest
        // keeps killing the process.
        assert_eq!(got, vec![2, 6, 5]);
    }

    #[test]
    fn a_free_lock_means_the_session_died_whatever_pid_its_marker_names() {
        let dir = tmp();
        marker(&dir, 1, "1"); // a pid that is alive here
        std::fs::write(Session::lock_path(&dir, 1), "").unwrap();
        assert_eq!(gens(&dir), vec![1]);
    }

    #[test]
    fn a_held_lock_means_alive_whatever_pid_its_marker_names() {
        let dir = tmp();
        marker(&dir, 1, "4294967290"); // not a pid in this namespace
        let _held = try_claim(&Session::lock_path(&dir, 1)).unwrap();
        assert!(gens(&dir).is_empty());
    }

    #[test]
    fn a_launching_session_between_lock_file_and_lock_is_not_recovered() {
        // Created the lock file, not yet locked it, not yet written its pid.
        let dir = tmp();
        let m = marker(&dir, 1, "");
        std::fs::write(Session::lock_path(&dir, 1), "").unwrap();
        assert!(gens(&dir).is_empty(), "fresh and empty: still launching");
        let f = std::fs::OpenOptions::new().write(true).open(&m).unwrap();
        f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(120))
            .unwrap();
        drop(f);
        assert_eq!(gens(&dir), vec![1], "an old empty marker is a dead launch");
    }

    #[test]
    fn without_locks_the_marker_pid_decides() {
        let dir = tmp();
        marker(&dir, 1, "4294967290");
        std::fs::write(Session::lock_path(&dir, 1), "").unwrap();
        #[cfg(unix)]
        {
            marker(&dir, 2, "1");
            std::fs::write(Session::lock_path(&dir, 2), "").unwrap();
        }
        FORCE_UNSUPPORTED.with(|f| f.set(true));
        let found = gens(&dir);
        FORCE_UNSUPPORTED.with(|f| f.set(false));
        // Dead pid: recovered. Live pid (unix): left alone.
        assert_eq!(found, vec![1]);
    }

    #[cfg(unix)]
    #[test]
    fn an_unwritable_leftover_lock_file_does_not_hide_a_crash() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp();
        marker(&dir, 1, "4294967290");
        let lock = Session::lock_path(&dir, 1);
        std::fs::write(&lock, "").unwrap();
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o444)).unwrap();
        assert_eq!(gens(&dir), vec![1]);
    }

    #[test]
    fn a_fresh_heartbeat_keeps_a_lockless_session_alive_whatever_its_pid() {
        // No lock file (the filesystem has none): the marker's pid, even our own
        // (a peer in another pid namespace), must not condemn a beating session.
        let dir = tmp();
        let m = marker(&dir, 1, &std::process::id().to_string());
        let beat = heartbeat_path(&m);
        std::fs::write(&beat, "").unwrap();
        assert!(gens(&dir).is_empty(), "heartbeat is fresh: alive");
        let f = std::fs::OpenOptions::new().write(true).open(&beat).unwrap();
        f.set_modified(std::time::SystemTime::now() - HEARTBEAT_STALE * 2)
            .unwrap();
        drop(f);
        assert_eq!(gens(&dir), vec![1], "quiet heartbeat: crashed");
    }

    #[test]
    fn a_lock_file_that_vanishes_under_the_scan_is_not_evidence_of_a_crash() {
        // A lock-less session unlinks its `<gen>.lock` before it writes its
        // heartbeat; a peer that saw the file must fall back to the beat.
        let dir = tmp();
        let m = marker(&dir, 1, "4294967290");
        let lock = Session::lock_path(&dir, 1);
        std::fs::write(&lock, "").unwrap();
        std::fs::write(heartbeat_path(&m), "").unwrap();
        let lock2 = lock.clone();
        crate::claim::BEFORE_PROBE_OPEN.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                let _ = std::fs::remove_file(&lock2);
            }));
        });
        let found = gens(&dir);
        crate::claim::BEFORE_PROBE_OPEN.with(|h| *h.borrow_mut() = None);
        assert!(found.is_empty(), "fresh heartbeat: the session is alive");
    }

    #[test]
    fn a_future_dated_heartbeat_counts_as_alive() {
        let dir = tmp();
        let m = marker(&dir, 1, "4294967290");
        let beat = heartbeat_path(&m);
        std::fs::write(&beat, "").unwrap();
        let f = std::fs::OpenOptions::new().write(true).open(&beat).unwrap();
        f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(3600))
            .unwrap();
        drop(f);
        assert!(gens(&dir).is_empty());
    }

    #[test]
    fn claim_pending_gives_up_if_the_session_took_its_lock_since_the_scan() {
        let dir = tmp();
        marker(&dir, 1, "4294967290");
        std::fs::write(Session::lock_path(&dir, 1), "").unwrap();
        let pending = find_pending(&dir, u64::MAX);
        assert_eq!(pending.len(), 1);
        // The launching session finishes locking after the scan.
        let _live = try_claim(&Session::lock_path(&dir, 1)).unwrap();
        assert!(claim_pending(&dir, &pending[0]).is_none());
    }

    #[test]
    fn old_scheme_claim_files_of_dead_sessions_are_swept() {
        let dir = tmp();
        let claim = dir.join("sessions").join("1.claim");
        let guard = dir.join("sessions").join("1.claim.takeover");
        for p in [&claim, &guard] {
            std::fs::write(p, "").unwrap();
            let f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
            f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(300))
                .unwrap();
        }
        gc_orphans(&dir, 5);
        assert!(!claim.exists() && !guard.exists());
    }
}
