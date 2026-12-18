//
//  mod.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Next-launch recovery: find prior generations that ended abnormally (their
//! liveness marker survived) and build a crash report from their captured
//! window. A native minidump, when present, produces the thin native variant;
//! otherwise the exit is reported as an abnormal termination (DESIGN.md §5).

mod build;
mod liveness;
mod resolve;

use std::path::PathBuf;

use crate::reporting::{ExtraFile, ReportMeta};

pub use build::{build_report, build_report_with, BuildOptions, EXIT_ATTR_PREFIX};
pub use liveness::{
    bump_attempts, claim_pending, discard, discard_with, find_pending, find_pending_bounded,
    gc_orphans, undo_attempt, DiscardMode,
};
pub use resolve::{resolve, ResolvedEvidence};

// The evidence file names are defined once, in `bugsee_evidence::layout`.
pub use bugsee_evidence::layout::{CRASH_INFO_NAME, MINIDUMP_NAME, MODULES_NAME};
pub use bugsee_evidence::parse::ModuleEntry;

pub(crate) use liveness::heartbeat_path;

// Only the unit tests below name these directly.
#[cfg(test)]
use crate::panic_info::PanicInfo;
#[cfg(test)]
use bugsee_evidence::signal::{signal_name, signal_name_for};
#[cfg(test)]
use liveness::{attempts_path, dead_status, HEARTBEAT_STALE};
#[cfg(test)]
use std::path::Path;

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
                panic_info: panic_info.then(|| dir.join("panic_info.bgsfile")),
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
                .write_to(&dir.join("panic_info.bgsfile"))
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

    /// A dead session with a marker, heartbeat, attempt counter, a live health
    /// record and an evidence directory holding a crash info file (so it settles as a crash).
    fn dead_session(dir: &Path) -> PendingSession {
        use crate::health::HealthTracker;
        let env = crate::model::environment::Environment::detect_with(
            "0",
            &Default::default(),
            &Default::default(),
        );
        marker(dir, 1, "0");
        HealthTracker::start(dir, 1, &env).unwrap();
        let parts = dir.join("parts").join("1");
        std::fs::create_dir_all(&parts).unwrap();
        std::fs::write(parts.join(bugsee_evidence::layout::CRASH_INFO_NAME), "x").unwrap();
        let pending = find_pending(dir, u64::MAX).pop().expect("pending");
        assert_eq!(bump_attempts(dir, &pending), 1);
        // A stale heartbeat (a fresh one would make the session look alive).
        let beat = dir.join("sessions").join("1.beat");
        let f = std::fs::File::create(&beat).unwrap();
        f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
            .unwrap();
        pending
    }

    fn live_health_exists(dir: &Path) -> bool {
        std::fs::read_dir(dir.join("health"))
            .map(|r| {
                r.flatten()
                    .any(|e| e.file_name().to_string_lossy().ends_with(".live"))
            })
            .unwrap_or(false)
    }

    #[test]
    fn deferring_a_discard_leaves_the_session_pending_and_undoes_the_attempt() {
        let dir = tmp();
        let pending = dead_session(&dir);
        assert!(live_health_exists(&dir), "precondition");
        assert_eq!(bump_attempts(&dir, &pending), 2);
        discard_with(&dir, &pending, DiscardMode::Defer);
        assert_eq!(
            std::fs::read_to_string(attempts_path(&dir, 1))
                .unwrap()
                .trim(),
            "1",
            "one attempt given back, the earlier one kept"
        );
        undo_attempt(&dir, &pending);
        assert!(Session::marker_path(&dir, 1).exists());
        assert!(dir.join("sessions").join("1.beat").exists());
        assert!(pending
            .parts_dir
            .join(bugsee_evidence::layout::CRASH_INFO_NAME)
            .exists());
        assert!(live_health_exists(&dir));
        assert!(crate::health::finished(&dir).is_empty());
        assert!(
            !attempts_path(&dir, 1).exists(),
            "the counted attempt is given back"
        );
        assert_eq!(gens(&dir), vec![1], "still listed");
    }

    #[test]
    fn releasing_a_discard_settles_the_session_but_keeps_its_evidence() {
        use crate::health::SessionStatus;
        let dir = tmp();
        let pending = dead_session(&dir);
        discard_with(&dir, &pending, DiscardMode::Release);
        assert!(!Session::marker_path(&dir, 1).exists());
        assert!(!dir.join("sessions").join("1.beat").exists());
        assert!(!attempts_path(&dir, 1).exists());
        assert!(
            pending
                .parts_dir
                .join(bugsee_evidence::layout::CRASH_INFO_NAME)
                .exists(),
            "evidence kept"
        );
        assert!(!live_health_exists(&dir));
        let got: Vec<_> = crate::health::finished(&dir)
            .iter()
            .map(|r| (r.generation, r.status))
            .collect();
        assert_eq!(got, vec![(1, SessionStatus::Crashed)]);
        assert!(gens(&dir).is_empty(), "no longer pending");
    }

    #[test]
    fn deleting_a_discard_removes_the_evidence_too() {
        let dir = tmp();
        let pending = dead_session(&dir);
        discard_with(&dir, &pending, DiscardMode::Delete);
        assert!(!pending.parts_dir.exists());
        assert!(!Session::marker_path(&dir, 1).exists());
        assert!(!attempts_path(&dir, 1).exists());
        assert!(gens(&dir).is_empty());
    }

    #[test]
    fn a_stale_panic_snapshot_does_not_turn_a_later_kill_into_a_crash() {
        use crate::health::SessionStatus;
        let dir = tmp();
        let parts = dir.join("parts").join("1");
        std::fs::create_dir_all(&parts).unwrap();
        // A worker-thread panic long ago (its snapshot was never deleted), then
        // the session kept capturing until it was killed.
        let snapshot = dir.join("panic_info.bgsfile");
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
