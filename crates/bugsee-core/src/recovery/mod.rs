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
mod legacy;
mod liveness;
mod resolve;
mod writers;

use std::path::PathBuf;

use bugsee_evidence::layout::{self, GenerationId};

use crate::reporting::{ExtraFile, ReportMeta};

pub use build::{build_report, build_report_with, BuildOptions, EXIT_ATTR_PREFIX};
pub use legacy::remove_legacy;
pub use liveness::{
    bump_attempts, claim_pending, collect_remainder, discard, discard_with, find_pending,
    find_pending_bounded, gc_orphans, settle, undo_attempt, DiscardMode,
};
pub use resolve::{resolve, DumpSource, ResolvedEvidence};
pub use writers::{discard_mode, writer_state, writer_state_at, WriterState};

// The evidence file names are defined once, in `bugsee_evidence::layout`.
pub use bugsee_evidence::format::DumpLevel;
pub use bugsee_evidence::layout::{CRASH_INFO_NAME, MINIDUMP_NAME, MODULES_NAME};
pub use bugsee_evidence::parse::{ExitClass, ModuleEntry};
pub use build::{reported_exit_domain, REPORT_DESKTOP_EXIT_CLASSES};

pub(crate) use liveness::heartbeat_path;

// Only the unit tests below name these directly.
#[cfg(test)]
use bugsee_evidence::signal::{signal_name, signal_name_for};

/// A prior generation awaiting recovery.
pub struct PendingSession {
    pub generation: GenerationId,
    /// `<data>/capture/generations/<id>`: the crashed session's generation
    /// directory, holding its `parts/`, `crash/`, scope and context. It is **not**
    /// the directory to hand the capture readers: see [`Self::parts_dir`].
    pub generation_dir: PathBuf,
    /// Path to a native minidump, if one existed when the scan resolved the
    /// session's evidence (a root-level one, or one of a complete dump directory).
    /// The scan's view only: [`resolve`] re-reads the directory, and is what report
    /// building and discarding use.
    pub minidump: Option<PathBuf>,
    /// Path to the native crash-info marker, as the scan saw it.
    pub crash_info: Option<PathBuf>,
    /// Path to a persisted panic snapshot, as the scan saw it.
    pub panic_info: Option<PathBuf>,
}

impl PendingSession {
    /// The captured parts (`<generation>/parts`): what `channel_counts`,
    /// `report_span` and `assemble_scrubbed` read. Handing them the generation
    /// directory instead would find no part folders and return an empty window
    /// without an error.
    pub fn parts_dir(&self) -> PathBuf {
        layout::parts_dir(&self.generation_dir)
    }

    /// The crash evidence and recovery bookkeeping (`<generation>/crash`).
    pub fn crash_dir(&self) -> PathBuf {
        layout::crash_dir(&self.generation_dir)
    }
}

/// A report built from a pending session, ready to assemble + deliver.
pub struct RecoveredReport {
    pub meta: ReportMeta,
    pub crash_json: Vec<u8>,
    /// Native artifacts (e.g. minidump) to bundle alongside.
    pub extra_files: Vec<ExtraFile>,
    /// The application identity of the session that died, when the session
    /// left one, whatever way it died. The caller reports the release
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
            (libc::SIGSYS, "SIGSYS"),
            (libc::SIGQUIT, "SIGQUIT"),
            (libc::SIGPIPE, "SIGPIPE"),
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
    use super::liveness::{attempts_path, dead_status, HEARTBEAT_STALE};
    use super::*;
    use crate::claim::{try_claim, FORCE_UNAVAILABLE, FORCE_UNSUPPORTED};
    use crate::panic_info::PanicInfo;
    use crate::session::Session;
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("bugsee-rec-{}", crate::util::random_hex(8)));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// The generation started `n` ms after the epoch by a pid that is not ours.
    fn gid(n: u64) -> GenerationId {
        GenerationId::new(n, 7)
    }

    fn gen_dir(dir: &Path, id: GenerationId) -> PathBuf {
        layout::generation_dir(dir, id)
    }

    fn crash_dir(dir: &Path, id: GenerationId) -> PathBuf {
        layout::crash_dir(&gen_dir(dir, id))
    }

    /// Lay down generation `id` with its `crash/` and `parts/` directories.
    fn seed(dir: &Path, id: GenerationId) -> PathBuf {
        std::fs::create_dir_all(crash_dir(dir, id)).unwrap();
        std::fs::create_dir_all(layout::parts_dir(&gen_dir(dir, id))).unwrap();
        gen_dir(dir, id)
    }

    fn marker(dir: &Path, id: GenerationId, content: &str) -> PathBuf {
        seed(dir, id);
        let m = Session::marker_path(dir, id);
        std::fs::write(&m, content).unwrap();
        m
    }

    fn gens(dir: &Path) -> Vec<GenerationId> {
        find_pending(dir, None)
            .iter()
            .map(|p| p.generation)
            .collect()
    }

    /// Set the modification time of a file or directory.
    fn set_mtime(path: &Path, age: Duration) {
        let when = SystemTime::now() - age;
        #[cfg(windows)]
        let f = {
            use std::os::windows::fs::OpenOptionsExt;
            // A directory needs backup semantics, and writing attributes.
            std::fs::OpenOptions::new()
                .access_mode(0x100)
                .custom_flags(0x0200_0000)
                .open(path)
                .unwrap()
        };
        #[cfg(not(windows))]
        let f = std::fs::File::open(path).unwrap();
        f.set_modified(when).unwrap();
    }

    /// Make a generation look untouched for a long time.
    fn age(dir: &Path, id: GenerationId) {
        for p in [crash_dir(dir, id), gen_dir(dir, id)] {
            set_mtime(&p, Duration::from_secs(3600));
        }
    }

    fn env() -> crate::model::environment::Environment {
        crate::model::environment::Environment::detect_with(
            "0",
            &Default::default(),
            &Default::default(),
        )
    }

    #[test]
    fn discarding_a_dead_session_settles_its_health_by_the_evidence_exactly_once() {
        use crate::health::{finished, HealthTracker, SessionStatus};
        let dir = tmp();
        for (id, panic_info) in [(gid(1), true), (gid(2), false)] {
            marker(&dir, id, "0");
            HealthTracker::start(&dir, id, &env()).unwrap();
            let snapshot = crash_dir(&dir, id).join(layout::PANIC_INFO_NAME);
            if panic_info {
                crate::panic_info::PanicInfo {
                    reason: "fatal".into(),
                    file: None,
                    line: 0,
                    column: 0,
                    timestamp: crate::util::epoch_ms(),
                    frames: Vec::new(),
                }
                .write_to(&snapshot)
                .unwrap();
            }
            let pending = find_pending(&dir, None)
                .into_iter()
                .find(|p| p.generation == id)
                .unwrap();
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
            vec![
                (gid(1), SessionStatus::Crashed),
                (gid(2), SessionStatus::Abnormal)
            ]
        );
    }

    /// A dump that exists only in a complete `dump-<claimant>/` directory settles
    /// the health record as a crash, as a root-level one does; a staging directory
    /// does not count.
    #[test]
    fn a_directory_only_dump_counts_as_a_crash_for_the_health_record() {
        use crate::health::SessionStatus;
        let dir = tmp();
        let id = gid(1);
        marker(&dir, id, "0");
        let crash = crash_dir(&dir, id);
        let tmp = layout::dump_tmp(&crash, "monitor");
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join(layout::MINIDUMP_NAME), "x").unwrap();
        let pending = find_pending(&dir, None).pop().expect("pending");
        assert_eq!(dead_status(&pending), SessionStatus::Abnormal);
        let done = layout::dump_dir(&crash, "monitor");
        std::fs::rename(&tmp, &done).unwrap();
        assert_eq!(
            dead_status(&pending),
            SessionStatus::Abnormal,
            "no crash_done.bgsmeta yet: not complete"
        );
        std::fs::write(
            done.join(layout::CRASH_DONE_NAME),
            "claimant=monitor\nlevel=off\n",
        )
        .unwrap();
        assert_eq!(dead_status(&pending), SessionStatus::Crashed);
    }

    /// A dead session with a marker, heartbeat, attempt counter, a live health
    /// record and an evidence directory holding a crash info file (so it settles
    /// as a crash).
    fn dead_session(dir: &Path) -> PendingSession {
        use crate::health::HealthTracker;
        let id = gid(1);
        marker(dir, id, "0");
        HealthTracker::start(dir, id, &env()).unwrap();
        std::fs::write(crash_dir(dir, id).join(layout::CRASH_INFO_NAME), "x").unwrap();
        std::fs::write(gen_dir(dir, id).join(layout::SCOPE_NAME), "{}").unwrap();
        let pending = find_pending(dir, None).pop().expect("pending");
        assert_eq!(bump_attempts(dir, &pending), 1);
        // A stale heartbeat (a fresh one would make the session look alive).
        let beat = crash_dir(dir, id).join(layout::ALIVE_BEAT_NAME);
        std::fs::File::create(&beat).unwrap();
        set_mtime(&beat, Duration::from_secs(3600));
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
        let crash = pending.crash_dir();
        assert!(live_health_exists(&dir), "precondition");
        assert_eq!(bump_attempts(&dir, &pending), 2);
        discard_with(&dir, &pending, DiscardMode::Defer);
        assert_eq!(
            std::fs::read_to_string(attempts_path(&crash))
                .unwrap()
                .trim(),
            "1",
            "one attempt given back, the earlier one kept"
        );
        assert!(Session::marker_path(&dir, gid(1)).exists());
        assert!(crash.join(layout::ALIVE_BEAT_NAME).exists());
        assert!(crash.join(layout::CRASH_INFO_NAME).exists());
        assert!(live_health_exists(&dir));
        assert!(crate::health::finished(&dir).is_empty());
        assert_eq!(gens(&dir), vec![gid(1)], "still listed");
    }

    #[test]
    fn releasing_a_discard_settles_the_session_but_keeps_its_evidence() {
        use crate::health::SessionStatus;
        let dir = tmp();
        let pending = dead_session(&dir);
        let crash = pending.crash_dir();
        discard_with(&dir, &pending, DiscardMode::Release);
        assert!(!Session::marker_path(&dir, gid(1)).exists());
        assert!(!crash.join(layout::ALIVE_BEAT_NAME).exists());
        assert!(!attempts_path(&crash).exists());
        assert!(
            crash.join(layout::CRASH_INFO_NAME).exists(),
            "evidence kept"
        );
        assert!(pending.generation_dir.join(layout::SCOPE_NAME).exists());
        assert!(!live_health_exists(&dir));
        let got: Vec<_> = crate::health::finished(&dir)
            .iter()
            .map(|r| (r.generation, r.status))
            .collect();
        assert_eq!(got, vec![(gid(1), SessionStatus::Crashed)]);
        assert!(gens(&dir).is_empty(), "no longer pending");
    }

    #[test]
    fn deleting_a_discard_removes_the_generation_too() {
        let dir = tmp();
        let pending = dead_session(&dir);
        discard_with(&dir, &pending, DiscardMode::Delete);
        assert!(!pending.generation_dir.exists());
        assert!(gens(&dir).is_empty());
    }

    #[test]
    fn deleting_while_the_recovery_claim_is_held_leaves_only_the_claim_file() {
        // On Windows a file held open cannot be removed: everything else goes at
        // once, the claim's own file once the caller lets go of it.
        let dir = tmp();
        let pending = dead_session(&dir);
        let claim = claim_pending(&dir, &pending).expect("a dead session is claimable");
        assert!(claim.is_some());
        discard_with(&dir, &pending, DiscardMode::Delete);
        let crash = pending.crash_dir();
        let left: Vec<_> = std::fs::read_dir(&crash)
            .map(|r| r.flatten().map(|e| e.file_name()).collect())
            .unwrap_or_default();
        assert!(
            left.iter().all(|n| n == layout::RECOVER_LOCK_NAME),
            "only the claim file may remain: {left:?}"
        );
        assert!(!pending.generation_dir.join(layout::SCOPE_NAME).exists());
        assert!(!pending.parts_dir().exists());
        assert!(!Session::marker_path(&dir, gid(1)).exists());
        drop(claim);
        collect_remainder(&pending);
        assert!(!pending.generation_dir.exists());
        assert!(gens(&dir).is_empty());
    }

    #[test]
    fn collecting_the_remainder_never_touches_a_generation_with_a_marker() {
        let dir = tmp();
        let pending = dead_session(&dir);
        collect_remainder(&pending);
        assert!(pending.crash_dir().join(layout::CRASH_INFO_NAME).exists());
        assert_eq!(gens(&dir), vec![gid(1)]);
    }

    #[test]
    fn claiming_a_session_a_peer_just_deleted_recreates_nothing_and_gives_none() {
        let dir = tmp();
        let pending = dead_session(&dir);
        // A peer recovered and deleted it between our scan and our claim.
        std::fs::remove_dir_all(&pending.generation_dir).unwrap();
        assert!(claim_pending(&dir, &pending).is_none());
        assert!(!pending.generation_dir.exists(), "nothing was re-created");
        // Even with the marker's check racing ahead: a claim whose directory
        // vanished answers None rather than proceeding unclaimed.
        let pending = dead_session(&tmp());
        let crash = pending.crash_dir();
        let marker = crash.join(layout::ALIVE_NAME);
        std::fs::remove_file(&marker).unwrap();
        assert!(claim_pending(Path::new("/unused"), &pending).is_none());
        assert!(!crash.join(layout::RECOVER_LOCK_NAME).exists());
    }

    #[test]
    fn a_stale_panic_snapshot_does_not_turn_a_later_kill_into_a_crash() {
        use crate::health::SessionStatus;
        let dir = tmp();
        let id = gid(1);
        let gen = seed(&dir, id);
        let crash = crash_dir(&dir, id);
        // A worker-thread panic long ago (its snapshot was never deleted), then
        // the session kept capturing until it was killed.
        let snapshot = crash.join(layout::PANIC_INFO_NAME);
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
        let part = layout::part_dir(&gen, 1);
        std::fs::create_dir_all(&part).unwrap();
        std::fs::write(part.join("log.bgsfile"), b"x").unwrap();
        let pending = PendingSession {
            generation: id,
            generation_dir: gen.clone(),
            minidump: None,
            crash_info: None,
            panic_info: Some(snapshot.clone()),
        };
        assert_eq!(dead_status(&pending), SessionStatus::Abnormal);
        let report = build_report(&pending, 5_000);
        assert!(String::from_utf8_lossy(&report.crash_json).contains("AppExit"));

        // A slow unwind (the recorder dropped while panicking, long after the
        // panic) is marked, and the mark settles it without the clock.
        std::fs::write(crash.join(crate::panic_info::PANIC_UNWINDING_NAME), b"").unwrap();
        assert_eq!(dead_status(&pending), SessionStatus::Crashed);
        std::fs::remove_file(crash.join(crate::panic_info::PANIC_UNWINDING_NAME)).unwrap();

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
    fn the_workers_own_telemetry_sample_after_a_panic_has_a_longer_tail() {
        use crate::health::SessionStatus;
        // An aborting panic on Windows can take seconds to finish the process,
        // and the capture worker samples telemetry and rotates parts meanwhile.
        // That is the process dying, not the app carrying on: the panic still
        // ended the session. App-driven capture after the same panic does not.
        let dir = tmp();
        let id = gid(1);
        let gen = seed(&dir, id);
        let crash = crash_dir(&dir, id);
        let snapshot = crash.join(layout::PANIC_INFO_NAME);
        let panicked = crate::util::epoch_ms() - 60_000;
        PanicInfo {
            reason: "fatal".into(),
            file: None,
            line: 0,
            column: 0,
            timestamp: panicked,
            frames: Vec::new(),
        }
        .write_to(&snapshot)
        .unwrap();
        // Captured up to the panic, a minute ago.
        let first = layout::part_dir(&gen, 1);
        std::fs::create_dir_all(&first).unwrap();
        let log = first.join("log.bgsfile");
        std::fs::write(&log, b"x").unwrap();
        set_mtime(&log, Duration::from_secs(60));
        set_mtime(&first, Duration::from_secs(60));
        let pending = PendingSession {
            generation: id,
            generation_dir: gen.clone(),
            minidump: None,
            crash_info: None,
            panic_info: Some(snapshot),
        };
        assert_eq!(dead_status(&pending), SessionStatus::Crashed);

        // Then only the worker's sample in a fresh part, 10 s after the panic.
        let second = layout::part_dir(&gen, 2);
        std::fs::create_dir_all(&second).unwrap();
        let sample = second.join("traces.system.bgsfile");
        std::fs::write(&sample, b"x").unwrap();
        set_mtime(&sample, Duration::from_secs(50));
        set_mtime(&second, Duration::from_secs(50));
        assert_eq!(dead_status(&pending), SessionStatus::Crashed);
        let report = build_report(&pending, crate::util::epoch_ms());
        assert!(!String::from_utf8_lossy(&report.crash_json).contains("AppExit"));

        // The app logging 10 s after the panic is a session that survived it.
        let late = second.join("log.bgsfile");
        std::fs::write(&late, b"x").unwrap();
        set_mtime(&late, Duration::from_secs(50));
        set_mtime(&second, Duration::from_secs(50));
        assert_eq!(dead_status(&pending), SessionStatus::Abnormal);
        std::fs::remove_file(&late).unwrap();

        // And a worker that kept sampling 40 s after it is not a death throes.
        set_mtime(&sample, Duration::from_secs(20));
        set_mtime(&second, Duration::from_secs(20));
        assert_eq!(dead_status(&pending), SessionStatus::Abnormal);
    }

    #[test]
    fn post_mortem_files_in_crash_do_not_move_the_last_activity_stamp() {
        use crate::health::SessionStatus;
        // A fresh `crash_exit.bgsfile` or `monitor_progress.bgsmeta`, newer than
        // the panic snapshot by more than the 5 s tail, must still yield the
        // fatal-panic report: they live in `crash/`, which the stamp ignores.
        let dir = tmp();
        let id = gid(1);
        let gen = seed(&dir, id);
        let crash = crash_dir(&dir, id);
        let snapshot = crash.join(layout::PANIC_INFO_NAME);
        let panicked = crate::util::epoch_ms() - 60_000;
        PanicInfo {
            reason: "fatal".into(),
            file: None,
            line: 0,
            column: 0,
            timestamp: panicked,
            frames: Vec::new(),
        }
        .write_to(&snapshot)
        .unwrap();
        // The session captured until the panic, a minute ago.
        let scope = gen.join(layout::SCOPE_NAME);
        std::fs::write(&scope, "{}").unwrap();
        set_mtime(&scope, Duration::from_secs(60));
        set_mtime(&snapshot, Duration::from_secs(60));
        for name in ["crash_exit.bgsfile", "monitor_progress.bgsmeta"] {
            std::fs::write(crash.join(name), b"x").unwrap();
        }
        let pending = PendingSession {
            generation: id,
            generation_dir: gen,
            minidump: None,
            crash_info: None,
            panic_info: Some(snapshot),
        };
        assert_eq!(dead_status(&pending), SessionStatus::Crashed);
        let report = build_report(&pending, crate::util::epoch_ms());
        assert!(!String::from_utf8_lossy(&report.crash_json).contains("AppExit"));
    }

    #[test]
    fn the_bounded_scan_is_newest_first_capped_and_excludes_only_our_own() {
        let dir = tmp();
        for g in [3u64, 9, 1, 7, 5] {
            marker(&dir, gid(g), "0");
        }
        let got = |own, limit| -> Vec<GenerationId> {
            find_pending_bounded(&dir, own, limit)
                .iter()
                .map(|p| p.generation)
                .collect()
        };
        let all = vec![gid(9), gid(7), gid(5), gid(3), gid(1)];
        assert_eq!(got(None, 100), all);
        assert_eq!(got(None, 2), vec![gid(9), gid(7)]);
        // Only our own id is skipped. A peer stamped after us (a clock that
        // stepped back, or one that ran ahead) is just as pending as an older
        // one, not postponed for as long as the clock lags.
        assert_eq!(got(Some(gid(7)), 100), vec![gid(9), gid(5), gid(3), gid(1)]);
        assert!(got(None, 0).is_empty());
    }

    #[test]
    fn numeric_order_holds_at_digit_count_boundaries() {
        let dir = tmp();
        for ms in [9u64, 10, 99, 100, 1_000_000_000_000, 999_999_999_999] {
            marker(&dir, GenerationId::new(ms, 5), "0");
        }
        let got: Vec<u64> = gens(&dir).iter().map(|g| g.ms).collect();
        assert_eq!(
            got,
            vec![1_000_000_000_000, 999_999_999_999, 100, 99, 10, 9]
        );
    }

    #[test]
    fn entries_that_are_not_ids_and_generations_without_a_marker_are_neither_probed_nor_counted() {
        let dir = tmp();
        marker(&dir, gid(1), "0");
        // Not ids, whatever else they hold.
        for junk in ["12", "1-02", "x-1", "1-2.gc", "9-9-9", ".DS_Store"] {
            let p = layout::generations_dir(&dir).join(junk);
            std::fs::create_dir_all(p.join(layout::CRASH_DIR)).unwrap();
            std::fs::write(p.join(layout::CRASH_DIR).join(layout::ALIVE_NAME), "0").unwrap();
        }
        // Newer generations that ended cleanly (no marker): plenty, so that if
        // they spent the scan's slots (limit 1 allows 16) the crash would be lost.
        for n in 100..140 {
            seed(&dir, gid(n));
        }
        let got: Vec<_> = find_pending_bounded(&dir, None, 1)
            .iter()
            .map(|p| p.generation)
            .collect();
        assert_eq!(got, vec![gid(1)]);
    }

    #[test]
    fn live_peers_use_a_probe_cap_of_their_own_not_the_candidate_slots() {
        let dir = tmp();
        marker(&dir, gid(1), "0");
        // More live peers (each holding its lock) than a limit of 1 has slots
        // (16), all newer than the crashed one.
        let mut locks = Vec::new();
        for n in 100..130 {
            marker(&dir, gid(n), "4294967290");
            locks.push(try_claim(&Session::lock_path(&dir, gid(n))).unwrap());
        }
        let got: Vec<_> = find_pending_bounded(&dir, None, 1)
            .iter()
            .map(|p| p.generation)
            .collect();
        assert_eq!(got, vec![gid(1)], "the crash is not pushed out of the scan");
        drop(locks);
    }

    #[test]
    fn the_unbounded_pass_walks_past_any_number_of_live_peers_to_an_older_crash() {
        let dir = tmp();
        marker(&dir, gid(1), "0");
        let mut locks = Vec::new();
        for n in 100..110 {
            marker(&dir, gid(n), "4294967290");
            locks.push(try_claim(&Session::lock_path(&dir, gid(n))).unwrap());
        }
        liveness::HELD_CAP_FOR_TEST.with(|c| c.set(Some(4)));
        let _reset = scopeguard_cap();
        // The launch path stops at its cap of probed peers...
        let bounded: Vec<_> = find_pending_bounded(&dir, None, 8)
            .iter()
            .map(|p| p.generation)
            .collect();
        assert!(bounded.is_empty(), "the cap is reached first: {bounded:?}");
        // ...the worker's pass does not.
        let all: Vec<_> = find_pending(&dir, None)
            .iter()
            .map(|p| p.generation)
            .collect();
        assert_eq!(all, vec![gid(1)]);
        drop(locks);
    }

    struct ResetCap;
    impl Drop for ResetCap {
        fn drop(&mut self) {
            liveness::HELD_CAP_FOR_TEST.with(|c| c.set(None));
        }
    }
    fn scopeguard_cap() -> ResetCap {
        ResetCap
    }

    #[test]
    fn an_undone_attempt_is_not_counted() {
        let dir = tmp();
        marker(&dir, gid(1), "0");
        let pending = find_pending(&dir, None).pop().unwrap();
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
            marker(&dir, gid(g), "0");
        }
        // Session 2 was tried before (and the process died doing it).
        std::fs::write(attempts_path(&crash_dir(&dir, gid(2))), "1").unwrap();
        let got: Vec<_> = find_pending_bounded(&dir, None, 2)
            .iter()
            .map(|p| p.generation)
            .collect();
        // The one already tried comes first, so it advances even if the newest
        // keeps killing the process.
        assert_eq!(got, vec![gid(2), gid(6), gid(5)]);
    }

    #[test]
    fn a_free_lock_means_the_session_died_whatever_pid_its_marker_names() {
        let dir = tmp();
        marker(&dir, gid(1), "1"); // a pid that is alive here
        std::fs::write(Session::lock_path(&dir, gid(1)), "").unwrap();
        assert_eq!(gens(&dir), vec![gid(1)]);
    }

    #[test]
    fn a_held_lock_means_alive_whatever_pid_its_marker_names() {
        let dir = tmp();
        marker(&dir, gid(1), "4294967290"); // not a pid in this namespace
        let _held = try_claim(&Session::lock_path(&dir, gid(1))).unwrap();
        assert!(gens(&dir).is_empty());
    }

    #[test]
    fn a_launching_session_between_lock_file_and_lock_is_not_recovered() {
        // Created the lock file, not yet locked it, not yet written its pid.
        let dir = tmp();
        let m = marker(&dir, gid(1), "");
        std::fs::write(Session::lock_path(&dir, gid(1)), "").unwrap();
        assert!(gens(&dir).is_empty(), "fresh and empty: still launching");
        set_mtime(&m, Duration::from_secs(120));
        assert_eq!(
            gens(&dir),
            vec![gid(1)],
            "an old empty marker is a dead launch"
        );
    }

    #[test]
    fn without_locks_the_marker_pid_decides() {
        let dir = tmp();
        marker(&dir, gid(1), "4294967290");
        std::fs::write(Session::lock_path(&dir, gid(1)), "").unwrap();
        #[cfg(unix)]
        {
            marker(&dir, gid(2), "1");
            std::fs::write(Session::lock_path(&dir, gid(2)), "").unwrap();
        }
        FORCE_UNSUPPORTED.with(|f| f.set(true));
        let found = gens(&dir);
        FORCE_UNSUPPORTED.with(|f| f.set(false));
        // Dead pid: recovered. Live pid (unix): left alone.
        assert_eq!(found, vec![gid(1)]);
    }

    #[cfg(unix)]
    #[test]
    fn an_unwritable_leftover_lock_file_does_not_hide_a_crash() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp();
        marker(&dir, gid(1), "4294967290");
        let lock = Session::lock_path(&dir, gid(1));
        std::fs::write(&lock, "").unwrap();
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o444)).unwrap();
        assert_eq!(gens(&dir), vec![gid(1)]);
    }

    #[test]
    fn a_fresh_heartbeat_keeps_a_lockless_session_alive_whatever_its_pid() {
        // No lock file (the filesystem has none): the marker's pid, even our own
        // (a peer in another pid namespace), must not condemn a beating session.
        let dir = tmp();
        let m = marker(&dir, gid(1), &std::process::id().to_string());
        let beat = heartbeat_path(&m);
        assert_eq!(beat.file_name().unwrap(), layout::ALIVE_BEAT_NAME);
        std::fs::write(&beat, "").unwrap();
        assert!(gens(&dir).is_empty(), "heartbeat is fresh: alive");
        set_mtime(&beat, HEARTBEAT_STALE * 2);
        assert_eq!(gens(&dir), vec![gid(1)], "quiet heartbeat: crashed");
    }

    #[test]
    fn a_lock_file_that_vanishes_under_the_scan_is_not_evidence_of_a_crash() {
        // A lock-less session unlinks its lock file before it writes its
        // heartbeat; a peer that saw the file must fall back to the beat.
        let dir = tmp();
        let m = marker(&dir, gid(1), "4294967290");
        let lock = Session::lock_path(&dir, gid(1));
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
        let m = marker(&dir, gid(1), "4294967290");
        let beat = heartbeat_path(&m);
        std::fs::write(&beat, "").unwrap();
        let f = std::fs::OpenOptions::new().write(true).open(&beat).unwrap();
        f.set_modified(SystemTime::now() + Duration::from_secs(3600))
            .unwrap();
        drop(f);
        assert!(gens(&dir).is_empty());
    }

    #[test]
    fn claim_pending_gives_up_if_the_session_took_its_lock_since_the_scan() {
        let dir = tmp();
        marker(&dir, gid(1), "4294967290");
        std::fs::write(Session::lock_path(&dir, gid(1)), "").unwrap();
        let pending = find_pending(&dir, None);
        assert_eq!(pending.len(), 1);
        // The launching session finishes locking after the scan.
        let _live = try_claim(&Session::lock_path(&dir, gid(1))).unwrap();
        assert!(claim_pending(&dir, &pending[0]).is_none());
    }

    #[test]
    fn a_second_claimant_of_one_session_is_refused() {
        let dir = tmp();
        marker(&dir, gid(1), "0");
        let pending = find_pending(&dir, None);
        let first = claim_pending(&dir, &pending[0]).expect("first");
        assert!(first.is_some());
        assert!(claim_pending(&dir, &pending[0]).is_none(), "held");
    }

    // The orphan sweep.

    fn sweep_all(dir: &Path, own: Option<GenerationId>) {
        gc_orphans(dir, own);
    }

    fn exists(dir: &Path, id: GenerationId) -> bool {
        gen_dir(dir, id).exists()
    }

    #[test]
    fn the_sweep_never_removes_a_live_generation() {
        let dir = tmp();
        // A live peer: marker and held lock.
        marker(&dir, gid(1), "4294967290");
        let _lock = try_claim(&Session::lock_path(&dir, gid(1))).unwrap();
        age(&dir, gid(1));
        // A crashed one: its marker is its claim to recovery.
        marker(&dir, gid(2), "0");
        age(&dir, gid(2));
        // Our own, whatever it holds.
        seed(&dir, gid(3));
        age(&dir, gid(3));
        // No marker and a lock a peer holds (it is mid-launch or releasing).
        seed(&dir, gid(4));
        let _held = try_claim(&Session::lock_path(&dir, gid(4))).unwrap();
        age(&dir, gid(4));
        sweep_all(&dir, Some(gid(3)));
        for n in 1..=4 {
            assert!(exists(&dir, gid(n)), "generation {n} must survive");
        }
        assert!(Session::lock_path(&dir, gid(4)).exists());
    }

    #[test]
    fn the_sweep_leaves_a_young_generation_alone_and_removes_a_stale_one() {
        let dir = tmp();
        // No marker yet, as a generation being created: untouched for under 30 s.
        seed(&dir, gid(1));
        // A clean exit long ago.
        seed(&dir, gid(2));
        std::fs::write(layout::parts_dir(&gen_dir(&dir, gid(2))).join("x"), "x").unwrap();
        age(&dir, gid(2));
        sweep_all(&dir, None);
        assert!(exists(&dir, gid(1)), "young");
        assert!(!exists(&dir, gid(2)), "stale and free");
        assert!(
            !layout::gc_dir(&dir, gid(2)).exists(),
            "no transient name is left behind"
        );
    }

    #[test]
    fn a_generation_with_no_crash_directory_is_swept_through_a_lock_it_creates() {
        let dir = tmp();
        std::fs::create_dir_all(gen_dir(&dir, gid(1)).join(layout::PARTS_DIR)).unwrap();
        set_mtime(&gen_dir(&dir, gid(1)), Duration::from_secs(3600));
        sweep_all(&dir, None);
        assert!(!exists(&dir, gid(1)));
        // And a live one is not removed just because its crash dir is missing: it
        // holds the lock a sweeper must first take, so it cannot be here without
        // one. A creator resuming after the sweeper made `crash/` fails its lock
        // as `Held`, or loses its parent to the rename.
        std::fs::create_dir_all(gen_dir(&dir, gid(2)).join(layout::PARTS_DIR)).unwrap();
        std::fs::create_dir_all(crash_dir(&dir, gid(2))).unwrap();
        let _creator = try_claim(&Session::lock_path(&dir, gid(2))).unwrap();
        age(&dir, gid(2));
        sweep_all(&dir, None);
        assert!(exists(&dir, gid(2)));
    }

    #[test]
    fn a_sweeper_that_finds_a_session_marker_in_the_renamed_directory_renames_it_back() {
        // The lock-less corner: a creator wrote its pid without our lock.
        // Simulated by a marker that appears once the lock is taken.
        let dir = tmp();
        seed(&dir, gid(1));
        age(&dir, gid(1));
        // The directory is renamed to `.gc` by the sweep; replay its steps with
        // the marker already in place inside the renamed directory.
        let gc = layout::gc_dir(&dir, gid(1));
        std::fs::rename(gen_dir(&dir, gid(1)), &gc).unwrap();
        std::fs::write(layout::crash_dir(&gc).join(layout::ALIVE_NAME), "4242").unwrap();
        std::fs::write(layout::crash_dir(&gc).join(layout::ALIVE_LOCK_NAME), "").unwrap();
        sweep_all(&dir, None);
        assert!(exists(&dir, gid(1)), "renamed back, session untouched");
        assert!(!gc.exists());
        assert!(
            !Session::lock_path(&dir, gid(1)).exists(),
            "a free lock file is not left beside the live marker"
        );
        assert_eq!(
            std::fs::read_to_string(Session::marker_path(&dir, gid(1))).unwrap(),
            "4242"
        );
    }

    /// Clears the sweep hook when a test ends, however it ends.
    struct ClearHook;
    impl Drop for ClearHook {
        fn drop(&mut self) {
            liveness::AFTER_CLAIM.with(|h| *h.borrow_mut() = None);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_rename_with_a_late_marker_still_removes_the_sweeps_free_lock() {
        let dir = tmp();
        seed(&dir, gid(1));
        age(&dir, gid(1));
        let _clear = ClearHook;
        let data = dir.clone();
        liveness::AFTER_CLAIM.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |generation: &Path| {
                std::fs::write(
                    layout::crash_dir(generation).join(layout::ALIVE_NAME),
                    "4242",
                )
                .unwrap();
                // A non-empty directory on the target name makes the rename fail.
                let gc = layout::gc_dir(&data, gid(1));
                std::fs::create_dir_all(gc.join("x")).unwrap();
            }));
        });
        sweep_all(&dir, None);
        let lock = layout::crash_dir(&gen_dir(&dir, gid(1))).join(layout::ALIVE_LOCK_NAME);
        assert!(!lock.exists(), "no free lock beside the live marker");
        assert!(Session::marker_path(&dir, gid(1)).exists());
    }

    #[test]
    fn a_marker_a_late_creator_wrote_under_the_sweepers_lock_is_renamed_back_by_the_sweep_itself() {
        let dir = tmp();
        seed(&dir, gid(1));
        age(&dir, gid(1));
        let _clear = ClearHook;
        liveness::AFTER_CLAIM.with(|h| {
            *h.borrow_mut() = Some(Box::new(|generation: &Path| {
                std::fs::write(
                    layout::crash_dir(generation).join(layout::ALIVE_NAME),
                    "4242",
                )
                .unwrap();
            }));
        });
        sweep_all(&dir, None);
        assert!(exists(&dir, gid(1)), "renamed back, session untouched");
        assert!(!layout::gc_dir(&dir, gid(1)).exists());
        assert_eq!(
            std::fs::read_to_string(Session::marker_path(&dir, gid(1))).unwrap(),
            "4242"
        );
        assert!(
            !Session::lock_path(&dir, gid(1)).exists(),
            "the lock file the sweep made is not left free beside the session's marker"
        );
    }

    #[test]
    fn a_sweep_blocked_by_a_leftover_gc_directory_leaves_no_free_lock_and_keeps_the_directory() {
        let dir = tmp();
        seed(&dir, gid(1));
        age(&dir, gid(1));
        // A non-empty `.gc` already in the way: the rename fails.
        let gc = layout::gc_dir(&dir, gid(1));
        std::fs::create_dir_all(gc.join("keep")).unwrap();
        std::fs::write(gc.join("keep/x"), "x").unwrap();
        // finish_sweep (earlier in the same pass) would remove it; call sweep alone.
        super::liveness::gc_orphans_sweep_for_test(&dir, gid(1));
        assert!(exists(&dir, gid(1)), "the directory stays");
        assert!(
            !Session::lock_path(&dir, gid(1)).exists(),
            "the lock file the sweep made is gone"
        );
    }

    #[test]
    fn cleanup_removes_a_lock_file_only_if_it_is_still_the_one_that_was_held() {
        let dir = tmp();
        let ours = dir.join("ours.bgslock");
        let replacement = dir.join("replacement.bgslock");
        std::fs::write(&ours, "").unwrap();
        std::fs::write(&replacement, "").unwrap();
        let ident = liveness::lock_identity_for_test(&ours);
        // A different file under the cleaned-up name keeps it (unix; Windows has
        // no identity and removes only a free file, which this one is).
        #[cfg(unix)]
        {
            liveness::remove_lock_if_ours_for_test(&replacement, ident);
            assert!(replacement.exists(), "someone else's file is kept");
        }
        liveness::remove_lock_if_ours_for_test(&ours, ident);
        assert!(!ours.exists(), "the file that was held is removed");
    }

    #[test]
    fn cleanup_without_an_identity_leaves_a_held_lock_alone() {
        let dir = tmp();
        let path = dir.join("alive.bgslock");
        let held = try_claim(&path).unwrap();
        liveness::remove_lock_if_ours_for_test(&path, None);
        assert!(path.exists(), "a held lock file is a replacement's: kept");
        drop(held);
        liveness::remove_lock_if_ours_for_test(&path, None);
        assert!(!path.exists(), "a free one is removed");
        liveness::remove_lock_if_ours_for_test(&path, None);
        assert!(!path.exists(), "and none is made to be removed");
    }

    #[test]
    fn a_marked_leftover_whose_original_name_is_taken_again_moves_to_a_free_id() {
        let dir = tmp();
        seed(&dir, gid(1));
        let gc = layout::gc_dir(&dir, gid(1));
        std::fs::rename(gen_dir(&dir, gid(1)), &gc).unwrap();
        std::fs::write(layout::crash_dir(&gc).join(layout::ALIVE_NAME), "4242").unwrap();
        std::fs::create_dir_all(layout::parts_dir(&gen_dir(&dir, gid(1)))).unwrap(); // taken again, no crash/
        set_mtime(&gen_dir(&dir, gid(1)), Duration::from_secs(3600));
        sweep_all(&dir, None);
        assert!(!gc.exists(), "not left to fail on every launch");
        let moved = layout::GenerationId {
            ms: gid(1).ms + 1,
            pid: gid(1).pid,
        };
        assert!(
            layout::crash_dir(&layout::generation_dir(&dir, moved))
                .join(layout::ALIVE_NAME)
                .exists(),
            "the marked evidence is kept, under the next free id"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_marker_that_cannot_be_read_counts_as_evidence_not_as_none() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp();
        seed(&dir, gid(1));
        let gc = layout::gc_dir(&dir, gid(1));
        std::fs::rename(gen_dir(&dir, gid(1)), &gc).unwrap();
        let m = layout::crash_dir(&gc).join(layout::ALIVE_NAME);
        std::fs::write(&m, "4242").unwrap();
        std::fs::set_permissions(&m, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(&m).is_ok() {
            return; // running with rights that ignore the mode (root)
        }
        sweep_all(&dir, None);
        assert!(!gc.exists());
        assert!(exists(&dir, gid(1)), "handed back, not deleted");
    }

    #[test]
    fn a_marked_leftover_beside_a_fresh_bare_original_is_left_and_the_original_is_not_swept() {
        let dir = tmp();
        seed(&dir, gid(1));
        let gc = layout::gc_dir(&dir, gid(1));
        std::fs::rename(gen_dir(&dir, gid(1)), &gc).unwrap();
        std::fs::write(layout::crash_dir(&gc).join(layout::ALIVE_NAME), "4242").unwrap();
        std::fs::create_dir_all(layout::parts_dir(&gen_dir(&dir, gid(1)))).unwrap();
        sweep_all(&dir, None);
        assert!(gc.exists(), "left for a later pass");
        assert!(!layout::crash_dir(&gen_dir(&dir, gid(1))).exists());
        // Aged, with the leftover still in the way: the sweep leaves it to finish_sweep.
        set_mtime(&gen_dir(&dir, gid(1)), Duration::from_secs(3600));
        sweep_all(&dir, None);
        assert!(!gc.exists(), "moved by finish_sweep");
    }

    #[test]
    fn a_marked_leftover_whose_original_is_the_same_session_rebuilding_is_removed() {
        let dir = tmp();
        seed(&dir, gid(1));
        let gc = layout::gc_dir(&dir, gid(1));
        std::fs::rename(gen_dir(&dir, gid(1)), &gc).unwrap();
        std::fs::write(layout::crash_dir(&gc).join(layout::ALIVE_NAME), "4242").unwrap();
        seed(&dir, gid(1));
        sweep_all(&dir, None);
        assert!(!gc.exists());
        let moved = layout::GenerationId {
            ms: gid(1).ms + 1,
            pid: gid(1).pid,
        };
        assert!(
            !layout::generation_dir(&dir, moved).exists(),
            "no second copy"
        );
    }

    #[test]
    fn an_unmarked_leftover_whose_original_name_is_taken_again_is_removed() {
        let dir = tmp();
        seed(&dir, gid(1));
        let gc = layout::gc_dir(&dir, gid(1));
        std::fs::rename(gen_dir(&dir, gid(1)), &gc).unwrap();
        seed(&dir, gid(1));
        sweep_all(&dir, None);
        assert!(!gc.exists());
        assert!(exists(&dir, gid(1)));
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_another_sweep_restored_first_does_not_keep_the_sweeps_free_lock() {
        let dir = tmp();
        seed(&dir, gid(1));
        age(&dir, gid(1));
        let _clear = ClearHook;
        // After our rename, a second sweep finds the late marker and moves the
        // directory back (it cannot take the lock we still hold).
        let data = dir.clone();
        liveness::AFTER_RENAME.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |generation: &Path| {
                let gc = layout::gc_dir(&data, gid(1));
                std::fs::write(layout::crash_dir(&gc).join(layout::ALIVE_NAME), "4242").unwrap();
                std::fs::rename(&gc, generation).unwrap();
            }));
        });
        sweep_all(&dir, None);
        liveness::AFTER_RENAME.with(|h| *h.borrow_mut() = None);
        assert!(exists(&dir, gid(1)));
        assert!(
            !Session::lock_path(&dir, gid(1)).exists(),
            "no free lock file beside the live marker"
        );
    }

    #[test]
    fn an_empty_marker_a_creator_left_under_the_sweepers_lock_is_removed_with_the_directory() {
        let dir = tmp();
        seed(&dir, gid(1));
        age(&dir, gid(1));
        let _clear = ClearHook;
        liveness::AFTER_CLAIM.with(|h| {
            *h.borrow_mut() = Some(Box::new(|generation: &Path| {
                std::fs::write(layout::crash_dir(generation).join(layout::ALIVE_NAME), "").unwrap();
            }));
        });
        sweep_all(&dir, None);
        assert!(
            !exists(&dir, gid(1)),
            "a creator that restarts, not a crash"
        );
        assert!(!layout::gc_dir(&dir, gid(1)).exists());
    }

    #[test]
    fn an_empty_marker_in_a_leftover_gc_directory_is_a_dead_creator_and_is_removed() {
        let dir = tmp();
        seed(&dir, gid(1));
        let gc = layout::gc_dir(&dir, gid(1));
        std::fs::rename(gen_dir(&dir, gid(1)), &gc).unwrap();
        std::fs::write(layout::crash_dir(&gc).join(layout::ALIVE_NAME), "").unwrap();
        sweep_all(&dir, None);
        assert!(!gc.exists());
        assert!(!exists(&dir, gid(1)));
    }

    #[test]
    fn a_full_disk_that_cannot_create_the_lock_frees_only_the_parts() {
        let dir = tmp();
        let id = gid(1);
        seed(&dir, id);
        let part = layout::part_dir(&gen_dir(&dir, id), 1);
        std::fs::create_dir_all(&part).unwrap();
        std::fs::write(part.join("log.bgsfile"), vec![0u8; 1024]).unwrap();
        std::fs::write(gen_dir(&dir, id).join(layout::SCOPE_NAME), "{}").unwrap();
        std::fs::write(crash_dir(&dir, id).join(layout::CRASH_INFO_NAME), "x").unwrap();
        age(&dir, id);
        for kind in [
            std::io::ErrorKind::StorageFull,
            std::io::ErrorKind::QuotaExceeded,
        ] {
            FORCE_UNAVAILABLE.with(|f| f.set(Some(kind)));
            sweep_all(&dir, None);
            FORCE_UNAVAILABLE.with(|f| f.set(None));
            assert!(
                std::fs::read_dir(layout::parts_dir(&gen_dir(&dir, id)))
                    .unwrap()
                    .next()
                    .is_none(),
                "{kind:?}: the bulk of the bytes is freed"
            );
            // Nothing else: never renamed, `crash/` and the directory untouched.
            assert!(crash_dir(&dir, id).join(layout::CRASH_INFO_NAME).exists());
            assert!(gen_dir(&dir, id).join(layout::SCOPE_NAME).exists());
            assert!(!layout::gc_dir(&dir, id).exists());
            std::fs::create_dir_all(&part).unwrap();
        }
        // A later sweep, with space, takes the shell.
        sweep_all(&dir, None);
        assert!(!exists(&dir, id));
    }

    #[test]
    fn a_lock_that_cannot_be_opened_for_another_reason_keeps_the_directory() {
        let dir = tmp();
        seed(&dir, gid(1));
        std::fs::write(Session::lock_path(&dir, gid(1)), "").unwrap();
        age(&dir, gid(1));
        for kind in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::Other,
        ] {
            FORCE_UNAVAILABLE.with(|f| f.set(Some(kind)));
            sweep_all(&dir, None);
            FORCE_UNAVAILABLE.with(|f| f.set(None));
            assert!(exists(&dir, gid(1)), "{kind:?}: a live peer may hold it");
        }
        // And a full disk with an EXISTING lock file is no licence either.
        FORCE_UNAVAILABLE.with(|f| f.set(Some(std::io::ErrorKind::StorageFull)));
        sweep_all(&dir, None);
        FORCE_UNAVAILABLE.with(|f| f.set(None));
        assert!(exists(&dir, gid(1)));
        assert_eq!(
            std::fs::read_dir(layout::parts_dir(&gen_dir(&dir, gid(1))))
                .unwrap()
                .count(),
            0
        );
    }

    #[test]
    fn on_a_lockless_filesystem_the_sweep_takes_the_same_order_and_collects_clean_ends() {
        let dir = tmp();
        seed(&dir, gid(1));
        age(&dir, gid(1));
        FORCE_UNSUPPORTED.with(|f| f.set(true));
        sweep_all(&dir, None);
        FORCE_UNSUPPORTED.with(|f| f.set(false));
        assert!(!exists(&dir, gid(1)));
        assert!(!layout::gc_dir(&dir, gid(1)).exists());
    }

    #[test]
    fn the_sweep_also_clears_health_leftovers_of_swept_generations_only() {
        let dir = tmp();
        let health = dir.join("health");
        std::fs::create_dir_all(&health).unwrap();
        marker(&dir, gid(1), "4294967290"); // a peer
        let _lock = try_claim(&Session::lock_path(&dir, gid(1))).unwrap();
        for n in [1, 2, 3] {
            std::fs::write(health.join(format!("{}.live", gid(n))), "{}").unwrap();
        }
        std::fs::write(health.join(format!("{}.acked", gid(2))), "").unwrap();
        sweep_all(&dir, Some(gid(3)));
        assert!(health.join(format!("{}.live", gid(1))).exists(), "peer");
        assert!(!health.join(format!("{}.live", gid(2))).exists());
        assert!(!health.join(format!("{}.acked", gid(2))).exists());
        assert!(health.join(format!("{}.live", gid(3))).exists(), "own");
    }

    #[test]
    fn a_file_in_the_generations_directory_is_not_a_generation() {
        let dir = tmp();
        std::fs::create_dir_all(layout::generations_dir(&dir)).unwrap();
        let stray = layout::generations_dir(&dir).join("README");
        std::fs::write(&stray, "x").unwrap();
        sweep_all(&dir, None);
        assert!(stray.exists());
        assert!(gens(&dir).is_empty());
    }
}
