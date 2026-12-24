//
//  session.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Session generations and liveness markers.
//!
//! Each launch claims a fresh generation, named `<capture-start ms>-<pid>`, by
//! **atomically** creating its directory under `capture/generations/` (`mkdir`
//! fails if the name exists), so two processes sharing a data dir never collide on
//! a generation (which would corrupt the append streams). The process id keeps ids
//! apart within one pid namespace; a clash (pid namespaces sharing a directory, one
//! process relaunching within a millisecond, a clock that stepped back) takes the
//! next millisecond. A clean shutdown removes the marker; a marker surviving into
//! the next launch means an abnormal exit.
//!
//! Creation survives a peer's orphan sweep for any pause length: every step after
//! the `mkdir` can fail because the sweep took the directory, and any such failure
//! restarts creation with a fresh id (a small bounded number of times) instead of
//! carrying on in a directory that may be removed underneath the session.

use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::Ordering;

use bugsee_evidence::layout::{self, GenerationId};

use crate::claim::ClaimOutcome;

/// How many ids creation tries before the session falls back to memory.
const MAX_BEGIN_ATTEMPTS: u32 = 16;

/// A launched session: owns its generation and liveness marker.
pub struct Session {
    data_dir: PathBuf,
    generation: GenerationId,
    /// The OS lock on `crash/alive.bgslock`, held for the session's life. Peers
    /// sharing the data dir (including from another pid namespace) probe it to tell
    /// a live session from a crashed one; the kernel drops it when this process
    /// dies. `None` when the session has no lock file (the filesystem rejects
    /// locks, or the file could not be locked), in which case the pid in the marker
    /// and the heartbeat are all a peer has and the lock file is deliberately
    /// absent.
    _lock: Option<crate::claim::Claim>,
}

/// Why one attempt to create a generation did not produce a session.
enum Attempt {
    /// The id is taken, or the directory was swept under the creator: take
    /// another id.
    Restart,
    /// The data directory cannot take a session at all.
    Failed(std::io::Error),
}

impl Attempt {
    /// A step failed on `e`: a vanished directory means a sweep took it.
    fn step(e: std::io::Error) -> Attempt {
        match e.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::AlreadyExists => Attempt::Restart,
            _ => Attempt::Failed(e),
        }
    }
}

#[cfg(test)]
type Hook = std::cell::RefCell<Option<Box<dyn Fn(&Path)>>>;

#[cfg(test)]
thread_local! {
    /// Test hook: runs after the generation directory exists and before the first
    /// step inside it, with the directory's path, so a test can play the sweeper.
    static AFTER_MKDIR: Hook = const { std::cell::RefCell::new(None) };
    /// Test hook: runs after the marker is created and before the lock is taken.
    static AFTER_MARKER: Hook = const { std::cell::RefCell::new(None) };
}

impl Session {
    /// Begin a session: atomically claim a free generation and write its
    /// liveness marker.
    pub fn begin(data_dir: &Path) -> std::io::Result<Session> {
        // Read when the session begins, never cached at launch: a fork child must
        // build its id from its own pid.
        let pid = std::process::id();
        Session::begin_from(
            data_dir,
            GenerationId::new(crate::util::epoch_ms().max(0) as u64, pid),
        )
    }

    /// [`Session::begin`] starting from the id `first`, taking the next
    /// millisecond for each one that is in use.
    fn begin_from(data_dir: &Path, first: GenerationId) -> std::io::Result<Session> {
        std::fs::create_dir_all(layout::generations_dir(data_dir))?;
        let mut candidate = first;
        let mut last_error = None;
        for _ in 0..MAX_BEGIN_ATTEMPTS {
            match Session::try_begin(data_dir, candidate) {
                Ok(session) => return Ok(session),
                Err(Attempt::Failed(e)) => return Err(e),
                Err(Attempt::Restart) => {
                    last_error = Some(candidate);
                    candidate = candidate.next_ms();
                }
            }
        }
        Err(std::io::Error::other(format!(
            "could not create a session generation (last tried {})",
            last_error.unwrap_or(candidate)
        )))
    }

    /// One try at creating generation `id`.
    fn try_begin(data_dir: &Path, id: GenerationId) -> Result<Session, Attempt> {
        let dir = layout::generation_dir(data_dir, id);
        // Exclusive: fails if the name exists. The parent is made again each time,
        // since nothing may be assumed about a directory a sweep has been in.
        match std::fs::create_dir(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(layout::generations_dir(data_dir))
                    .map_err(Attempt::Failed)?;
                std::fs::create_dir(&dir).map_err(Attempt::step)?;
            }
            Err(e) => return Err(Attempt::step(e)),
        }
        // From here, a failure that restarts must remove what it made.
        let result = Session::populate(data_dir, id, &dir);
        if result.is_err() {
            let _ = std::fs::remove_dir_all(&dir);
        }
        result
    }

    fn populate(data_dir: &Path, id: GenerationId, dir: &Path) -> Result<Session, Attempt> {
        #[cfg(test)]
        AFTER_MKDIR.with(|h| {
            if let Some(hook) = h.borrow().as_ref() {
                hook(dir);
            }
        });
        // `mkdir` cannot see a health record that still names this id (a clean
        // session's directory is collected while its record waits for the host),
        // and an id reused after a clock step with a repeated pid would have the
        // new session's outcome dropped as already settled.
        if crate::health::has_record(data_dir, id) {
            return Err(Attempt::Restart);
        }
        let crash = layout::crash_dir(dir);
        std::fs::create_dir(&crash).map_err(Attempt::step)?;
        std::fs::create_dir(layout::parts_dir(dir)).map_err(Attempt::step)?;

        let marker = crash.join(layout::ALIVE_NAME);
        // `create_new` and no parents: a swept directory fails here as `NotFound`.
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&marker)
            .map_err(Attempt::step)?;
        #[cfg(test)]
        AFTER_MARKER.with(|h| {
            if let Some(hook) = h.borrow().as_ref() {
                hook(dir);
            }
        });
        // Lock BEFORE writing the pid: the marker is empty (and fresh, so peers skip
        // it) until then.
        let lock = match Session::take_lock(&crash) {
            Ok(lock) => lock,
            Err(attempt) => {
                // Held: a sweeper has the lock and may remove the directory.
                // Our own empty marker must not outlive this attempt, or it would
                // later look like a session that never ran, recovered as a crash.
                drop(f);
                let _ = std::fs::remove_file(&marker);
                return Err(attempt);
            }
        };
        if lock.is_none() {
            // No kernel lock to tell peers we are alive: a heartbeat file,
            // touched by the worker, is the substitute.
            if let Err(e) = std::fs::write(crash.join(layout::ALIVE_BEAT_NAME), b"") {
                if e.kind() == std::io::ErrorKind::NotFound {
                    return Err(Attempt::Restart);
                }
            }
        }
        let _ = write!(f, "{}", std::process::id());
        Ok(Session {
            data_dir: data_dir.to_path_buf(),
            generation: id,
            _lock: lock,
        })
    }

    /// Take `crash/alive.bgslock`, or leave no lock file at all.
    ///
    /// A peer's probe never takes the lock (unix), but on Windows it momentarily
    /// does, so a contended claim is retried briefly. A claim that stays `Held` is a
    /// sweeper's: the caller restarts with a fresh id. If the lock cannot be held
    /// with kernel enforcement for any other reason the file is removed: a lock file
    /// that exists but is not held reads as "that session died" to every peer, which
    /// would have them recover (and delete) this live session. Without the file
    /// peers fall back to the heartbeat and the pid in the marker.
    fn take_lock(crash: &Path) -> Result<Option<crate::claim::Claim>, Attempt> {
        let path = crash.join(layout::ALIVE_LOCK_NAME);
        // A dying process starts no claim (see `claim`): its session stays
        // lock-less, on the heartbeat, rather than looking like a sweeper's.
        if crate::crash_flush::is_dying() {
            let _ = std::fs::remove_file(&path);
            return Ok(None);
        }
        let mut held = false;
        for attempt in 0..20 {
            match crate::claim::try_claim_cause(&path) {
                ClaimOutcome::Got(claim) if claim.is_os_locked() => return Ok(Some(claim)),
                // Thread-only (the filesystem rejects locks): useless to peers.
                ClaimOutcome::Got(_) => {
                    held = false;
                    break;
                }
                // The sweep took the directory: restart.
                ClaimOutcome::Unavailable(cause) if cause.is_missing_parent() => {
                    return Err(Attempt::Restart);
                }
                ClaimOutcome::Held => held = true,
                ClaimOutcome::Unavailable(_) => held = false,
            }
            if attempt < 19 {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
        if held {
            return Err(Attempt::Restart);
        }
        let _ = std::fs::remove_file(&path);
        Ok(None)
    }

    /// Keep this session's lock until the process exits instead of releasing it
    /// when the session is dropped. For an unclean shutdown, where a detached
    /// worker or uploader may still be writing this session's data: releasing the
    /// lock would let a peer recover the session as a crash and delete its parts
    /// underneath them. The kernel drops the lock when the process ends.
    pub(crate) fn keep_lock_until_exit(&mut self) {
        std::mem::forget(self._lock.take());
    }

    /// The data directory this session lives in.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// This session's generation id.
    pub fn generation(&self) -> GenerationId {
        self.generation
    }

    /// This session's generation directory.
    pub fn generation_dir(&self) -> PathBuf {
        layout::generation_dir(&self.data_dir, self.generation)
    }

    /// The liveness-marker path for `generation` under `data_dir`.
    pub fn marker_path(data_dir: &Path, generation: GenerationId) -> PathBuf {
        layout::crash_dir(&layout::generation_dir(data_dir, generation)).join(layout::ALIVE_NAME)
    }

    /// The liveness lock-file path for `generation`. Its presence marks a session
    /// whose liveness is arbitrated by the lock rather than the marker's pid.
    pub(crate) fn lock_path(data_dir: &Path, generation: GenerationId) -> PathBuf {
        layout::crash_dir(&layout::generation_dir(data_dir, generation))
            .join(layout::ALIVE_LOCK_NAME)
    }

    /// Mark a clean shutdown: remove this session's liveness marker. The
    /// generation directory stays for the next launch's orphan sweep.
    pub fn end(&self) {
        Session::end_generation(&self.data_dir, self.generation);
    }

    /// [`Session::end`] for a generation whose `Session` was consumed.
    pub(crate) fn end_generation(data_dir: &Path, generation: GenerationId) {
        let _ = std::fs::remove_file(Session::marker_path(data_dir, generation));
        let _ = std::fs::remove_file(Session::lock_path(data_dir, generation));
        let _ = std::fs::remove_file(crate::recovery::heartbeat_path(&Session::marker_path(
            data_dir, generation,
        )));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claim::{probe, Probe};

    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("bugsee-sess-{}", crate::util::random_hex(8)));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// Clear the creation hooks when a test ends, however it ends.
    struct Hooks;
    impl Drop for Hooks {
        fn drop(&mut self) {
            AFTER_MKDIR.with(|h| *h.borrow_mut() = None);
            AFTER_MARKER.with(|h| *h.borrow_mut() = None);
            crate::claim::AFTER_ACQUIRE_OPEN.with(|h| *h.borrow_mut() = None);
            crate::claim::FORCE_UNAVAILABLE.with(|f| f.set(None));
            crate::claim::FORCE_UNSUPPORTED.with(|f| f.set(false));
        }
    }

    #[test]
    fn a_new_session_lays_out_its_generation_directory() {
        let dir = tmp();
        let session = Session::begin(&dir).unwrap();
        let id = session.generation();
        assert_eq!(id.pid, std::process::id());
        let gen = session.generation_dir();
        assert_eq!(gen, dir.join("capture/generations").join(id.to_string()));
        assert!(layout::parts_dir(&gen).is_dir());
        let crash = layout::crash_dir(&gen);
        assert_eq!(
            std::fs::read_to_string(crash.join(layout::ALIVE_NAME)).unwrap(),
            std::process::id().to_string()
        );
        assert!(matches!(
            probe(&crash.join(layout::ALIVE_LOCK_NAME)),
            Probe::Held
        ));
        // Nothing of the old layout: no counter, no sessions tree, nothing in
        // `parts/` but part folders (here none yet).
        assert!(!dir.join("gen").exists() && !dir.join("sessions").exists());
        assert_eq!(
            std::fs::read_dir(layout::parts_dir(&gen)).unwrap().count(),
            0
        );
    }

    #[test]
    fn a_live_session_holds_its_lock_and_a_clean_end_removes_it() {
        let dir = tmp();
        let session = Session::begin(&dir).unwrap();
        let lock = Session::lock_path(&dir, session.generation());
        assert!(matches!(probe(&lock), Probe::Held));
        session.end();
        assert!(!lock.exists());
        assert!(!Session::marker_path(&dir, session.generation()).exists());
        assert!(session.generation_dir().is_dir(), "kept for the next sweep");
    }

    #[test]
    fn two_threads_in_one_millisecond_get_distinct_ids() {
        let dir = tmp();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let (dir, barrier) = (dir.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    // The same starting id for everyone: only the ms + 1 retry
                    // can tell them apart.
                    let first = GenerationId::new(5_000, std::process::id());
                    let s = Session::begin_from(&dir, first).unwrap();
                    barrier.wait();
                    s
                })
            })
            .collect();
        let sessions: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let mut ids: Vec<_> = sessions.iter().map(Session::generation).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 8);
        assert!(ids.iter().all(|id| id.ms >= 5_000 && id.ms < 5_000 + 64));
    }

    #[test]
    fn a_forced_clash_takes_the_next_millisecond() {
        let dir = tmp();
        let pid = std::process::id();
        for ms in [100, 101, 102] {
            std::fs::create_dir_all(layout::generation_dir(&dir, GenerationId::new(ms, pid)))
                .unwrap();
        }
        let s = Session::begin_from(&dir, GenerationId::new(100, pid)).unwrap();
        assert_eq!(s.generation(), GenerationId::new(103, pid));
        // The clashing directories are untouched.
        assert!(layout::generation_dir(&dir, GenerationId::new(102, pid)).is_dir());
    }

    #[test]
    fn an_id_a_health_record_still_names_is_not_taken() {
        let dir = tmp();
        let pid = std::process::id();
        std::fs::create_dir_all(dir.join("health")).unwrap();
        // A finished record, an acknowledgement tombstone and a temp file, for
        // three consecutive ids whose directories are gone.
        for (ms, name) in [(10, "json"), (11, "acked"), (12, "live.tmp")] {
            std::fs::write(dir.join("health").join(format!("{ms}-{pid}.{name}")), b"").unwrap();
        }
        let s = Session::begin_from(&dir, GenerationId::new(10, pid)).unwrap();
        assert_eq!(s.generation(), GenerationId::new(13, pid));
        // The ids it passed over left no directory behind.
        for ms in 10..13 {
            assert!(!layout::generation_dir(&dir, GenerationId::new(ms, pid)).exists());
        }
    }

    #[test]
    fn a_session_whose_lock_a_sweeper_holds_restarts_with_a_fresh_id_and_no_stray_marker() {
        let _hooks = Hooks;
        let dir = tmp();
        let pid = std::process::id();
        let sweeper = std::sync::Arc::new(std::sync::Mutex::new(None));
        let held = sweeper.clone();
        AFTER_MARKER.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |gen| {
                let mut held = held.lock().unwrap();
                if held.is_none() {
                    // The sweeper takes the lock between the marker and the lock.
                    *held = crate::claim::try_claim(
                        &layout::crash_dir(gen).join(layout::ALIVE_LOCK_NAME),
                    );
                    assert!(held.is_some());
                }
            }));
        });
        let s = Session::begin_from(&dir, GenerationId::new(50, pid)).unwrap();
        assert_eq!(s.generation(), GenerationId::new(51, pid), "fresh id");
        // The abandoned attempt's marker did not outlive it: it would later look
        // like a session that never ran, recovered as a crash.
        assert!(!Session::marker_path(&dir, GenerationId::new(50, pid)).exists());
        assert!(Session::marker_path(&dir, s.generation()).exists());
        drop(sweeper);
    }

    #[test]
    fn a_creator_swept_after_its_mkdir_restarts_and_ends_up_recorded() {
        let _hooks = Hooks;
        let dir = tmp();
        let pid = std::process::id();
        // Paused past the grace, the directory is swept (renamed, then removed)
        // before the creator's next step.
        let once = std::sync::atomic::AtomicBool::new(false);
        AFTER_MKDIR.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |gen| {
                if !once.swap(true, Ordering::SeqCst) {
                    std::fs::remove_dir_all(gen).unwrap();
                }
            }));
        });
        let s = Session::begin_from(&dir, GenerationId::new(70, pid)).unwrap();
        assert_eq!(s.generation(), GenerationId::new(71, pid));
        assert!(Session::marker_path(&dir, s.generation()).exists());
        assert!(!layout::generation_dir(&dir, GenerationId::new(70, pid)).exists());
    }

    #[test]
    fn a_creator_swept_between_its_marker_and_its_lock_restarts_too() {
        let _hooks = Hooks;
        let dir = tmp();
        let pid = std::process::id();
        let once = std::sync::atomic::AtomicBool::new(false);
        AFTER_MARKER.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |gen| {
                if !once.swap(true, Ordering::SeqCst) {
                    std::fs::remove_dir_all(gen).unwrap();
                }
            }));
        });
        let s = Session::begin_from(&dir, GenerationId::new(80, pid)).unwrap();
        assert_eq!(s.generation(), GenerationId::new(81, pid));
        assert!(matches!(
            probe(&Session::lock_path(&dir, s.generation())),
            Probe::Held
        ));
    }

    #[test]
    fn a_creator_swept_on_every_try_gives_up_instead_of_looping() {
        let _hooks = Hooks;
        let dir = tmp();
        AFTER_MKDIR.with(|h| {
            *h.borrow_mut() = Some(Box::new(|gen| std::fs::remove_dir_all(gen).unwrap()));
        });
        assert!(Session::begin(&dir).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_file_that_keeps_vanishing_under_the_claim_keeps_the_heartbeat_path() {
        let _hooks = Hooks;
        let dir = tmp();
        // Every open of a lock file is followed by its unlink: the claim runs out of
        // retries and is unavailable, which is not a sweeper's `Held`.
        let root = layout::generations_dir(&dir);
        crate::claim::AFTER_ACQUIRE_OPEN.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                for e in std::fs::read_dir(&root).into_iter().flatten().flatten() {
                    let _ = std::fs::remove_file(
                        layout::crash_dir(&e.path()).join(layout::ALIVE_LOCK_NAME),
                    );
                }
            }));
        });
        let session = Session::begin(&dir).unwrap();
        assert!(session._lock.is_none());
        let crash = layout::crash_dir(&session.generation_dir());
        assert!(!crash.join(layout::ALIVE_LOCK_NAME).exists());
        assert!(
            crash.join(layout::ALIVE_BEAT_NAME).exists(),
            "heartbeat path"
        );
        assert!(crash.join(layout::ALIVE_NAME).exists());
    }

    #[test]
    fn a_lock_that_cannot_be_opened_for_another_reason_keeps_disk_capture_without_a_lock() {
        let _hooks = Hooks;
        // A permission failure is not a sweeper: the session keeps recording, with
        // a heartbeat instead of a lock, as before.
        let dir = tmp();
        crate::claim::FORCE_UNAVAILABLE.with(|f| f.set(Some(std::io::ErrorKind::PermissionDenied)));
        let session = Session::begin(&dir).unwrap();
        crate::claim::FORCE_UNAVAILABLE.with(|f| f.set(None));
        assert!(session._lock.is_none());
        let crash = layout::crash_dir(&session.generation_dir());
        assert!(!crash.join(layout::ALIVE_LOCK_NAME).exists());
        assert!(crash.join(layout::ALIVE_BEAT_NAME).exists());
        assert!(crash.join(layout::ALIVE_NAME).exists());
    }

    #[test]
    fn a_session_on_a_filesystem_without_locks_leaves_no_lock_file() {
        let _hooks = Hooks;
        let dir = tmp();
        crate::claim::FORCE_UNSUPPORTED.with(|f| f.set(true));
        let session = Session::begin(&dir).unwrap();
        crate::claim::FORCE_UNSUPPORTED.with(|f| f.set(false));
        assert!(session._lock.is_none());
        assert!(!Session::lock_path(&dir, session.generation()).exists());
        // Instead it keeps a heartbeat file, removed on a clean end.
        let beat =
            crate::recovery::heartbeat_path(&Session::marker_path(&dir, session.generation()));
        assert!(beat.exists());
        assert_eq!(beat.file_name().unwrap(), layout::ALIVE_BEAT_NAME);
        session.end();
        assert!(!beat.exists());
    }

    #[test]
    fn keeping_the_lock_until_exit_survives_dropping_the_session() {
        let dir = tmp();
        let mut session = Session::begin(&dir).unwrap();
        let lock = Session::lock_path(&dir, session.generation());
        session.keep_lock_until_exit();
        drop(session);
        assert!(
            matches!(probe(&lock), Probe::Held),
            "a detached thread may still be writing: peers must not recover it"
        );
    }
}
