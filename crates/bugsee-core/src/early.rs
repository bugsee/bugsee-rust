//! A session that exists before the recorder does.
//!
//! A host that wants crash capture before it can launch the full SDK starts an
//! early session: a generation under the data directory, with its liveness
//! marker and the identity of the release, and nothing else. The crash handlers
//! the host layer installs write their evidence into that generation, so a
//! process that dies before the launch is recovered like any other dead session.
//!
//! The launch either takes the session over ([`crate::RecorderConfig::adopt_session`])
//! or the host ends it with [`EarlySession::end`]. A session that is never
//! ended leaves its marker, which the next launch reports as an abnormal exit.

use std::path::{Path, PathBuf};

use crate::context::SessionContext;
use crate::model::environment::App;
use crate::session::Session;
use bugsee_evidence::layout;

/// A started session with no recorder behind it.
pub struct EarlySession {
    session: Session,
    /// The data directory as the caller spelled it (possibly relative), to tell a
    /// launch that names the same directory after a `chdir`.
    requested: PathBuf,
}

impl EarlySession {
    /// Begin a session in `data_dir` that carries `app` as its identity.
    ///
    /// The identity is written first, so a crash that follows is reported for the
    /// release that crashed. Failing to write it is not fatal: the report then
    /// carries the identity of whoever recovers it.
    pub fn begin(data_dir: &Path, requested: &Path, app: App) -> std::io::Result<Self> {
        let session = Session::begin(data_dir)?;
        let context = SessionContext {
            v: 1,
            started_at: crate::util::epoch_ms(),
            app,
            errors: Vec::new(),
        };
        let _ = context.write(&session.generation_dir());
        std::fs::create_dir_all(layout::parts_dir(&session.generation_dir())).ok();
        Ok(EarlySession {
            session,
            requested: requested.to_path_buf(),
        })
    }

    /// The session's generation.
    pub fn generation(&self) -> layout::GenerationId {
        self.session.generation()
    }

    /// The data directory as it was spelled when the session began.
    pub fn requested_dir(&self) -> &Path {
        &self.requested
    }

    /// The data directory the session lives in.
    pub fn data_dir(&self) -> &Path {
        self.session.data_dir()
    }

    fn crash_dir(&self) -> PathBuf {
        layout::crash_dir(&self.session.generation_dir())
    }

    /// Where the native crash handler writes its marker.
    pub fn crash_info_path(&self) -> PathBuf {
        self.crash_dir().join(layout::CRASH_INFO_NAME)
    }

    /// Where the panic observer persists its snapshot.
    pub fn panic_info_path(&self) -> PathBuf {
        self.crash_dir().join(layout::PANIC_INFO_NAME)
    }

    /// Hand the session to a recorder.
    pub fn into_session(self) -> Session {
        self.session
    }

    /// Take a session back that a launch gave up (see
    /// [`crate::runtime::LaunchFailure`]), as the early start it was.
    /// `requested` is the spelling [`EarlySession::begin`] was given.
    pub fn from_session(session: Session, requested: PathBuf) -> Self {
        EarlySession { session, requested }
    }

    /// End the session. Clean unless the calling thread is unwinding from a
    /// panic: then the marker stays, with a note that the process is dying of
    /// that panic, so the next launch reports it.
    pub fn end(self) {
        if std::thread::panicking() {
            let _ = std::fs::write(self.crash_dir().join(layout::PANIC_UNWINDING_NAME), b"");
            return;
        }
        self.session.end();
    }

    /// Whether a native crash handler has left evidence of a fault for this
    /// session (a crash record or a minidump). A host's own handler may end the
    /// process after that with a plain exit, and a clean end then would remove
    /// the marker that makes recovery report it.
    pub fn has_crash_evidence(&self) -> bool {
        let dir = self.crash_dir();
        [layout::CRASH_INFO_NAME, layout::MINIDUMP_NAME]
            .iter()
            .any(|name| dir.join(name).exists())
    }

    /// End the session for a process that is exiting: clean, bounded (a few
    /// file removals; no wait, no thread, no lock of ours) and
    /// safe to call with other threads gone. Does nothing, and returns `false`,
    /// when the exit must stay a crash: a fault left evidence for this session,
    /// or the calling thread is unwinding from a panic. The marker then stays
    /// for the next launch to report.
    pub fn end_at_exit(self) -> bool {
        if std::thread::panicking() {
            // As `end` does: the process is dying of that panic.
            let _ = std::fs::write(self.crash_dir().join(layout::PANIC_UNWINDING_NAME), b"");
            self.forget();
            return false;
        }
        if self.has_crash_evidence() {
            self.forget();
            return false;
        }
        self.session.end();
        // Never dropped: dropping the session takes the claim registry's lock,
        // which a thread that is already gone could hold. The kernel releases
        // the file lock with the process.
        self.forget();
        true
    }

    /// End the session cleanly and remove its (empty) generation directory. The
    /// caller must have disarmed every handler that names it.
    pub fn end_and_remove(self) {
        let dir = self.session.generation_dir();
        self.end();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Release the session without ending it and without touching its lock
    /// (a fork child, whose lock handle is the parent's).
    pub fn forget(self) {
        std::mem::forget(self.session);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn begin() -> (PathBuf, EarlySession) {
        let dir = std::env::temp_dir().join(format!("bugsee-early-{}", crate::util::random_hex(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let early = EarlySession::begin(&dir, &dir, App::default()).unwrap();
        (dir, early)
    }

    fn marker(dir: &Path, early: &EarlySession) -> PathBuf {
        Session::marker_path(dir, early.generation())
    }

    #[test]
    fn ending_at_exit_removes_the_marker() {
        let (dir, early) = begin();
        let marker = marker(&dir, &early);
        assert!(marker.exists());
        assert!(early.end_at_exit());
        assert!(!marker.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn crash_evidence_keeps_the_session_an_abnormal_exit_at_exit() {
        for name in [layout::CRASH_INFO_NAME, layout::MINIDUMP_NAME] {
            let (dir, early) = begin();
            let marker = marker(&dir, &early);
            assert!(!early.has_crash_evidence());
            std::fs::write(early.crash_dir().join(name), b"x").unwrap();
            assert!(early.has_crash_evidence());
            assert!(!early.end_at_exit(), "{name}");
            assert!(marker.exists(), "{name}: the marker stays for recovery");
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn a_panicking_thread_does_not_end_the_session_at_exit() {
        let (dir, early) = begin();
        let marker = marker(&dir, &early);
        // Held outside the unwind, so a regression fails here instead of
        // panicking inside a destructor (which aborts the test binary).
        let ended = std::rc::Rc::new(std::cell::Cell::new(None));
        struct EndsAtExit(
            Option<EarlySession>,
            std::rc::Rc<std::cell::Cell<Option<bool>>>,
        );
        impl Drop for EndsAtExit {
            fn drop(&mut self) {
                self.1.set(Some(self.0.take().unwrap().end_at_exit()));
            }
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = EndsAtExit(Some(early), ended.clone());
            panic!("unwinding");
        }));
        assert!(result.is_err());
        assert_eq!(ended.get(), Some(false));
        assert!(marker.exists());
        let note = marker.parent().unwrap().join(layout::PANIC_UNWINDING_NAME);
        assert!(
            note.exists(),
            "recovery learns the process died of the panic"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
