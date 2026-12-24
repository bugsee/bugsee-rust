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
