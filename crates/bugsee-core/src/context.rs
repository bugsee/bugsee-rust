//
//  context.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The last-known context of a session, persisted for its recovered report.
//!
//! A session that ends with no crash evidence (SIGKILL, an out-of-memory kill,
//! power loss, a Windows fast-fail abort) leaves nothing but its capture window.
//! The next launch's recovery used to report it with only a timestamp, and with
//! the *new* process's application version: after an update, the release that
//! actually died. This file carries what the dead session knew about itself:
//! when it started, which application version and build it was, and the last
//! handled errors it reported.
//!
//! Every recovered report (native crash, panic or abnormal exit) takes the
//! application identity from it; the start time and errors serve only the
//! abnormal-exit report.
//!
//! One small JSON file, `<generation>/context.bgsfile`, with a single writer at a
//! time: the thread that starts the session's pipeline writes it once, then the
//! capture worker owns it and rewrites it each time a handled error is going
//! out. Never on the crash path. It is temp-file-and-rename (not fsynced), so a
//! reader sees a whole file or the previous one, and after power loss possibly
//! an unreadable one, which counts as none. Best-effort: when it cannot be written the recovered report is just
//! thinner. The generation directory is discarded with the session, and so is this.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::model::environment::{App, Environment};

/// The context file's name in the generation directory.
pub const CONTEXT_FILE: &str = bugsee_evidence::layout::CONTEXT_NAME;
/// Handled errors kept (the newest).
pub const MAX_ERRORS: usize = 5;
/// Characters of an error's description kept.
const MAX_SUMMARY_CHARS: usize = 200;
/// A context file larger than this is not read (a corrupt or foreign file).
const MAX_FILE_BYTES: u64 = 64 * 1024;

/// A handled error the session reported.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorNote {
    /// When it was reported (epoch ms).
    pub ts: i64,
    /// What it was: the error type and message, truncated.
    pub summary: String,
}

/// What a session knew about itself when it last wrote this file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SessionContext {
    /// Schema version of this file.
    #[serde(default)]
    pub v: u32,
    /// When the session started (epoch ms).
    #[serde(default)]
    pub started_at: i64,
    /// The application identity of the session (not of whoever recovers it).
    #[serde(default)]
    pub app: App,
    /// The last handled errors, oldest first.
    #[serde(default)]
    pub errors: Vec<ErrorNote>,
}

impl SessionContext {
    /// The context of a session that starts now.
    pub fn new(env: &Environment, started_at: i64) -> Self {
        SessionContext {
            v: 1,
            started_at,
            app: env.app.clone(),
            errors: Vec::new(),
        }
    }

    /// Remember a handled error, dropping the oldest beyond [`MAX_ERRORS`].
    /// `description` is cut to a fixed length: scrub it BEFORE, not after.
    pub fn note_error(&mut self, ts: i64, description: &str) {
        let summary: String = description.chars().take(MAX_SUMMARY_CHARS).collect();
        self.errors.push(ErrorNote { ts, summary });
        let excess = self.errors.len().saturating_sub(MAX_ERRORS);
        self.errors.drain(..excess);
    }

    /// Persist into `generation_dir` (which must exist). Temp file, then rename.
    pub fn write(&self, generation_dir: &Path) -> std::io::Result<()> {
        let bytes = serde_json::to_vec(self).map_err(std::io::Error::other)?;
        let tmp = generation_dir.join(format!("{CONTEXT_FILE}.tmp"));
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, generation_dir.join(CONTEXT_FILE)).inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
    }

    /// The context a session left in `generation_dir`, if there is a readable one.
    pub fn read(generation_dir: &Path) -> Option<Self> {
        let path: PathBuf = generation_dir.join(CONTEXT_FILE);
        if std::fs::metadata(&path).ok()?.len() > MAX_FILE_BYTES {
            return None;
        }
        serde_json::from_slice(&std::fs::read(path).ok()?).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "bugsee-ctx-{tag}-{}-{}",
            std::process::id(),
            crate::util::random_hex(4)
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_context_round_trips() {
        let d = dir("rt");
        let mut env = Environment::default();
        env.app.version = Some("1.2.3".into());
        env.app.build = Some("45".into());
        let mut ctx = SessionContext::new(&env, 1_000);
        ctx.note_error(2_000, "io::Error: disk gone");
        ctx.write(&d).unwrap();
        assert_eq!(SessionContext::read(&d), Some(ctx));
        assert!(!d.join("context.bgsfile.tmp").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn only_the_newest_errors_are_kept_and_long_ones_are_cut() {
        let mut ctx = SessionContext::default();
        for i in 0..(MAX_ERRORS as i64 + 3) {
            ctx.note_error(i, &"x".repeat(1_000));
        }
        assert_eq!(ctx.errors.len(), MAX_ERRORS);
        assert_eq!(ctx.errors[0].ts, 3);
        assert_eq!(ctx.errors[0].summary.chars().count(), MAX_SUMMARY_CHARS);
    }

    #[test]
    fn a_missing_corrupt_or_oversized_file_reads_as_none() {
        let d = dir("bad");
        assert_eq!(SessionContext::read(&d), None);
        std::fs::write(d.join(CONTEXT_FILE), b"{not json").unwrap();
        assert_eq!(SessionContext::read(&d), None);
        std::fs::write(d.join(CONTEXT_FILE), vec![b' '; 70 * 1024]).unwrap();
        assert_eq!(SessionContext::read(&d), None);
        let _ = std::fs::remove_dir_all(&d);
    }
}
