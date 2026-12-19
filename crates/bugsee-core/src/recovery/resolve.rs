//
//  resolve.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The one place that turns a crashed generation's evidence directory into the
//! files a report is built from. Scanning, discarding and building all go
//! through here instead of joining evidence file names themselves.
//!
//! The evidence is read from the root of the generation's `crash/` directory
//! only. [`locate`] is the seam where a per-claimant dump directory will be
//! consulted first; until it exists, it yields the root alone.

use std::path::{Path, PathBuf};

use bugsee_evidence::layout::{self, CRASH_INFO_NAME, MINIDUMP_NAME, MODULES_NAME};

use crate::panic_info::PANIC_INFO_NAME;

use super::PendingSession;

/// The evidence files of one crashed generation, after resolution. Each slot is
/// `Some` only if the file exists.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResolvedEvidence {
    /// The generation directory: `parts/` (the capture window), `crash/` (the
    /// evidence and the markers kept with it) and the persisted scope and context.
    pub generation_dir: PathBuf,
    /// The native minidump. This is the slot a dump from an out-of-process
    /// writer will fill.
    pub minidump: Option<PathBuf>,
    /// The native crash-info marker.
    pub crash_info: Option<PathBuf>,
    /// The persisted panic snapshot.
    pub panic_info: Option<PathBuf>,
    /// The install-time module map.
    pub modules: Option<PathBuf>,
}

impl ResolvedEvidence {
    /// The generation's `parts/` directory, which the capture readers take.
    pub fn parts_dir(&self) -> PathBuf {
        layout::parts_dir(&self.generation_dir)
    }

    /// The generation's `crash/` directory.
    pub fn crash_dir(&self) -> PathBuf {
        layout::crash_dir(&self.generation_dir)
    }
}

fn exists_opt(p: PathBuf) -> Option<PathBuf> {
    p.exists().then_some(p)
}

/// The directories to look for evidence in, in priority order. The root of
/// `crash/` only for now.
fn candidate_dirs(generation_dir: &Path) -> Vec<PathBuf> {
    vec![layout::crash_dir(generation_dir)]
}

/// The first existing `name` among the candidate directories.
fn locate(generation_dir: &Path, name: &str) -> Option<PathBuf> {
    candidate_dirs(generation_dir)
        .into_iter()
        .find_map(|dir| exists_opt(dir.join(name)))
}

/// Resolve the evidence of the generation in `generation_dir`.
pub(super) fn resolve_root(generation_dir: &Path) -> ResolvedEvidence {
    ResolvedEvidence {
        generation_dir: generation_dir.to_path_buf(),
        minidump: locate(generation_dir, MINIDUMP_NAME),
        crash_info: locate(generation_dir, CRASH_INFO_NAME),
        panic_info: locate(generation_dir, PANIC_INFO_NAME),
        modules: locate(generation_dir, MODULES_NAME),
    }
}

/// Resolve the evidence of a pending session. The three paths the session
/// already carries are taken as given; the rest is located.
pub fn resolve(pending: &PendingSession) -> ResolvedEvidence {
    ResolvedEvidence {
        generation_dir: pending.generation_dir.clone(),
        minidump: pending.minidump.clone(),
        crash_info: pending.crash_info.clone(),
        panic_info: pending.panic_info.clone(),
        modules: locate(&pending.generation_dir, MODULES_NAME),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bugsee_evidence::layout::GenerationId;

    /// What the code did before this module existed: join each name onto the
    /// generation's `crash/` directory and keep it if the file is there.
    fn old_joins(generation: &Path) -> ResolvedEvidence {
        let crash = layout::crash_dir(generation);
        let join = |name: &str| exists_opt(crash.join(name));
        ResolvedEvidence {
            generation_dir: generation.to_path_buf(),
            minidump: join(MINIDUMP_NAME),
            crash_info: join(CRASH_INFO_NAME),
            panic_info: join(PANIC_INFO_NAME),
            modules: join(MODULES_NAME),
        }
    }

    #[test]
    fn resolve_returns_what_the_inline_joins_returned_for_every_fixture() {
        let names = [
            MINIDUMP_NAME,
            CRASH_INFO_NAME,
            PANIC_INFO_NAME,
            MODULES_NAME,
        ];
        let base = std::env::temp_dir().join(format!(
            "bugsee-resolve-{}-{}",
            std::process::id(),
            crate::util::random_hex(6)
        ));
        // Every subset of the four evidence files.
        for mask in 0u32..(1 << names.len()) {
            let parts = base.join(mask.to_string());
            std::fs::create_dir_all(layout::crash_dir(&parts)).unwrap();
            for (i, name) in names.iter().enumerate() {
                if mask & (1 << i) != 0 {
                    std::fs::write(layout::crash_dir(&parts).join(name), b"x").unwrap();
                }
            }
            let expected = old_joins(&parts);
            assert_eq!(resolve_root(&parts), expected, "mask {mask:#06b}");
            // A pending session carrying the scan's own paths resolves alike.
            let pending = PendingSession {
                generation: GenerationId::new(1, 1),
                generation_dir: parts.clone(),
                minidump: expected.minidump.clone(),
                crash_info: expected.crash_info.clone(),
                panic_info: expected.panic_info.clone(),
            };
            assert_eq!(resolve(&pending), expected, "mask {mask:#06b}");
        }
        // A missing directory resolves to nothing.
        let gone = base.join("absent");
        assert_eq!(resolve_root(&gone), old_joins(&gone));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_takes_the_pending_paths_as_given() {
        // The paths a caller hands in are not re-derived from the parts dir.
        let pending = PendingSession {
            generation: GenerationId::new(1, 1),
            generation_dir: PathBuf::from("/nonexistent/generations/1-1"),
            minidump: Some(PathBuf::from("/elsewhere/dump")),
            crash_info: None,
            panic_info: Some(PathBuf::from("/elsewhere/panic")),
        };
        let r = resolve(&pending);
        assert_eq!(r.minidump, pending.minidump);
        assert_eq!(r.crash_info, None);
        assert_eq!(r.panic_info, pending.panic_info);
        assert_eq!(r.modules, None);
    }
}
