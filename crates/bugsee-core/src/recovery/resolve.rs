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
//! Today the evidence is read from the root of the generation's parts directory
//! only. [`locate`] is the seam where a per-claimant dump directory will be
//! consulted first; until it exists, it yields the root alone.

use std::path::{Path, PathBuf};

use bugsee_evidence::layout::{CRASH_INFO_NAME, MINIDUMP_NAME, MODULES_NAME};

use crate::panic_info::PANIC_INFO_NAME;

use super::PendingSession;

/// The evidence files of one crashed generation, after resolution. Each slot is
/// `Some` only if the file exists.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResolvedEvidence {
    /// The generation's captured parts directory (capture window, session
    /// context and the markers kept beside the evidence).
    pub parts_dir: PathBuf,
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

fn exists_opt(p: PathBuf) -> Option<PathBuf> {
    p.exists().then_some(p)
}

/// The directories to look for evidence in, in priority order. Root only for
/// now.
fn candidate_dirs(parts_dir: &Path) -> Vec<PathBuf> {
    vec![parts_dir.to_path_buf()]
}

/// The first existing `name` among the candidate directories.
fn locate(parts_dir: &Path, name: &str) -> Option<PathBuf> {
    candidate_dirs(parts_dir)
        .into_iter()
        .find_map(|dir| exists_opt(dir.join(name)))
}

/// Resolve the evidence of the generation whose parts are in `parts_dir`.
pub(super) fn resolve_root(parts_dir: &Path) -> ResolvedEvidence {
    ResolvedEvidence {
        parts_dir: parts_dir.to_path_buf(),
        minidump: locate(parts_dir, MINIDUMP_NAME),
        crash_info: locate(parts_dir, CRASH_INFO_NAME),
        panic_info: locate(parts_dir, PANIC_INFO_NAME),
        modules: locate(parts_dir, MODULES_NAME),
    }
}

/// Resolve the evidence of a pending session. The three paths the session
/// already carries are taken as given; the rest is located.
pub fn resolve(pending: &PendingSession) -> ResolvedEvidence {
    ResolvedEvidence {
        parts_dir: pending.parts_dir.clone(),
        minidump: pending.minidump.clone(),
        crash_info: pending.crash_info.clone(),
        panic_info: pending.panic_info.clone(),
        modules: locate(&pending.parts_dir, MODULES_NAME),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the code did before this module existed: join each name onto the
    /// parts directory and keep it if the file is there.
    fn old_joins(parts: &Path) -> ResolvedEvidence {
        let join = |name: &str| exists_opt(parts.join(name));
        ResolvedEvidence {
            parts_dir: parts.to_path_buf(),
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
            std::fs::create_dir_all(&parts).unwrap();
            for (i, name) in names.iter().enumerate() {
                if mask & (1 << i) != 0 {
                    std::fs::write(parts.join(name), b"x").unwrap();
                }
            }
            let expected = old_joins(&parts);
            assert_eq!(resolve_root(&parts), expected, "mask {mask:#06b}");
            // A pending session carrying the scan's own paths resolves alike.
            let pending = PendingSession {
                generation: 1,
                parts_dir: parts.clone(),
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
            generation: 1,
            parts_dir: PathBuf::from("/nonexistent/parts/1"),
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
