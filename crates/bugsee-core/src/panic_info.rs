//
//  panic_info.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The panic snapshot persisted by the panic observer before an aborting panic
//! destroys the stack, and read back by next-launch recovery to correlate a
//! Rust panic with the `SIGABRT` it produced (DESIGN.md §20).

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::model::crash::Frame;

pub use bugsee_evidence::layout::{PANIC_INFO_NAME, PANIC_REPORTED_NAME, PANIC_UNWINDING_NAME};

/// A captured panic, persisted for next-launch correlation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanicInfo {
    pub reason: String,
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub line: u32,
    #[serde(default)]
    pub column: u32,
    pub timestamp: i64,
    #[serde(default)]
    pub frames: Vec<Frame>,
}

impl PanicInfo {
    /// Persist the snapshot as JSON at `path`, replacing whatever is there.
    ///
    /// Written to a sibling file and renamed into place, so a process that dies
    /// mid-write never leaves a torn file. An atomic write that cannot complete (a
    /// scanner holding the new file) falls back to writing in place, as this always did:
    /// anything already at `path` is then an older panic's, which this one replaces.
    pub fn write_to(&self, path: &Path) -> std::io::Result<()> {
        let bytes = self.to_bytes()?;
        bugsee_evidence::store::write_atomic(path, &bytes).or_else(|_| std::fs::write(path, &bytes))
    }

    /// Replace this panic's own earlier snapshot at `path` with a fuller one (the
    /// hook writes a header first and rewrites it with the frames). Atomic only: a
    /// rewrite that cannot complete (a full disk, a locked file) leaves the earlier
    /// snapshot intact, where an in-place write that failed would truncate it.
    pub fn rewrite_to(&self, path: &Path) -> std::io::Result<()> {
        bugsee_evidence::store::write_atomic(path, &self.to_bytes()?)
    }

    /// Whether `other` records this same panic: raised at the same place, with the
    /// same message, at the same moment. Frames are not compared.
    pub fn same_panic(&self, other: &PanicInfo) -> bool {
        self.timestamp == other.timestamp
            && self.reason == other.reason
            && self.file == other.file
            && self.line == other.line
            && self.column == other.column
    }

    fn to_bytes(&self) -> std::io::Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(std::io::Error::other)
    }

    /// Read a persisted snapshot, or `None` if absent/unparseable.
    pub fn read_from(path: &Path) -> Option<PanicInfo> {
        let bytes = std::fs::read(path).ok()?;
        serde_json::from_slice(&bytes).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(reason: &str) -> PanicInfo {
        PanicInfo {
            reason: reason.into(),
            file: None,
            line: 0,
            column: 0,
            timestamp: 1,
            frames: Vec::new(),
        }
    }

    #[test]
    fn a_rewrite_replaces_the_snapshot_and_leaves_no_temporary_file() {
        let dir =
            std::env::temp_dir().join(format!("bugsee-panic-info-{}", crate::util::random_hex(6)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(PANIC_INFO_NAME);
        info("header").write_to(&path).unwrap();
        info("with frames").rewrite_to(&path).unwrap();
        assert_eq!(PanicInfo::read_from(&path).unwrap().reason, "with frames");
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from(PANIC_INFO_NAME)]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Restores a directory's mode on drop, so a failed assertion still lets the
    /// temporary directory be removed.
    #[cfg(unix)]
    struct RestoreMode(std::path::PathBuf);
    #[cfg(unix)]
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    fn read_only_dir_blocks_writes(dir: &Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        // Running as root ignores the mode: the scenario cannot be built.
        std::fs::write(dir.join("probe"), b"").is_err()
    }

    /// A rewrite that cannot complete keeps the snapshot already there; a first
    /// write that cannot rename falls back to writing in place.
    #[cfg(unix)]
    #[test]
    fn a_failed_rewrite_keeps_the_snapshot_and_a_failed_first_write_falls_back() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("bugsee-panic-info-{}", crate::util::random_hex(6)));
        std::fs::create_dir_all(&dir).unwrap();
        let _restore = RestoreMode(dir.clone());
        let path = dir.join(PANIC_INFO_NAME);
        info("header").write_to(&path).unwrap();
        // Writable file, unwritable directory: no temporary file can be created.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        if !read_only_dir_blocks_writes(&dir) {
            eprintln!("skipped: the directory mode is not enforced (running as root)");
        } else {
            assert!(info("fuller").rewrite_to(&path).is_err());
            assert_eq!(PanicInfo::read_from(&path).unwrap().reason, "header");
            // `write_to` replaces an older snapshot in place when it cannot rename.
            info("newer").write_to(&path).unwrap();
            assert_eq!(PanicInfo::read_from(&path).unwrap().reason, "newer");
        }
    }
}
