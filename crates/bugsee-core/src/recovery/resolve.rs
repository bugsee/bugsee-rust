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
//! **The overlay.** The evidence of a generation lives in the root of its `crash/`
//! directory, and an out-of-process writer may add a complete
//! `dump-<claimant>/` directory beside it (one whose `crash_done.bgsmeta` exists;
//! a staging directory is never read). The rules, all of them in [`resolve_dir`]:
//!
//! 1. Files in the dump directory win over the root's. Two complete directories
//!    resolve to the one with the lexicographically smallest name, and only that
//!    one is consulted.
//! 2. **Except** that a root `crash_info.bgsfile` that carries `frame=` lines is
//!    never overridden by a directory one that carries none.
//! 3. A module map is never taken from a different directory than the dump it
//!    explains: with a minidump the map comes from the minidump's own directory
//!    (a dump directory with no map of its own falls back to the root's
//!    install-time map, which describes the same process; a root dump never gets a
//!    directory's map), without one from the directory of `crash_info.bgsfile`.
//! 4. The panic snapshot, the panic mark and `crash_exit.bgsfile` are read from
//!    the root only.
//!
//! The overlay is re-run after any wait ([`resolve`] always looks at the
//! directory), because a writer may have finished meanwhile.

use std::path::{Path, PathBuf};

use bugsee_evidence::format::DumpLevel;
use bugsee_evidence::layout::{
    self, CRASH_EXIT_NAME, CRASH_INFO_NAME, MINIDUMP_NAME, MODULES_NAME,
};
use bugsee_evidence::parse::{self, CompleteDump};

use crate::panic_info::PANIC_INFO_NAME;

use super::PendingSession;

/// A dump that came out of a `dump-<claimant>/` directory, with what its writer
/// recorded. Only such dumps are subject to the level gate; a root-level
/// `minidump.bgsfile` keeps attaching as it always has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpSource {
    /// The writer, from the directory name.
    pub claimant: String,
    /// The level the writer recorded in `crash_done.bgsmeta` (`Off` if it could
    /// not be read: what cannot be shown to have been allowed is not bundled).
    pub level: DumpLevel,
    /// The complete dump directory.
    pub dir: PathBuf,
}

/// The evidence files of one crashed generation, after resolution. Each slot is
/// `Some` only if the file exists.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResolvedEvidence {
    /// The generation directory: `parts/` (the capture window), `crash/` (the
    /// evidence and the markers kept with it) and the persisted scope and context.
    pub generation_dir: PathBuf,
    /// The native minidump: a root-level one, or the one of a complete dump
    /// directory. Its presence makes the exit a native crash whether or not it may
    /// be bundled; see [`ResolvedEvidence::dump`].
    pub minidump: Option<PathBuf>,
    /// The native crash-info marker.
    pub crash_info: Option<PathBuf>,
    /// The persisted panic snapshot.
    pub panic_info: Option<PathBuf>,
    /// The module map belonging to the evidence (rule 3 above).
    pub modules: Option<PathBuf>,
    /// How the process exited, as an exit observer recorded it. Enriches an
    /// abnormal-exit report; never changes which report is built.
    pub exit: Option<PathBuf>,
    /// Set when [`ResolvedEvidence::minidump`] lies in a dump directory.
    pub dump: Option<DumpSource>,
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
    p.is_file().then_some(p)
}

/// Whether the crash-info file at `path` carries at least one `frame=` line.
fn has_frames(path: &Path) -> bool {
    // As bytes: a thread name cut mid-character is not valid UTF-8, and must not
    // make a marker with frames read as frameless.
    std::fs::read(path)
        .map(|t| {
            String::from_utf8_lossy(&t)
                .lines()
                .any(|l| l.starts_with("frame="))
        })
        .unwrap_or(false)
}

/// Resolve the evidence of the generation in `generation_dir` through the overlay.
pub(super) fn resolve_dir(generation_dir: &Path) -> ResolvedEvidence {
    let crash = layout::crash_dir(generation_dir);
    let root = |name: &str| exists_opt(crash.join(name));
    let dump_dir: Option<CompleteDump> = parse::complete_dumps(&crash).into_iter().next();
    let in_dump = |name: &str| dump_dir.as_ref().and_then(|d| exists_opt(d.dir.join(name)));

    let root_info = root(CRASH_INFO_NAME);
    let dump_info = in_dump(CRASH_INFO_NAME);
    let (crash_info, info_from_dump) = match (root_info, dump_info) {
        (Some(r), Some(d)) => {
            if has_frames(&r) && !has_frames(&d) {
                (Some(r), false)
            } else {
                (Some(d), true)
            }
        }
        (Some(r), None) => (Some(r), false),
        (None, Some(d)) => (Some(d), true),
        (None, None) => (None, false),
    };

    let (minidump, dump) = match (in_dump(MINIDUMP_NAME), &dump_dir) {
        (Some(path), Some(d)) => {
            let level = parse::read_done(&d.dir.join(layout::CRASH_DONE_NAME))
                .map(|r| r.level)
                .unwrap_or(DumpLevel::Off);
            (
                Some(path),
                Some(DumpSource {
                    claimant: d.claimant.clone(),
                    level,
                    dir: d.dir.clone(),
                }),
            )
        }
        _ => (root(MINIDUMP_NAME), None),
    };

    // The map goes with the dump it explains, or with the crash info when there
    // is no dump; a dump directory without a map of its own uses the root's.
    let use_dump_dir_for_modules = if minidump.is_some() {
        dump.is_some()
    } else {
        info_from_dump
    };
    let modules = if use_dump_dir_for_modules {
        in_dump(MODULES_NAME).or_else(|| root(MODULES_NAME))
    } else {
        root(MODULES_NAME)
    };

    ResolvedEvidence {
        generation_dir: generation_dir.to_path_buf(),
        minidump,
        crash_info,
        panic_info: root(PANIC_INFO_NAME),
        modules,
        exit: root(CRASH_EXIT_NAME),
        dump,
    }
}

/// Resolve the evidence of a pending session. Always re-reads the generation
/// directory, so the result is current after any wait; the paths a
/// [`PendingSession`] carries are only what the scan saw.
pub fn resolve(pending: &PendingSession) -> ResolvedEvidence {
    resolve_dir(&pending.generation_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bugsee_evidence::layout::GenerationId;
    use bugsee_evidence::store::{self, CrashInfo};

    /// What the code did before the overlay existed: join each name onto the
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
            exit: join(CRASH_EXIT_NAME),
            dump: None,
        }
    }

    struct Gen(PathBuf);
    impl Gen {
        fn new() -> Gen {
            let base = std::env::temp_dir().join(format!(
                "bugsee-resolve-{}-{}",
                std::process::id(),
                crate::util::random_hex(6)
            ));
            std::fs::create_dir_all(layout::crash_dir(&base)).unwrap();
            Gen(base)
        }
        fn crash(&self) -> PathBuf {
            layout::crash_dir(&self.0)
        }
        fn root(&self, name: &str, body: &[u8]) {
            std::fs::write(self.crash().join(name), body).unwrap();
        }
        /// A complete dump directory `dump-<claimant>` at `level`, with `files`.
        fn dump(&self, claimant: &str, level: DumpLevel, files: &[(&str, &[u8])]) -> PathBuf {
            let dir = layout::dump_dir(&self.crash(), claimant);
            std::fs::create_dir_all(&dir).unwrap();
            for (n, b) in files {
                std::fs::write(dir.join(n), b).unwrap();
            }
            store::write_crash_done(&dir, claimant, level).unwrap();
            dir
        }
    }
    impl Drop for Gen {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn resolve_returns_what_the_inline_joins_returned_for_every_fixture() {
        let names = [
            MINIDUMP_NAME,
            CRASH_INFO_NAME,
            PANIC_INFO_NAME,
            MODULES_NAME,
            CRASH_EXIT_NAME,
        ];
        let base = std::env::temp_dir().join(format!(
            "bugsee-resolve-{}-{}",
            std::process::id(),
            crate::util::random_hex(6)
        ));
        // Every subset of the evidence files, with no dump directory: the overlay
        // is then the root alone.
        for mask in 0u32..(1 << names.len()) {
            let parts = base.join(mask.to_string());
            std::fs::create_dir_all(layout::crash_dir(&parts)).unwrap();
            for (i, name) in names.iter().enumerate() {
                if mask & (1 << i) != 0 {
                    std::fs::write(layout::crash_dir(&parts).join(name), b"x").unwrap();
                }
            }
            let expected = old_joins(&parts);
            assert_eq!(resolve_dir(&parts), expected, "mask {mask:#07b}");
            let pending = PendingSession {
                generation: GenerationId::new(1, 1),
                generation_dir: parts.clone(),
                minidump: expected.minidump.clone(),
                crash_info: expected.crash_info.clone(),
                panic_info: expected.panic_info.clone(),
            };
            assert_eq!(resolve(&pending), expected, "mask {mask:#07b}");
        }
        // A missing directory resolves to nothing.
        let gone = base.join("absent");
        assert_eq!(resolve_dir(&gone), old_joins(&gone));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_rereads_the_directory_instead_of_trusting_the_scan() {
        let g = Gen::new();
        let stale = PendingSession {
            generation: GenerationId::new(1, 1),
            generation_dir: g.0.clone(),
            minidump: Some(PathBuf::from("/elsewhere/dump")),
            crash_info: None,
            panic_info: None,
        };
        assert_eq!(resolve(&stale).minidump, None);
        // A writer finishing after the scan shows up in the next resolve.
        g.dump("monitor", DumpLevel::Stacks, &[(MINIDUMP_NAME, b"MDMP")]);
        let r = resolve(&stale);
        assert_eq!(
            r.minidump.as_deref(),
            Some(
                layout::dump_dir(&g.crash(), "monitor")
                    .join(MINIDUMP_NAME)
                    .as_path()
            )
        );
    }

    #[test]
    fn a_dump_directory_wins_over_the_root_and_a_staging_directory_is_ignored() {
        let g = Gen::new();
        g.root(CRASH_INFO_NAME, b"signal=11\ntime=1\n");
        g.root(MINIDUMP_NAME, b"root");
        g.root(MODULES_NAME, b"1000\t10\t\troot\n");
        let d = g.dump(
            "monitor",
            DumpLevel::Stacks,
            &[
                (CRASH_INFO_NAME, b"signal=11\ntime=2\n"),
                (MINIDUMP_NAME, b"MDMP"),
                (MODULES_NAME, b"2000\t10\t\tdir\n"),
            ],
        );
        // An unfinished staging directory is never read.
        let tmp = layout::dump_tmp(&g.crash(), "wer");
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join(CRASH_INFO_NAME), b"signal=6\nframe=0x1\n").unwrap();
        std::fs::write(tmp.join(MINIDUMP_NAME), b"x").unwrap();

        let r = resolve_dir(&g.0);
        assert_eq!(
            r.crash_info.as_deref(),
            Some(d.join(CRASH_INFO_NAME).as_path())
        );
        assert_eq!(r.minidump.as_deref(), Some(d.join(MINIDUMP_NAME).as_path()));
        assert_eq!(r.modules.as_deref(), Some(d.join(MODULES_NAME).as_path()));
        let src = r.dump.expect("a dump directory supplied the dump");
        assert_eq!(
            (src.claimant.as_str(), src.level),
            ("monitor", DumpLevel::Stacks)
        );
    }

    #[test]
    fn a_frameless_directory_crash_info_does_not_override_a_root_one_with_frames() {
        let g = Gen::new();
        g.root(CRASH_INFO_NAME, b"signal=11\ntime=1\nframe=0x1000\n");
        let d = g.dump(
            "monitor",
            DumpLevel::Off,
            &[(CRASH_INFO_NAME, b"signal=11\ntime=2\n")],
        );
        let r = resolve_dir(&g.0);
        assert_eq!(
            r.crash_info.as_deref(),
            Some(g.crash().join(CRASH_INFO_NAME).as_path())
        );
        // With frames of its own the directory's wins again.
        store::write_crash_info(
            &d,
            &CrashInfo {
                signo: 11,
                pc: 0x2000,
                ..Default::default()
            },
        )
        .unwrap();
        let r = resolve_dir(&g.0);
        assert_eq!(
            r.crash_info.as_deref(),
            Some(d.join(CRASH_INFO_NAME).as_path())
        );
        // And a frameless root one gives way to a frameless directory one.
        g.root(CRASH_INFO_NAME, b"signal=11\ntime=1\n");
        std::fs::write(d.join(CRASH_INFO_NAME), b"signal=11\ntime=2\n").unwrap();
        let r = resolve_dir(&g.0);
        assert_eq!(
            r.crash_info.as_deref(),
            Some(d.join(CRASH_INFO_NAME).as_path())
        );
    }

    #[test]
    fn two_complete_directories_resolve_to_the_smallest_name_only() {
        let g = Gen::new();
        g.dump("wer", DumpLevel::Stacks, &[(MINIDUMP_NAME, b"wer")]);
        let m = g.dump(
            "monitor",
            DumpLevel::Minimal,
            &[(CRASH_INFO_NAME, b"signal=11\n")],
        );
        let r = resolve_dir(&g.0);
        // The monitor's directory has no dump: the helper's is not used instead.
        assert_eq!(r.minidump, None);
        assert_eq!(
            r.crash_info.as_deref(),
            Some(m.join(CRASH_INFO_NAME).as_path())
        );
        assert_eq!(r.dump, None);
    }

    #[test]
    fn a_root_dump_is_never_paired_with_another_directorys_module_map() {
        let g = Gen::new();
        g.root(MINIDUMP_NAME, b"root dump");
        g.root(MODULES_NAME, b"1000\t10\t\troot\n");
        // A dump directory that has a crash info and a map but no dump of its own.
        let d = g.dump(
            "monitor",
            DumpLevel::Minimal,
            &[
                (CRASH_INFO_NAME, b"signal=11\nframe=0x1\n"),
                (MODULES_NAME, b"2000\t10\t\tdir\n"),
            ],
        );
        let r = resolve_dir(&g.0);
        assert_eq!(
            r.minidump.as_deref(),
            Some(g.crash().join(MINIDUMP_NAME).as_path())
        );
        assert_eq!(r.dump, None, "a root dump is not subject to the gate");
        assert_eq!(
            r.crash_info.as_deref(),
            Some(d.join(CRASH_INFO_NAME).as_path())
        );
        assert_eq!(
            r.modules.as_deref(),
            Some(g.crash().join(MODULES_NAME).as_path()),
            "the map goes with the dump it explains"
        );
    }

    #[test]
    fn a_dump_directory_without_a_map_uses_the_roots_install_time_map() {
        let g = Gen::new();
        g.root(MODULES_NAME, b"1000\t10\t\troot\n");
        g.dump("monitor", DumpLevel::Stacks, &[(MINIDUMP_NAME, b"MDMP")]);
        let r = resolve_dir(&g.0);
        assert_eq!(
            r.modules.as_deref(),
            Some(g.crash().join(MODULES_NAME).as_path())
        );
        // Without any dump or crash info in the directory, the map is the root's.
        let g2 = Gen::new();
        g2.root(MODULES_NAME, b"1000\t10\t\troot\n");
        g2.dump("monitor", DumpLevel::Off, &[]);
        assert_eq!(
            resolve_dir(&g2.0).modules.as_deref(),
            Some(g2.crash().join(MODULES_NAME).as_path())
        );
    }

    #[test]
    fn the_recorded_level_is_off_when_crash_done_cannot_be_read() {
        let g = Gen::new();
        let d = g.dump("monitor", DumpLevel::Stacks, &[(MINIDUMP_NAME, b"MDMP")]);
        std::fs::write(d.join(layout::CRASH_DONE_NAME), b"claimant=monitor\n").unwrap();
        assert_eq!(resolve_dir(&g.0).dump.unwrap().level, DumpLevel::Off);
    }

    #[test]
    fn panic_snapshot_and_exit_record_are_read_from_the_root_only() {
        let g = Gen::new();
        let d = g.dump(
            "monitor",
            DumpLevel::Off,
            &[
                (CRASH_EXIT_NAME, b"exit_code=3\n"),
                (PANIC_INFO_NAME, b"{}"),
            ],
        );
        let r = resolve_dir(&g.0);
        assert_eq!((r.exit, r.panic_info), (None, None), "{d:?}");
        g.root(CRASH_EXIT_NAME, b"exit_code=3\n");
        assert!(resolve_dir(&g.0).exit.is_some());
    }
}
