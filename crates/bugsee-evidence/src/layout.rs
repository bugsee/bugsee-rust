//! File and directory names of the crash evidence, defined once.
//!
//! Every evidence, scope, context and capture-part file the SDK names itself carries a Bugsee-specific extension, so that no name
//! can clash with one the operating system treats specially: data files use
//! [`FILE_EXT`], markers and bookkeeping use [`META_EXT`] and lock files use
//! [`LOCK_EXT`]. A directory never gets an extension.
//!
//! The names are what every writer and the reader share, so none of them may be
//! spelled anywhere else. The path helpers below spell the tree:
//!
//! ```text
//! <data_dir>/capture/generations/<ms>-<pid>/
//!     scope.bgsfile  context.bgsfile
//!     parts/<%014d>/<channel>.bgsfile      only part folders in here
//!     crash/                               everything that is not captured data
//!         alive.bgsmeta  alive.bgslock  alive_beat.bgsmeta
//!         recover.bgslock  recover_attempts.bgsmeta  recover_stall_<kind>.bgsmeta
//!         crash_info.bgsfile  crash_modules.bgsfile  minidump.bgsfile
//!         panic_info.bgsfile  panic_unwinding.bgsmeta  panic_reported.bgsmeta
//!         dump-<claimant>-tmp/  dump-<claimant>/
//! ```

#![forbid(unsafe_code)]

use std::fmt;
use std::path::{Path, PathBuf};

/// Extension of SDK-owned data files.
pub const FILE_EXT: &str = "bgsfile";
/// Extension of SDK-owned markers and bookkeeping files.
pub const META_EXT: &str = "bgsmeta";
/// Extension of SDK-owned lock files, which exist only to be locked.
pub const LOCK_EXT: &str = "bgslock";
/// Suffix (with its dot) of a capture part file, `<channel>` + this.
pub const PART_SUFFIX: &str = ".bgsfile";

/// The native minidump file name recovery looks for in the generation's `crash/` directory
/// (or in an out-of-process writer's dump directory). Nothing writes one yet: the
/// in-process crash handler writes [`CRASH_INFO_NAME`] instead.
pub const MINIDUMP_NAME: &str = "minidump.bgsfile";
/// The async-signal-safe crash-info marker written by the native handler.
pub const CRASH_INFO_NAME: &str = "crash_info.bgsfile";
/// The install-time module map (`base→name`) written by the native handler.
pub const MODULES_NAME: &str = "crash_modules.bgsfile";
/// File name of the persisted panic snapshot in the generation's `crash/` directory.
pub const PANIC_INFO_NAME: &str = "panic_info.bgsfile";
/// Written into the generation's `crash/` directory when the recorder is dropped while its
/// thread is unwinding from a panic: the process is dying of that panic, which
/// settles a panic snapshot's staleness without any clock.
pub const PANIC_UNWINDING_NAME: &str = "panic_unwinding.bgsmeta";
/// Written into the generation's `crash/` directory once a fatal panic's in-run report is
/// stored in the upload queue: names the panic recovery must not report a second time.
pub const PANIC_REPORTED_NAME: &str = "panic_reported.bgsmeta";

/// File name of the persisted scope in the generation directory.
pub const SCOPE_NAME: &str = "scope.bgsfile";
/// File name of the persisted context in the generation directory.
pub const CONTEXT_NAME: &str = "context.bgsfile";

/// Directory under the data directory that holds every generation.
pub const CAPTURE_DIR: &str = "capture";
/// Directory of [`CAPTURE_DIR`] holding one directory per generation.
pub const GENERATIONS_DIR: &str = "generations";
/// Directory of a generation holding only its capture part folders.
pub const PARTS_DIR: &str = "parts";
/// Directory of a generation holding everything about the run that is not
/// captured data: liveness, recovery bookkeeping and crash evidence.
pub const CRASH_DIR: &str = "crash";
/// Width of a part folder name (`{:014}`).
pub const PART_DIGITS: usize = 14;

/// Liveness marker: present while the generation's session is, or ended without
/// a clean shutdown. Holds the owner's pid once the session is up.
pub const ALIVE_NAME: &str = "alive.bgsmeta";
/// The OS lock a live session holds for its whole life.
pub const ALIVE_LOCK_NAME: &str = "alive.bgslock";
/// Heartbeat of a session that could not take [`ALIVE_LOCK_NAME`].
pub const ALIVE_BEAT_NAME: &str = "alive_beat.bgsmeta";
/// The claim a process holds while it recovers the generation.
pub const RECOVER_LOCK_NAME: &str = "recover.bgslock";
/// Counter of recovery attempts.
pub const RECOVER_ATTEMPTS_NAME: &str = "recover_attempts.bgsmeta";
/// Written by the host before it spawns the monitor: reserves the monitor's
/// startup window.
pub const MONITOR_START_NAME: &str = "monitor_start.bgsmeta";
/// The OS lock the monitor holds from its start to its last write. Never removed
/// by the monitor.
pub const MONITOR_LOCK_NAME: &str = "monitor.bgslock";
/// A counter the monitor advances while it writes: recovery's progress signal.
pub const MONITOR_PROGRESS_NAME: &str = "monitor_progress.bgsmeta";
/// The monitor's very last write: no more writes follow.
pub const MONITOR_DONE_NAME: &str = "monitor_done.bgsmeta";
/// The arbiter between dump writers: locked by the one that writes a dump, with
/// its name recorded after the locked byte.
pub const DUMP_CLAIM_NAME: &str = "dump_claim.bgsmeta";
/// How the process exited, written by an exit observer.
pub const CRASH_EXIT_NAME: &str = "crash_exit.bgsfile";
/// Written last inside a complete `dump-<claimant>/` directory: names the writer
/// and the dump level it used.
pub const CRASH_DONE_NAME: &str = "crash_done.bgsmeta";
/// Start of a stall stamp's name: `recover_stall_<kind>.bgsmeta`.
pub const RECOVER_STALL_PREFIX: &str = "recover_stall_";
/// Start of an unreadable-lock stamp's name: `recover_unknown_<kind>.bgsmeta`.
pub const RECOVER_UNKNOWN_PREFIX: &str = "recover_unknown_";
/// Start of a per-claimant dump directory's name: `dump-<claimant>`.
pub const DUMP_PREFIX: &str = "dump-";
/// End of a dump directory's staging name: `dump-<claimant>-tmp`.
pub const DUMP_TMP_SUFFIX: &str = "-tmp";
/// Suffix (with its dot) of the transient name a sweep gives a generation
/// directory it is removing. Never a final name.
pub const GC_SUFFIX: &str = ".gc";

/// The claimant name of the out-of-process monitor.
pub const MONITOR_CLAIMANT: &str = "monitor";
/// The longest claimant name.
pub const CLAIMANT_MAX_LEN: usize = 32;

/// Whether `name` can name a dump writer: 1 to [`CLAIMANT_MAX_LEN`] characters of
/// `a-z`, `0-9` and `_`. No dot (a directory never gets an extension) and no dash
/// (which would make `dump-<claimant>-tmp` ambiguous).
pub fn is_claimant(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= CLAIMANT_MAX_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The claimant a **complete** dump directory name (`dump-<claimant>`) names, or
/// `None` for anything else, including a staging name (`dump-<claimant>-tmp`).
pub fn dump_dir_claimant(dir_name: &str) -> Option<&str> {
    let claimant = dir_name.strip_prefix(DUMP_PREFIX)?;
    is_claimant(claimant).then_some(claimant)
}

/// A generation: one capture session of one process.
///
/// Its name is `<capture-start unix ms>-<pid>`, both decimal, with the time first
/// so that the order is the order of starts. Ordering is by `(ms, pid)` as
/// numbers, never as text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GenerationId {
    /// Capture start, in Unix milliseconds.
    pub ms: u64,
    /// The process that owns the generation.
    pub pid: u32,
}

impl GenerationId {
    /// The id of the generation started at `ms` by process `pid`.
    pub const fn new(ms: u64, pid: u32) -> Self {
        GenerationId { ms, pid }
    }

    /// The id `name` spells, or `None` if it is not exactly the canonical form
    /// [`fmt::Display`] produces (decimal digits only, no sign, no leading
    /// zeros), so that one id has one name.
    pub fn parse(name: &str) -> Option<Self> {
        let (ms, pid) = name.split_once('-')?;
        let id = GenerationId {
            ms: parse_decimal(ms)?,
            pid: parse_decimal(pid)?.try_into().ok()?,
        };
        Some(id)
    }

    /// The next id for the same process, taken when this one is already in use.
    pub const fn next_ms(self) -> Self {
        GenerationId {
            ms: self.ms.saturating_add(1),
            pid: self.pid,
        }
    }
}

/// `s` as a decimal number, only if it is canonical.
fn parse_decimal(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

impl fmt::Display for GenerationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.ms, self.pid)
    }
}

/// `<data>/capture/generations`.
pub fn generations_dir(data: &Path) -> PathBuf {
    data.join(CAPTURE_DIR).join(GENERATIONS_DIR)
}

/// `<data>/capture/generations/<id>`.
pub fn generation_dir(data: &Path, id: GenerationId) -> PathBuf {
    generations_dir(data).join(id.to_string())
}

/// The transient name a sweep renames generation `id` to while removing it.
pub fn gc_dir(data: &Path, id: GenerationId) -> PathBuf {
    generations_dir(data).join(format!("{id}{GC_SUFFIX}"))
}

/// `<generation>/parts`.
pub fn parts_dir(generation: &Path) -> PathBuf {
    generation.join(PARTS_DIR)
}

/// The name of part folder `n`: 14 digits, zero padded.
pub fn part_name(n: u64) -> String {
    format!("{n:0width$}", width = PART_DIGITS)
}

/// `<generation>/parts/<n>`.
pub fn part_dir(generation: &Path, n: u64) -> PathBuf {
    parts_dir(generation).join(part_name(n))
}

/// `<generation>/crash`.
pub fn crash_dir(generation: &Path) -> PathBuf {
    generation.join(CRASH_DIR)
}

/// `<crash>/dump-<claimant>`: a complete per-claimant dump directory.
pub fn dump_dir(crash: &Path, claimant: &str) -> PathBuf {
    crash.join(format!("{DUMP_PREFIX}{claimant}"))
}

/// `<crash>/dump-<claimant>-tmp`: its staging directory, ignored until renamed.
pub fn dump_tmp(crash: &Path, claimant: &str) -> PathBuf {
    crash.join(format!("{DUMP_PREFIX}{claimant}{DUMP_TMP_SUFFIX}"))
}

/// `recover_stall_<kind>.bgsmeta` for a clock kind (`boot`, `tick` or `wall`).
pub fn recover_stall_name(kind: &str) -> String {
    format!("{RECOVER_STALL_PREFIX}{kind}.{META_EXT}")
}

/// `recover_unknown_<kind>.bgsmeta`: when a lock of the generation first read
/// `Unknown` (the grace before the sweep may take it is measured from here, not
/// from the stall record, which may date from a writer that was merely `Held`).
pub fn recover_unknown_name(kind: &str) -> String {
    format!("{RECOVER_UNKNOWN_PREFIX}{kind}.{META_EXT}")
}

/// Byte form of [`MINIDUMP_NAME`], for building C paths without allocating.
pub const MINIDUMP_NAME_BYTES: &[u8] = MINIDUMP_NAME.as_bytes();
/// Byte form of [`CRASH_INFO_NAME`].
pub const CRASH_INFO_NAME_BYTES: &[u8] = CRASH_INFO_NAME.as_bytes();
/// Byte form of [`MODULES_NAME`].
pub const MODULES_NAME_BYTES: &[u8] = MODULES_NAME.as_bytes();
/// Byte form of [`PANIC_INFO_NAME`].
pub const PANIC_INFO_NAME_BYTES: &[u8] = PANIC_INFO_NAME.as_bytes();
/// Byte form of [`PANIC_UNWINDING_NAME`].
pub const PANIC_UNWINDING_NAME_BYTES: &[u8] = PANIC_UNWINDING_NAME.as_bytes();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_pinned() {
        assert_eq!(MINIDUMP_NAME, "minidump.bgsfile");
        assert_eq!(CRASH_INFO_NAME, "crash_info.bgsfile");
        assert_eq!(MODULES_NAME, "crash_modules.bgsfile");
        assert_eq!(PANIC_INFO_NAME, "panic_info.bgsfile");
        assert_eq!(PANIC_UNWINDING_NAME, "panic_unwinding.bgsmeta");
        assert_eq!(PANIC_REPORTED_NAME, "panic_reported.bgsmeta");
        assert_eq!(SCOPE_NAME, "scope.bgsfile");
        assert_eq!(CONTEXT_NAME, "context.bgsfile");
        assert_eq!(PART_SUFFIX, ".bgsfile");
        assert_eq!(ALIVE_NAME, "alive.bgsmeta");
        assert_eq!(ALIVE_LOCK_NAME, "alive.bgslock");
        assert_eq!(ALIVE_BEAT_NAME, "alive_beat.bgsmeta");
        assert_eq!(RECOVER_LOCK_NAME, "recover.bgslock");
        assert_eq!(RECOVER_ATTEMPTS_NAME, "recover_attempts.bgsmeta");
        assert_eq!(recover_stall_name("boot"), "recover_stall_boot.bgsmeta");
        assert_eq!(MONITOR_START_NAME, "monitor_start.bgsmeta");
        assert_eq!(MONITOR_LOCK_NAME, "monitor.bgslock");
        assert_eq!(MONITOR_PROGRESS_NAME, "monitor_progress.bgsmeta");
        assert_eq!(MONITOR_DONE_NAME, "monitor_done.bgsmeta");
        assert_eq!(DUMP_CLAIM_NAME, "dump_claim.bgsmeta");
        assert_eq!(CRASH_EXIT_NAME, "crash_exit.bgsfile");
        assert_eq!(CRASH_DONE_NAME, "crash_done.bgsmeta");
    }

    #[test]
    fn handshake_names_follow_the_extension_rule() {
        for (n, ext) in [
            (MONITOR_START_NAME, META_EXT),
            (MONITOR_LOCK_NAME, LOCK_EXT),
            (MONITOR_PROGRESS_NAME, META_EXT),
            (MONITOR_DONE_NAME, META_EXT),
            (DUMP_CLAIM_NAME, META_EXT),
            (CRASH_EXIT_NAME, FILE_EXT),
            (CRASH_DONE_NAME, META_EXT),
        ] {
            assert_eq!(n.rsplit_once('.').map(|x| x.1), Some(ext), "{n}");
            assert_eq!(n.matches('.').count(), 1, "{n}");
        }
    }

    #[test]
    fn claimants_and_dump_directory_names() {
        for ok in ["monitor", "wer", "a_1", &"x".repeat(CLAIMANT_MAX_LEN)] {
            assert!(is_claimant(ok), "{ok}");
        }
        for bad in [
            "",
            "Monitor",
            "a-b",
            "a.b",
            "a b",
            "a/b",
            "..",
            &"x".repeat(33),
        ] {
            assert!(!is_claimant(bad), "{bad:?}");
        }
        assert_eq!(dump_dir_claimant("dump-monitor"), Some("monitor"));
        // A staging name, a bare prefix and a foreign name are not complete dumps.
        assert_eq!(dump_dir_claimant("dump-monitor-tmp"), None);
        assert_eq!(dump_dir_claimant("dump-"), None);
        assert_eq!(dump_dir_claimant("dumpster"), None);
        assert_eq!(dump_dir_claimant("parts"), None);
    }

    #[test]
    fn new_names_follow_the_extension_rule() {
        for n in [ALIVE_NAME, ALIVE_BEAT_NAME, RECOVER_ATTEMPTS_NAME] {
            assert_eq!(n.rsplit_once('.').map(|x| x.1), Some(META_EXT), "{n}");
        }
        for n in [ALIVE_LOCK_NAME, RECOVER_LOCK_NAME] {
            assert_eq!(n.rsplit_once('.').map(|x| x.1), Some(LOCK_EXT), "{n}");
        }
        // A name the SDK chooses has exactly one dot, before the extension.
        for n in [
            ALIVE_NAME,
            ALIVE_LOCK_NAME,
            ALIVE_BEAT_NAME,
            RECOVER_LOCK_NAME,
            RECOVER_ATTEMPTS_NAME,
        ] {
            assert_eq!(n.matches('.').count(), 1, "{n}");
        }
    }

    #[test]
    fn generation_id_round_trips_and_orders_numerically() {
        let id = GenerationId::new(1_797_512_345_678, 48_213);
        assert_eq!(id.to_string(), "1797512345678-48213");
        assert_eq!(GenerationId::parse("1797512345678-48213"), Some(id));
        for bad in [
            "",
            "-",
            "1",
            "1-",
            "-1",
            "1-2-3",
            "a-1",
            "1-b",
            "01-2",
            "1-02",
            "+1-2",
            "1-+2",
            " 1-2",
            "1-2 ",
            "1-4294967296",
            "1.gc",
            "1-2.gc",
        ] {
            assert_eq!(GenerationId::parse(bad), None, "{bad:?}");
        }
        assert_eq!(
            GenerationId::parse("0-0"),
            Some(GenerationId::new(0, 0)),
            "zero is canonical"
        );
        // Digit-count boundaries sort as numbers, not as text.
        let ids = [
            GenerationId::new(9, 2),
            GenerationId::new(10, 1),
            GenerationId::new(10, 2),
            GenerationId::new(99, 9),
            GenerationId::new(100, 1),
        ];
        for w in ids.windows(2) {
            assert!(w[0] < w[1], "{} < {}", w[0], w[1]);
        }
        assert!("9-2" > "10-1", "the text order is the wrong one");
        assert_eq!(id.next_ms(), GenerationId::new(id.ms + 1, id.pid));
    }

    #[test]
    fn part_names_are_fourteen_digits_and_sort_as_numbers() {
        assert_eq!(part_name(0), "00000000000000");
        assert_eq!(part_name(1), "00000000000001");
        assert_eq!(part_name(u64::MAX).len(), 20, "wider only past 14 digits");
        let mut names: Vec<String> = [1u64, 100, 10, 99_999_999_999_999]
            .into_iter()
            .map(part_name)
            .collect();
        let mut by_number = names.clone();
        names.sort();
        by_number.sort_by_key(|n| n.parse::<u64>().unwrap());
        assert_eq!(names, by_number);
    }

    #[test]
    fn the_tree_is_spelled_once() {
        let data = Path::new("/d");
        let id = GenerationId::new(5, 6);
        let g = generation_dir(data, id);
        assert_eq!(g, Path::new("/d/capture/generations/5-6"));
        assert_eq!(gc_dir(data, id), Path::new("/d/capture/generations/5-6.gc"));
        assert_eq!(parts_dir(&g), g.join("parts"));
        assert_eq!(part_dir(&g, 3), g.join("parts").join("00000000000003"));
        assert_eq!(crash_dir(&g), g.join("crash"));
        let c = crash_dir(&g);
        assert_eq!(dump_dir(&c, "monitor"), c.join("dump-monitor"));
        assert_eq!(dump_tmp(&c, "monitor"), c.join("dump-monitor-tmp"));
    }

    #[test]
    fn extensions_follow_the_rule() {
        for n in [
            MINIDUMP_NAME,
            CRASH_INFO_NAME,
            MODULES_NAME,
            PANIC_INFO_NAME,
            SCOPE_NAME,
            CONTEXT_NAME,
        ] {
            assert_eq!(n.rsplit_once('.').map(|x| x.1), Some(FILE_EXT), "{n}");
        }
        assert_eq!(
            PANIC_UNWINDING_NAME.rsplit_once('.').map(|x| x.1),
            Some(META_EXT)
        );
        assert_eq!(
            PANIC_REPORTED_NAME.rsplit_once('.').map(|x| x.1),
            Some(META_EXT)
        );
        assert_eq!(PART_SUFFIX, format!(".{FILE_EXT}"));
    }

    #[test]
    fn byte_forms_match() {
        assert_eq!(MINIDUMP_NAME_BYTES, MINIDUMP_NAME.as_bytes());
        assert_eq!(CRASH_INFO_NAME_BYTES, CRASH_INFO_NAME.as_bytes());
        assert_eq!(MODULES_NAME_BYTES, MODULES_NAME.as_bytes());
        assert_eq!(PANIC_INFO_NAME_BYTES, PANIC_INFO_NAME.as_bytes());
        assert_eq!(PANIC_UNWINDING_NAME_BYTES, PANIC_UNWINDING_NAME.as_bytes());
    }
}
