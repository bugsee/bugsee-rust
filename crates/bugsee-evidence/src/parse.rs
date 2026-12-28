//! Readers of the crash evidence files, tolerant of unknown keys and of the
//! older module-map shapes.

#![forbid(unsafe_code)]

use std::path::Path;

/// A module from the install-time map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleEntry {
    pub base: usize,
    /// Loaded address extent; `usize::MAX` when unknown (legacy map).
    pub size: usize,
    /// Mach-O `LC_UUID` / GNU build-id, lowercase hex. Empty when the module
    /// carries none — the backend symbol store is keyed on this, so such a
    /// module can never be symbolicated.
    pub code_id: String,
    pub name: String,
}

/// Read the install-time module map from `path`; a missing or unreadable file
/// yields no modules. See [`parse_modules`] for the format.
pub fn read_modules(path: &Path) -> Vec<ModuleEntry> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    parse_modules(&text)
}

/// Parse the install-time module map. Current format is
/// `<base_hex>\t<size_hex>\t<code_id>\t<name>`; two older shapes are still
/// accepted (no writer under the current file names produces them, but the
/// reader stays tolerant of them):
/// - `base \t size \t name` — no code id (pre-symbolication builds)
/// - `base \t name`         — no size either; treated as unbounded, preserving
///   the old nearest-module behavior for that entry only.
///
/// A line that does not start with a hex base is skipped.
pub fn parse_modules(text: &str) -> Vec<ModuleEntry> {
    text.lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.splitn(4, '\t').collect();
            let base = usize::from_str_radix(parts.first()?.trim(), 16).ok()?;
            let size_of = |s: &str| usize::from_str_radix(s.trim(), 16).unwrap_or(usize::MAX);
            match parts.len() {
                4 => Some(ModuleEntry {
                    base,
                    size: size_of(parts[1]),
                    code_id: parts[2].trim().to_string(),
                    name: parts[3].to_string(),
                }),
                3 => Some(ModuleEntry {
                    base,
                    size: size_of(parts[1]),
                    code_id: String::new(),
                    name: parts[2].to_string(),
                }),
                2 => Some(ModuleEntry {
                    base,
                    size: usize::MAX,
                    code_id: String::new(),
                    name: parts[1].to_string(),
                }),
                _ => None,
            }
        })
        .collect()
}

/// Parsed native crash-info marker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalInfo {
    pub number: i32,
    pub code: i32,
    pub addr: String,
    /// Crash time (epoch ms) written by the native handler; `0` if unknown.
    pub time: i64,
    /// Absolute PCs of the crashing thread's frames (resolved to module offsets
    /// at signature time); empty if the handler captured none.
    pub frames: Vec<usize>,
    /// The thrown type of an uncaught C++ exception, as the runtime spells it
    /// (`cxx_type=`; the MSVC decorated name on Windows). `None` for any other
    /// crash.
    pub cxx_type: Option<String>,
    /// The `what()` text of an uncaught C++ exception (`cxx_what=`).
    pub cxx_what: Option<String>,
    /// The crashing thread's id (`tid=`); `0` if the handler recorded none.
    pub tid: u32,
    /// The crashing thread's name (`thread=`), if it had one the handler could
    /// read.
    pub thread_name: Option<String>,
    /// The stack pointer at the fault (`sp=`); `0` if unknown.
    pub sp: usize,
    /// The Windows exception code (`exception=`); `0` for a signal.
    pub exception: u32,
    /// The real signal number (`native_signal=`) when the marker recorded the
    /// fault as another one (Apple `SIGBUS` as `SIGSEGV`); `0` otherwise.
    pub native_signal: i32,
    /// The message that led to an abort (`abort_message=`), if one was found.
    pub abort_message: Option<String>,
    /// The handler proved the signal was taken on the way out of a system call, so
    /// no fault raised it (`sent=1`; written on Apple arm64 only). `false` is "not
    /// proven".
    pub sent: bool,
}

/// Parse the async-signal-safe `key=value` crash-info marker.
pub fn parse_crash_info(text: &str) -> SignalInfo {
    let mut number = 0;
    let mut code = 0;
    let mut addr = "0x0".to_string();
    let mut time = 0;
    let mut frames = Vec::new();
    let mut cxx_type = None;
    let mut cxx_what = None;
    let mut tid = 0;
    let mut thread_name = None;
    let mut sp = 0;
    let mut exception = 0;
    let mut native_signal = 0;
    let mut abort_message = None;
    let mut sent = false;
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k.trim() {
            "cxx_type" => cxx_type = Some(v.trim().to_string()).filter(|v| !v.is_empty()),
            "cxx_what" => cxx_what = Some(v.trim().to_string()).filter(|v| !v.is_empty()),
            "tid" => tid = v.trim().parse().unwrap_or(0),
            // The value is text: only the line ending is dropped, so a name or
            // a message keeps its inner spacing.
            "thread" => {
                thread_name = Some(v.trim_end_matches('\r').to_string()).filter(|n| !n.is_empty())
            }
            "abort_message" => {
                abort_message =
                    Some(v.trim_end_matches('\r').to_string()).filter(|m| !m.is_empty());
            }
            "sp" => sp = parse_hex(v),
            "exception" => exception = u32::try_from(parse_hex(v)).unwrap_or(0),
            "sent" => sent = v.trim() == "1",
            "native_signal" => native_signal = v.trim().parse().unwrap_or(0),
            "signal" => number = v.trim().parse().unwrap_or(0),
            "code" => code = v.trim().parse().unwrap_or(0),
            "address" | "addr" => addr = v.trim().to_string(),
            "time" => time = v.trim().parse().unwrap_or(0),
            "frame" => {
                let hex = v.trim().trim_start_matches("0x");
                if let Ok(pc) = usize::from_str_radix(hex, 16) {
                    frames.push(pc);
                }
            }
            _ => {}
        }
    }
    SignalInfo {
        number,
        code,
        addr,
        time,
        frames,
        cxx_type,
        cxx_what,
        tid,
        thread_name,
        sp,
        exception,
        native_signal,
        abort_message,
        sent,
    }
}

/// A `0x`-prefixed (or bare) hex value; `0` when it is not one.
fn parse_hex(v: &str) -> usize {
    let v = v.trim();
    let hex = v
        .strip_prefix("0x")
        .or_else(|| v.strip_prefix("0X"))
        .unwrap_or(v);
    usize::from_str_radix(hex, 16).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// The handshake files (class N). Every reader is tolerant of unknown keys and
// returns what it understood; a file that says nothing usable is not an error.
// ---------------------------------------------------------------------------

use crate::bootclock::{ClockKind, Stamp};
use crate::format::{claimant as claimant_fmt, DumpLevel};

/// The `key=value` lines of `text`, trimmed; lines without `=` are skipped.
fn pairs(text: &str) -> impl Iterator<Item = (&str, &str)> {
    text.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim(), v.trim()))
}

/// How a process exited: the classes of the report domain (#17-D14). The first
/// five are names the report domain already uses; the last four are the desktop
/// additions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExitClass {
    LowMemory,
    MemoryLimit,
    NotResponding,
    UserRequested,
    Unknown,
    FastFail,
    Signaled,
    Terminated,
    ExitCode,
}

impl ExitClass {
    /// The spelling in `class=` and, after `AppExit::`, in the report's domain.
    pub const fn as_str(self) -> &'static str {
        match self {
            ExitClass::LowMemory => "LowMemory",
            ExitClass::MemoryLimit => "MemoryLimit",
            ExitClass::NotResponding => "NotResponding",
            ExitClass::UserRequested => "UserRequested",
            ExitClass::Unknown => "Unknown",
            ExitClass::FastFail => "FastFail",
            ExitClass::Signaled => "Signaled",
            ExitClass::Terminated => "Terminated",
            ExitClass::ExitCode => "ExitCode",
        }
    }

    /// The class spelled `name` exactly.
    pub fn from_name(name: &str) -> Option<ExitClass> {
        Some(match name {
            "LowMemory" => ExitClass::LowMemory,
            "MemoryLimit" => ExitClass::MemoryLimit,
            "NotResponding" => ExitClass::NotResponding,
            "UserRequested" => ExitClass::UserRequested,
            "Unknown" => ExitClass::Unknown,
            "FastFail" => ExitClass::FastFail,
            "Signaled" => ExitClass::Signaled,
            "Terminated" => ExitClass::Terminated,
            "ExitCode" => ExitClass::ExitCode,
            _ => return None,
        })
    }

    /// The report's `domain` for this class: `AppExit::<class>`.
    pub fn domain(self) -> String {
        format!("AppExit::{}", self.as_str())
    }
}

/// What an exit observer recorded in `crash_exit.bgsfile`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExitRecord {
    /// An explicit `class=`, which wins over every derived class.
    pub class: Option<ExitClass>,
    /// The OS exit code as reported, unsigned decimal. Never a Unix wait status.
    pub exit_code: Option<u32>,
    /// Unix: the terminating signal, decoded from the wait status.
    pub signal: Option<i32>,
    /// Unix: the core-dump flag.
    pub core: Option<bool>,
    /// `low` or `limit`: evidence specific to this process that it died of memory.
    pub mem_hint: Option<MemHint>,
    pub rss_kb: Option<u64>,
    pub threads: Option<u32>,
    pub app_state: Option<String>,
    pub monitor_version: Option<String>,
    /// Epoch ms the record was written; `0` if absent.
    pub time: i64,
}

/// The `mem_hint=` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemHint {
    Low,
    Limit,
}

/// `0xC0000409`, which Windows calls `STATUS_STACK_BUFFER_OVERRUN` (the status of
/// every fast fail: `__fastfail`, `abort()`, a `/GS` overrun). The constant's name
/// is historical.
pub const STATUS_FAIL_FAST_EXCEPTION: u32 = 0xC000_0409;
/// Windows `STATUS_FAIL_FAST_EXCEPTION`, raised by `RaiseFailFastException`: also
/// a fast fail.
pub const STATUS_RAISE_FAIL_FAST: u32 = 0xC000_0602;
/// Windows `STATUS_HEAP_CORRUPTION`.
pub const STATUS_HEAP_CORRUPTION: u32 = 0xC000_0374;
/// Windows `STATUS_CONTROL_C_EXIT`: an unserved console Ctrl+C or close.
pub const STATUS_CONTROL_C_EXIT: u32 = 0xC000_013A;

const SIGINT: i32 = 2;
const SIGKILL: i32 = 9;
const SIGTERM: i32 = 15;

/// Whether `code` is what a process ends with when an exception reaches the top:
/// an NTSTATUS error (`0xC...`, such as an access violation), a customer-defined
/// error (`0xE...`, such as an uncaught C++ exception `0xE06D7363` or an unhandled
/// .NET exception `0xE0434352`) or the breakpoint and single-step exceptions
/// (`0x80000003`, `0x80000004`). A small negative `exit()` code starts with `0xF`
/// and is not one.
fn is_error_status(code: u32) -> bool {
    matches!(code >> 28, 0xC | 0xE) || matches!(code, 0x8000_0003 | 0x8000_0004)
}

impl ExitRecord {
    /// The class of this exit. `class=` wins when present; otherwise it is derived
    /// from the other keys, in this order (OOP-3 added the Windows exception rows):
    ///
    /// 1. a `mem_hint` together with `signal=9` on Unix, or with no signal on
    ///    Windows (a job-object kill has an exit code and no signal; on Unix a
    ///    record with no signal is a normal exit, so there the hint is ignored):
    ///    `low` is `LowMemory`, `limit` is `MemoryLimit`; a hint beside any other
    ///    signal is ignored;
    /// 2. a fast-fail, `RaiseFailFastException` or heap-corruption status: `FastFail`;
    /// 3. `signal=15` or `signal=2`: `Terminated`; any other signal: `Signaled`;
    ///    the status of an unserved console Ctrl+C: `Terminated`; on Windows any
    ///    other exception status (an exception no handler took: a stack overflow
    ///    `0xC00000FD`, an access violation `0xC0000005`, an uncaught C++
    ///    exception `0xE06D7363`) is the analogue of a fatal signal: `Signaled`;
    /// 4. a non-zero exit code: `ExitCode`; else `Unknown`.
    pub fn class(&self) -> ExitClass {
        self.class_for(cfg!(windows))
    }

    /// [`ExitRecord::class`] for a record written on Windows (`windows`) or on a
    /// Unix.
    pub fn class_for(&self, windows: bool) -> ExitClass {
        if let Some(class) = self.class {
            return class;
        }
        if let Some(hint) = self.mem_hint {
            let applies = match self.signal {
                Some(sig) => sig == SIGKILL,
                None => windows,
            };
            if applies {
                return match hint {
                    MemHint::Low => ExitClass::LowMemory,
                    MemHint::Limit => ExitClass::MemoryLimit,
                };
            }
        }
        if matches!(
            self.exit_code,
            Some(STATUS_FAIL_FAST_EXCEPTION | STATUS_HEAP_CORRUPTION | STATUS_RAISE_FAIL_FAST)
        ) {
            return ExitClass::FastFail;
        }
        match self.signal {
            Some(SIGTERM | SIGINT) => return ExitClass::Terminated,
            Some(sig) if sig > 0 => return ExitClass::Signaled,
            _ => {}
        }
        match self.exit_code {
            Some(STATUS_CONTROL_C_EXIT) => ExitClass::Terminated,
            Some(code) if windows && is_error_status(code) => ExitClass::Signaled,
            Some(code) if code != 0 => ExitClass::ExitCode,
            _ => ExitClass::Unknown,
        }
    }
}

/// Parse `crash_exit.bgsfile`. Unknown keys and unreadable values are skipped, so
/// an unnamed class falls back to the derived one.
pub fn parse_exit(text: &str) -> ExitRecord {
    let mut r = ExitRecord::default();
    for (k, v) in pairs(text) {
        match k {
            "class" => r.class = ExitClass::from_name(v),
            "exit_code" => r.exit_code = v.parse().ok(),
            "signal" => r.signal = v.parse().ok(),
            "core" => r.core = v.parse::<u8>().ok().map(|n| n != 0),
            "mem_hint" => {
                r.mem_hint = match v {
                    "low" => Some(MemHint::Low),
                    "limit" => Some(MemHint::Limit),
                    _ => None,
                }
            }
            "rss_kb" => r.rss_kb = v.parse().ok(),
            "threads" => r.threads = v.parse().ok(),
            "app_state" => r.app_state = Some(v.to_string()),
            "monitor_version" => r.monitor_version = Some(v.to_string()),
            "time" => r.time = v.parse().unwrap_or(0),
            _ => {}
        }
    }
    r
}

/// Read and parse `crash_exit.bgsfile`; `None` if it is missing or unreadable.
pub fn read_exit(path: &Path) -> Option<ExitRecord> {
    std::fs::read_to_string(path).ok().map(|t| parse_exit(&t))
}

/// What a complete dump directory's `crash_done.bgsmeta` recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoneRecord {
    /// The writer's name as recorded; `None` if the file did not carry one (the
    /// directory name then names the writer).
    pub claimant: Option<String>,
    /// The level the writer actually used. A missing or unknown value is
    /// [`DumpLevel::Off`]: what cannot be shown to have been allowed is not
    /// bundled.
    pub level: DumpLevel,
}

/// Parse `crash_done.bgsmeta`.
pub fn parse_done(text: &str) -> DoneRecord {
    let mut claimant = None;
    let mut level = DumpLevel::Off;
    for (k, v) in pairs(text) {
        match k {
            "claimant" => claimant = Some(v.to_string()),
            "level" => level = DumpLevel::from_name(v).unwrap_or(DumpLevel::Off),
            _ => {}
        }
    }
    DoneRecord { claimant, level }
}

/// Read and parse `crash_done.bgsmeta`; `None` if it is missing or unreadable.
pub fn read_done(path: &Path) -> Option<DoneRecord> {
    std::fs::read_to_string(path).ok().map(|t| parse_done(&t))
}

/// The keys of a clock [`Stamp`] in a record, with a prefix: `<prefix>clock=`,
/// `<prefix>boot_id=` and `<prefix>ms=`.
pub(crate) fn stamp_from(
    prefix: &str,
    kv: &std::collections::HashMap<&str, &str>,
) -> Option<Stamp> {
    let kind = ClockKind::parse(kv.get(format!("{prefix}clock").as_str())?)?;
    let ms = kv.get(format!("{prefix}ms").as_str())?.parse().ok()?;
    let boot_id = if kind == ClockKind::Boot {
        let id = kv.get(format!("{prefix}boot_id").as_str())?;
        if id.is_empty() {
            return None;
        }
        id.to_string()
    } else {
        String::new()
    };
    Some(Stamp { kind, boot_id, ms })
}

/// What the host recorded in `monitor_start.bgsmeta` before it spawned the monitor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorStart {
    /// The reading of the writer's best clock, tagged with its kind and boot id.
    pub stamp: Stamp,
    /// The wall clock at the same moment, epoch ms.
    pub wall_ms: u64,
}

/// Parse `monitor_start.bgsmeta`: `None` unless it names a usable clock stamp.
pub fn parse_monitor_start(text: &str) -> Option<MonitorStart> {
    let kv: std::collections::HashMap<&str, &str> = pairs(text).collect();
    let stamp = stamp_from("", &kv)?;
    let wall_ms = kv.get("time").and_then(|v| v.parse().ok()).unwrap_or(0);
    Some(MonitorStart { stamp, wall_ms })
}

/// Read and parse `monitor_start.bgsmeta`.
pub fn read_monitor_start(path: &Path) -> Option<MonitorStart> {
    parse_monitor_start(&std::fs::read_to_string(path).ok()?)
}

/// Parse `monitor_progress.bgsmeta`: a counter, `None` if it holds none.
pub fn parse_progress(text: &str) -> Option<u64> {
    text.trim().parse().ok()
}

/// Read `monitor_progress.bgsmeta`.
pub fn read_progress(path: &Path) -> Option<u64> {
    parse_progress(&std::fs::read_to_string(path).ok()?)
}

/// The record in `dump_claim.bgsmeta`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimantRecord {
    pub claimant: String,
    /// Epoch ms the claim was made; `0` if absent.
    pub time: i64,
}

/// Parse the claimant record (the bytes after the locked region): `None` unless it
/// names a valid claimant.
pub fn parse_claimant(bytes: &[u8]) -> Option<ClaimantRecord> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut claimant = None;
    let mut time = 0;
    for (k, v) in pairs(text) {
        match k {
            "claimant" => claimant = Some(v.to_string()),
            "time" => time = v.parse().unwrap_or(0),
            _ => {}
        }
    }
    let claimant = claimant.filter(|c| crate::layout::is_claimant(c))?;
    Some(ClaimantRecord { claimant, time })
}

/// What reading the claimant record of `dump_claim.bgsmeta` found.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Claimant {
    /// The record.
    Named(ClaimantRecord),
    /// The file is there but carries no usable record (a creator that has not
    /// written it yet, or a damaged one).
    Unnamed,
    /// This process holds the claim itself, and reading the file could drop its
    /// OS lock (POSIX locks are released by closing any descriptor of the file).
    HeldHere,
    /// There is no claim file.
    Missing,
}

/// Read the claimant record of the claim file at `path` without disturbing a
/// lock this process may hold on it.
pub fn read_claimant(path: &Path) -> Claimant {
    use crate::lock::{read_record, ReadRecord};
    match read_record(
        path,
        claimant_fmt::RECORD_OFFSET,
        crate::layout::CLAIMANT_MAX_LEN + 64,
    ) {
        ReadRecord::Bytes(b) => match parse_claimant(&b) {
            Some(r) => Claimant::Named(r),
            None => Claimant::Unnamed,
        },
        ReadRecord::HeldHere => Claimant::HeldHere,
        ReadRecord::Missing => Claimant::Missing,
        ReadRecord::Failed => Claimant::Unnamed,
    }
}

/// A complete per-claimant dump directory: `dump-<claimant>/` with its
/// `crash_done.bgsmeta` in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompleteDump {
    pub claimant: String,
    pub dir: std::path::PathBuf,
}

/// The complete dump directories of a generation's `crash/` directory, smallest
/// name first (two complete directories resolve to the lexicographically smallest
/// name). A staging directory (`dump-<claimant>-tmp`), a directory without
/// `crash_done.bgsmeta` and anything not named as a dump are ignored.
pub fn complete_dumps(crash: &Path) -> Vec<CompleteDump> {
    let Ok(read) = std::fs::read_dir(crash) else {
        return Vec::new();
    };
    let mut found: Vec<CompleteDump> = read
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let claimant = crate::layout::dump_dir_claimant(&name)?.to_string();
            let dir = entry.path();
            let is_dir = entry.file_type().ok()?.is_dir();
            (is_dir && dir.join(crate::layout::CRASH_DONE_NAME).is_file())
                .then_some(CompleteDump { claimant, dir })
        })
        .collect();
    found.sort_by(|a, b| a.claimant.cmp(&b.claimant));
    found
}

/// A stall observation, kept in `recover_stall_<kind>.bgsmeta` by recovery: what
/// it first saw of a held writer lock and when, in the reader's own clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StallRecord {
    /// When the writer was first seen held.
    pub first: Stamp,
    /// The last `monitor_progress.bgsmeta` counter seen; `None` if there was none.
    pub progress: Option<u64>,
    /// When the counter last changed (equal to `first` until it does).
    pub changed: Stamp,
}

/// Parse a stall record: `None` unless it carries both stamps.
pub fn parse_stall(text: &str) -> Option<StallRecord> {
    let kv: std::collections::HashMap<&str, &str> = pairs(text).collect();
    Some(StallRecord {
        first: stamp_from("first_", &kv)?,
        progress: kv.get("progress").and_then(|v| v.parse().ok()),
        changed: stamp_from("changed_", &kv)?,
    })
}

/// Read a stall record.
pub fn read_stall(path: &Path) -> Option<StallRecord> {
    parse_stall(&std::fs::read_to_string(path).ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crash_info_full() {
        let text = "signal=11\ncode=1\naddress=0xdeadbeef\ntime=1700000000123\n\
                    frame=0x1000\nframe=0x2abc\n";
        let info = parse_crash_info(text);
        assert_eq!(
            info,
            SignalInfo {
                number: 11,
                code: 1,
                addr: "0xdeadbeef".into(),
                time: 1_700_000_000_123,
                frames: vec![0x1000, 0x2abc],
                cxx_type: None,
                cxx_what: None,
                tid: 0,
                thread_name: None,
                sp: 0,
                exception: 0,
                native_signal: 0,
                abort_message: None,
                sent: false,
            }
        );
    }

    #[test]
    fn crash_info_reads_the_sent_proof_only_as_one() {
        assert!(parse_crash_info("signal=6\ncode=0\nsent=1\n").sent);
        // Absent, zero or anything else is "not proven".
        assert!(!parse_crash_info("signal=6\ncode=0\n").sent);
        assert!(!parse_crash_info("signal=6\nsent=0\n").sent);
        assert!(!parse_crash_info("signal=6\nsent=yes\n").sent);
    }

    #[test]
    fn crash_info_reads_the_cxx_exception_keys() {
        let info = parse_crash_info(
            "signal=0\ncxx_type=.?AVruntime_error@std@@\ncxx_what= boom = 1 \nframe=0x10\n",
        );
        assert_eq!(info.cxx_type.as_deref(), Some(".?AVruntime_error@std@@"));
        assert_eq!(info.cxx_what.as_deref(), Some("boom = 1"));
        assert_eq!(info.frames, vec![0x10]);
        // Empty values are absent; a marker without the keys has neither.
        let info = parse_crash_info("cxx_type=\ncxx_what=  \n");
        assert_eq!((info.cxx_type, info.cxx_what), (None, None));
        let info = parse_crash_info("signal=11\n");
        assert_eq!((info.cxx_type, info.cxx_what), (None, None));
    }

    #[test]
    fn crash_info_identity_lines() {
        let text = "signal=11\ncode=1\naddress=0x0\ntime=5\nframe=0x10\n\
                    tid=4242\nsp=0x7ffc0010\nexception=0xc0000005\nnative_signal=10\n\
                    thread=worker = 3 \nabort_message=boom: x == 0\n";
        let info = parse_crash_info(text);
        assert_eq!(info.tid, 4242);
        assert_eq!(info.sp, 0x7ffc_0010);
        assert_eq!(info.exception, 0xC000_0005);
        assert_eq!(info.native_signal, 10);
        assert_eq!(info.thread_name.as_deref(), Some("worker = 3 "));
        assert_eq!(info.abort_message.as_deref(), Some("boom: x == 0"));
        assert_eq!(info.frames, vec![0x10]);
        // An unreadable value is "unknown", never a failure.
        // Wider than 32 bits: not an exception code.
        assert_eq!(parse_crash_info("exception=0x1c0000005\n").exception, 0);
        let info = parse_crash_info("tid=x\nsp=zz\nexception=\nthread=\nabort_message=\n");
        assert_eq!((info.tid, info.sp, info.exception), (0, 0, 0));
        assert_eq!((info.thread_name, info.abort_message), (None, None));
    }

    #[test]
    fn crash_info_empty_defaults() {
        let info = parse_crash_info("");
        assert_eq!(info.number, 0);
        assert_eq!(info.code, 0);
        assert_eq!(info.addr, "0x0");
        assert_eq!(info.time, 0);
        assert!(info.frames.is_empty());
    }

    #[test]
    fn crash_info_legacy_addr_key_and_negative_code() {
        let info = parse_crash_info("signal=6\ncode=-6\naddr=0x10\n");
        assert_eq!(info.number, 6);
        assert_eq!(info.code, -6);
        assert_eq!(info.addr, "0x10");
    }

    #[test]
    fn crash_info_ignores_unknown_keys_and_garbage() {
        let text = "format=2\nnot a pair\nsignal=4\nfuture=whatever\n\
                    frame=zzzz\nframe=0xff\ntime=notanumber\n";
        let info = parse_crash_info(text);
        assert_eq!(info.number, 4);
        assert_eq!(info.time, 0);
        assert_eq!(info.frames, vec![0xff]);
    }

    #[test]
    fn crash_info_tolerates_whitespace_and_bare_hex_frames() {
        let info = parse_crash_info(" signal = 8 \r\nframe= 10 \r\nframe=0X20\r\n");
        assert_eq!(info.number, 8);
        // `0X20` has no lowercase prefix to strip, so it is not hex and is skipped.
        assert_eq!(info.frames, vec![0x10]);
    }

    #[test]
    fn modules_four_columns() {
        let m = parse_modules("1000\t200\tabcdef\t/usr/lib/libfoo.so\n");
        assert_eq!(
            m,
            vec![ModuleEntry {
                base: 0x1000,
                size: 0x200,
                code_id: "abcdef".into(),
                name: "/usr/lib/libfoo.so".into(),
            }]
        );
    }

    #[test]
    fn modules_four_columns_empty_code_id_and_tab_in_name() {
        let m = parse_modules("1000\t200\t\tname\twith\ttabs\n");
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].code_id, "");
        assert_eq!(m[0].name, "name\twith\ttabs");
    }

    #[test]
    fn modules_legacy_three_columns() {
        let m = parse_modules("2000\t100\t/bin/app\n");
        assert_eq!(
            m,
            vec![ModuleEntry {
                base: 0x2000,
                size: 0x100,
                code_id: String::new(),
                name: "/bin/app".into(),
            }]
        );
    }

    #[test]
    fn modules_legacy_two_columns_is_unbounded() {
        let m = parse_modules("3000\t/bin/old\n");
        assert_eq!(
            m,
            vec![ModuleEntry {
                base: 0x3000,
                size: usize::MAX,
                code_id: String::new(),
                name: "/bin/old".into(),
            }]
        );
    }

    #[test]
    fn modules_mixed_and_malformed_lines() {
        let text = "1000\t10\tid\ta\n\
                    zz\t10\tid\tskipped\n\
                    \n\
                    onlyonecolumn\n\
                    2000\tnothex\tb\n\
                    3000\tc\n";
        let m = parse_modules(text);
        assert_eq!(m.len(), 3);
        assert_eq!(m[0].name, "a");
        // An unparsable size reads as unknown, not as a dropped module.
        assert_eq!(m[1].base, 0x2000);
        assert_eq!(m[1].size, usize::MAX);
        assert_eq!(m[1].name, "b");
        assert_eq!(m[2].name, "c");
    }

    #[test]
    fn read_modules_missing_file_is_empty() {
        let p = std::env::temp_dir().join("bugsee-evidence-no-such-modules-file");
        assert!(read_modules(&p).is_empty());
    }

    #[test]
    fn read_modules_reads_a_file() {
        let dir =
            std::env::temp_dir().join(format!("bugsee-evidence-parse-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("crash_modules.bgsfile");
        std::fs::write(&p, "10\t20\tid\tn\n").unwrap();
        let m = read_modules(&p);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].name, "n");
    }

    fn exit(text: &str) -> ExitClass {
        parse_exit(text).class_for(true)
    }

    #[test]
    fn an_explicit_class_wins_over_every_derived_one() {
        assert_eq!(
            exit("class=NotResponding\nsignal=9\nmem_hint=low\nexit_code=3\n"),
            ExitClass::NotResponding
        );
        // An unknown class name falls back to the derived one.
        assert_eq!(exit("class=Banana\nexit_code=3\n"), ExitClass::ExitCode);
    }

    #[test]
    fn the_class_is_derived_in_the_documented_order() {
        // (1) a memory hint, with SIGKILL on Unix or no signal on Windows.
        assert_eq!(exit("mem_hint=low\nsignal=9\n"), ExitClass::LowMemory);
        assert_eq!(
            exit("mem_hint=limit\nexit_code=1\n"),
            ExitClass::MemoryLimit
        );
        // A hint beside another signal is ignored.
        assert_eq!(exit("mem_hint=low\nsignal=11\n"), ExitClass::Signaled);
        assert_eq!(exit("mem_hint=low\nsignal=15\n"), ExitClass::Terminated);
        // (2) fast fail and heap corruption.
        assert_eq!(exit("exit_code=3221226505\n"), ExitClass::FastFail);
        assert_eq!(exit("exit_code=3221226356\n"), ExitClass::FastFail);
        // (3) termination and other signals; the unserved Ctrl+C status.
        assert_eq!(exit("signal=15\n"), ExitClass::Terminated);
        assert_eq!(exit("signal=2\n"), ExitClass::Terminated);
        assert_eq!(exit("signal=9\n"), ExitClass::Signaled);
        assert_eq!(exit("signal=11\ncore=1\n"), ExitClass::Signaled);
        assert_eq!(exit("exit_code=3221225786\n"), ExitClass::Terminated);
        // (4) a plain non-zero exit code, else unknown.
        assert_eq!(exit("exit_code=3\n"), ExitClass::ExitCode);
        assert_eq!(exit("exit_code=0\n"), ExitClass::Unknown);
        assert_eq!(exit(""), ExitClass::Unknown);
        // A wait status is never folded into exit_code: signal alone classifies.
        assert_eq!(exit("signal=6\ncore=1\n"), ExitClass::Signaled);
    }

    #[test]
    fn a_windows_exception_status_is_signaled_and_only_there() {
        let stack_overflow = parse_exit("exit_code=3221225725\n"); // 0xC00000FD
        let access_violation = parse_exit("exit_code=3221225477\n"); // 0xC0000005
        for r in [&stack_overflow, &access_violation] {
            assert_eq!(r.class_for(true), ExitClass::Signaled);
            assert_eq!(r.class_for(false), ExitClass::ExitCode);
        }
        // Customer-defined errors (an uncaught C++ or .NET exception) and the
        // breakpoint exception are exceptions too; a small negative exit code is not.
        for code in ["3765269347", "3762504530", "2147483651"] {
            // 0xE06D7363, 0xE0434352, 0x80000003
            assert_eq!(
                parse_exit(&format!("exit_code={code}\n")).class_for(true),
                ExitClass::Signaled,
                "{code}"
            );
        }
        assert_eq!(
            parse_exit("exit_code=4294967295\n").class_for(true),
            ExitClass::ExitCode
        );
        // A status that is not an error severity stays a plain code, and the
        // fast-fail and Ctrl+C statuses keep their own classes.
        assert_eq!(
            parse_exit("exit_code=1073807364\n").class_for(true),
            ExitClass::ExitCode
        );
        assert_eq!(
            parse_exit("exit_code=3221226505\n").class_for(true),
            ExitClass::FastFail
        );
        // RaiseFailFastException, 0xC0000602.
        assert_eq!(
            parse_exit("exit_code=3221227010\n").class_for(true),
            ExitClass::FastFail
        );
        assert_eq!(
            parse_exit("exit_code=3221225786\n").class_for(true),
            ExitClass::Terminated
        );
    }

    #[test]
    fn class_names_are_the_owner_decided_nine() {
        let all = [
            ExitClass::LowMemory,
            ExitClass::MemoryLimit,
            ExitClass::NotResponding,
            ExitClass::UserRequested,
            ExitClass::Unknown,
            ExitClass::FastFail,
            ExitClass::Signaled,
            ExitClass::Terminated,
            ExitClass::ExitCode,
        ];
        for c in all {
            assert_eq!(ExitClass::from_name(c.as_str()), Some(c));
            assert_eq!(c.domain(), format!("AppExit::{}", c.as_str()));
        }
        assert_eq!(ExitClass::from_name("OomKilled"), None);
    }

    #[test]
    fn crash_done_levels_fail_closed() {
        let d = parse_done("claimant=monitor\nlevel=stacks\nformat=1\n");
        assert_eq!(d.claimant.as_deref(), Some("monitor"));
        assert_eq!(d.level, DumpLevel::Stacks);
        // No level, or a level nobody knows, is not "allowed".
        assert_eq!(parse_done("claimant=wer\n").level, DumpLevel::Off);
        assert_eq!(parse_done("level=everything\n").level, DumpLevel::Off);
        assert_eq!(parse_done("").claimant, None);
    }

    #[test]
    fn a_claimant_record_needs_a_valid_name() {
        let r = parse_claimant(b"claimant=monitor\ntime=12\n").unwrap();
        assert_eq!((r.claimant.as_str(), r.time), ("monitor", 12));
        assert_eq!(parse_claimant(b""), None);
        assert_eq!(parse_claimant(b"claimant=../x\n"), None);
        assert_eq!(parse_claimant(&[0xff, 0xfe]), None);
        assert_eq!(
            read_claimant(Path::new("/nonexistent/claim")),
            Claimant::Missing
        );
    }
}
