//
//  store.rs
//  bugsee-evidence
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The writers of the handshake files, for every process that writes evidence
//! other than the in-process crash handler: the monitor, the WER helper, the exit
//! observer, the supervisor, and the test fixtures that stand in for them. Each
//! file is rendered here (or by [`format`](crate::format)) and read back by
//! [`parse`](crate::parse): one definition of each.
//!
//! Class N: these allocate and use `std::fs`. Every file is written atomically
//! (temp name, then rename), so a reader never sees half of one, except the
//! `dump_claim.bgsmeta` record, which is written through the lock that owns it.
//!
//! **The dump claim.** [`claim_dump`] makes the claimant the only writer of a dump
//! for its generation: it takes the OS lock on `dump_claim.bgsmeta` (the lock is
//! the arbiter, and dies with its holder), records its name past the locked byte,
//! and writes into a private staging directory that [`DumpClaim::publish`] renames
//! once to `dump-<claimant>/`, with `crash_done.bgsmeta` written last inside it.
//! A claim whose holder died is taken over; the previous claimant's staging
//! directory goes with it.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::bootclock::{ClockKind, Stamp};
use crate::format::{self, ByteWriter, DumpLevel};
use crate::layout;
use crate::lock::{self, Claim, ClaimOutcome, Unavailable};
use crate::parse::{ExitRecord, MemHint, MonitorStart, StallRecord};

/// Write `bytes` to `path` atomically: a temporary name in the same directory,
/// then a rename over the final name.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?;
    let tmp = path.with_file_name(format!(
        "{name}.{}-{}.tmp",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let written = std::fs::write(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// `<base_hex>\t<size_hex>\t<code_id>\t<name>\n`: one line of `crash_modules.bgsfile`.
pub fn render_modules_line(base: usize, size: usize, code_id: &str, name: &str) -> String {
    let mut line = String::with_capacity(32 + code_id.len() + name.len());
    // Writing to a `String` cannot fail.
    let _ = format::modules::line(&mut line, base, size, code_id, name);
    line
}

/// The body of a `crash_modules.bgsfile` for `modules`, four columns per line.
pub fn render_modules(modules: &[crate::parse::ModuleEntry]) -> String {
    modules
        .iter()
        .map(|m| render_modules_line(m.base, m.size, &m.code_id, &m.name))
        .collect()
}

/// Write `crash_modules.bgsfile` into `dir`.
pub fn write_crash_modules(dir: &Path, modules: &[crate::parse::ModuleEntry]) -> io::Result<()> {
    write_atomic(
        &dir.join(layout::MODULES_NAME),
        render_modules(modules).as_bytes(),
    )
}

/// What a writer other than the in-process handler records in `crash_info.bgsfile`:
/// the same header, then one `frame=` line per frame.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CrashInfo {
    pub signo: i32,
    pub code: i32,
    pub addr: usize,
    pub time_ms: i64,
    /// The interrupted instruction; when non-zero it is the first frame.
    pub pc: usize,
    /// The frames after `pc`.
    pub frames: Vec<usize>,
}

/// The bytes of `crash_info.bgsfile` for `info`, through the same renderers the
/// handler uses.
pub fn render_crash_info(info: &CrashInfo) -> Vec<u8> {
    let mut out = Vec::new();
    let mut w = ByteWriter::new();
    format::crash_info::header(
        &mut w,
        info.signo,
        info.code,
        info.addr,
        info.time_ms,
        info.pc,
    );
    out.extend_from_slice(w.as_bytes());
    for &pc in &info.frames {
        let mut w = ByteWriter::new();
        format::crash_info::frame(&mut w, pc);
        out.extend_from_slice(w.as_bytes());
    }
    out
}

/// Write `crash_info.bgsfile` into `dir`: a dump directory's (or a staging
/// directory's). Only the in-process handler writes the one at the root of
/// `crash/`; a fixture standing in for it may too.
pub fn write_crash_info(dir: &Path, info: &CrashInfo) -> io::Result<()> {
    write_atomic(&dir.join(layout::CRASH_INFO_NAME), &render_crash_info(info))
}

/// Write `crash_done.bgsmeta` into `dir`.
pub fn write_crash_done(dir: &Path, claimant: &str, level: DumpLevel) -> io::Result<()> {
    if !layout::is_claimant(claimant) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad claimant"));
    }
    let mut w = ByteWriter::new();
    format::crash_done::render(&mut w, claimant, level);
    write_atomic(&dir.join(layout::CRASH_DONE_NAME), w.as_bytes())
}

/// The body of a `crash_exit.bgsfile` for `record`.
pub fn render_exit(record: &ExitRecord) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    // Writing to a `String` cannot fail.
    if let Some(class) = record.class {
        let _ = writeln!(s, "class={}", class.as_str());
    }
    if let Some(v) = record.exit_code {
        let _ = writeln!(s, "exit_code={v}");
    }
    if let Some(v) = record.signal {
        let _ = writeln!(s, "signal={v}");
    }
    if let Some(v) = record.core {
        let _ = writeln!(s, "core={}", u8::from(v));
    }
    match record.mem_hint {
        Some(MemHint::Low) => s.push_str("mem_hint=low\n"),
        Some(MemHint::Limit) => s.push_str("mem_hint=limit\n"),
        None => {}
    }
    if let Some(v) = record.rss_kb {
        let _ = writeln!(s, "rss_kb={v}");
    }
    if let Some(v) = record.threads {
        let _ = writeln!(s, "threads={v}");
    }
    if let Some(v) = &record.app_state {
        let _ = writeln!(s, "app_state={}", one_line(v));
    }
    if let Some(v) = &record.monitor_version {
        let _ = writeln!(s, "monitor_version={}", one_line(v));
    }
    let _ = writeln!(s, "time={}", record.time);
    s
}

/// `value` with line breaks folded away, so it stays one `key=value` line.
fn one_line(value: &str) -> String {
    value.replace(['\n', '\r'], " ")
}

/// Write `crash_exit.bgsfile` into the generation's `crash/` directory: one
/// atomic file.
pub fn write_crash_exit(crash: &Path, record: &ExitRecord) -> io::Result<()> {
    write_atomic(
        &crash.join(layout::CRASH_EXIT_NAME),
        render_exit(record).as_bytes(),
    )
}

/// `<prefix>clock=`, `<prefix>boot_id=` (boot clock only) and `<prefix>ms=` lines
/// for `stamp`.
fn render_stamp(out: &mut String, prefix: &str, stamp: &Stamp) {
    use std::fmt::Write;
    let _ = writeln!(out, "{prefix}clock={}", stamp.kind.as_str());
    if stamp.kind == ClockKind::Boot {
        let _ = writeln!(out, "{prefix}boot_id={}", stamp.boot_id);
    }
    let _ = writeln!(out, "{prefix}ms={}", stamp.ms);
}

/// The body of a `monitor_start.bgsmeta`.
pub fn render_monitor_start(start: &MonitorStart) -> String {
    let mut s = String::new();
    render_stamp(&mut s, "", &start.stamp);
    s.push_str(&format!("time={}\n", start.wall_ms));
    s
}

/// The host's reservation of the monitor's startup window, taken now with the best
/// clock the platform has. Written before spawning.
pub fn write_monitor_start(crash: &Path) -> io::Result<MonitorStart> {
    let start = MonitorStart {
        stamp: Stamp::now(),
        wall_ms: crate::bootclock::wall_ms(),
    };
    write_monitor_start_record(crash, &start)?;
    Ok(start)
}

/// Write `monitor_start.bgsmeta` with a given record (a fixture's, or a clock the
/// caller has already read).
pub fn write_monitor_start_record(crash: &Path, start: &MonitorStart) -> io::Result<()> {
    write_atomic(
        &crash.join(layout::MONITOR_START_NAME),
        render_monitor_start(start).as_bytes(),
    )
}

/// Remove `monitor_start.bgsmeta` (a failed spawn gives its reservation back).
pub fn remove_monitor_start(crash: &Path) {
    let _ = std::fs::remove_file(crash.join(layout::MONITOR_START_NAME));
}

/// Write the monitor's progress counter.
pub fn write_monitor_progress(crash: &Path, counter: u64) -> io::Result<()> {
    write_atomic(
        &crash.join(layout::MONITOR_PROGRESS_NAME),
        counter.to_string().as_bytes(),
    )
}

/// The monitor's last write: nothing follows.
pub fn write_monitor_done(crash: &Path) -> io::Result<()> {
    write_atomic(&crash.join(layout::MONITOR_DONE_NAME), b"")
}

/// The body of a `recover_stall_<kind>.bgsmeta`.
pub fn render_stall(record: &StallRecord) -> String {
    let mut s = String::new();
    render_stamp(&mut s, "first_", &record.first);
    if let Some(p) = record.progress {
        s.push_str(&format!("progress={p}\n"));
    }
    render_stamp(&mut s, "changed_", &record.changed);
    s
}

/// Write the stall record of the clock kind of `record.first`.
pub fn write_stall(crash: &Path, record: &StallRecord) -> io::Result<()> {
    write_atomic(
        &crash.join(layout::recover_stall_name(record.first.kind.as_str())),
        render_stall(record).as_bytes(),
    )
}

/// Write the first-`Unknown` stamp of the clock kind of `record.first` (same format
/// as the stall record, in `recover_unknown_<kind>.bgsmeta`).
pub fn write_unknown_seen(crash: &Path, record: &StallRecord) -> io::Result<()> {
    write_atomic(
        &crash.join(layout::recover_unknown_name(record.first.kind.as_str())),
        render_stall(record).as_bytes(),
    )
}

// ---------------------------------------------------------------------------
// The dump claim and the staging directory.
// ---------------------------------------------------------------------------

/// Why [`claim_dump`] did not give the caller the claim.
#[derive(Debug)]
#[non_exhaustive]
pub enum Skip {
    /// A complete dump directory already exists (this claimant's own after a
    /// restart, or another writer's): there is nothing to claim.
    Complete { claimant: String },
    /// A live writer holds the claim.
    Held,
    /// The claim file could not be opened or locked. The caller **must not**
    /// write a dump: a live writer may hold a claim that cannot be seen (a lock
    /// file churning under its holder, a permission failure, a full descriptor
    /// table).
    Unavailable(Unavailable),
}

/// What [`claim_dump`] decided.
#[derive(Debug)]
#[non_exhaustive]
pub enum ClaimResult {
    /// The caller is the dump writer for this generation.
    Won(DumpClaim),
    Skipped(Skip),
}

/// The right to write one dump into a generation. Dropping it releases the OS
/// lock; the record stays, naming its writer for whoever finds it next.
#[derive(Debug)]
pub struct DumpClaim {
    claim: Claim,
    crash: PathBuf,
    claimant: String,
}

/// How many times a claim held by someone else is tried before it counts as held.
const CLAIM_TRIES: u32 = 20;
/// The gap between those tries.
const CLAIM_RETRY_GAP: std::time::Duration = std::time::Duration::from_millis(2);

/// Take the lock on `path` with the bounded retry of the session lock (20 tries,
/// 2 ms apart): recovery's probe of a lock file takes it for a moment on Windows,
/// and a writer must not give up on that.
fn claim_with_retry(path: &Path) -> Result<Claim, Skip> {
    let mut tries = 0;
    loop {
        match lock::try_claim_cause(path) {
            ClaimOutcome::Got(c) => return Ok(c),
            ClaimOutcome::Held => {
                tries += 1;
                if tries >= CLAIM_TRIES {
                    return Err(Skip::Held);
                }
                std::thread::sleep(CLAIM_RETRY_GAP);
            }
            ClaimOutcome::Unavailable(u) => return Err(Skip::Unavailable(u)),
        }
    }
}

/// Take `monitor.bgslock` of the generation whose `crash/` directory is `crash`
/// (the monitor's lock, held for as long as it runs), with the same bounded retry
/// as [`claim_dump`]: recovery polls this file while a reservation is young.
/// [`Skip::Held`] means another live monitor has it.
pub fn claim_monitor_lock(crash: &Path) -> Result<Claim, Skip> {
    claim_with_retry(&crash.join(layout::MONITOR_LOCK_NAME))
}

/// Claim the dump of the generation whose `crash/` directory is `crash`, as
/// `claimant`.
///
/// The OS lock on `dump_claim.bgsmeta` is the arbiter. A claim whose holder died is
/// free, and is taken over (the file may be empty, or hold a dead claimant's name:
/// its staging directory is removed). A lock held by a live process, or by another
/// thread of this one, is [`Skip::Held`]. Anything that stops the lock being taken
/// at all is [`Skip::Unavailable`], never permission to write.
///
/// Errors for an invalid claimant name, and when the claimant record cannot be
/// written once the lock is won (a full volume): the claim is then released and
/// nothing was staged, so the caller writes no dump.
pub fn claim_dump(crash: &Path, claimant: &str) -> io::Result<ClaimResult> {
    if !layout::is_claimant(claimant) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad claimant"));
    }
    let claim = match claim_with_retry(&crash.join(layout::DUMP_CLAIM_NAME)) {
        Ok(c) => c,
        Err(skip) => return Ok(ClaimResult::Skipped(skip)),
    };
    // Every writer, the creator after a pause and a taker alike, looks for a
    // finished dump while it holds the claim.
    if let Some(done) = crate::parse::complete_dumps(crash).into_iter().next() {
        return Ok(ClaimResult::Skipped(Skip::Complete {
            claimant: done.claimant,
        }));
    }
    // An abandoned claim names its dead claimant: that writer's half-written
    // staging directory goes (a claimant that restarts is its own predecessor).
    let previous = claim
        .read_record(
            format::claimant::RECORD_OFFSET,
            layout::CLAIMANT_MAX_LEN + 64,
        )
        .ok()
        .and_then(|b| crate::parse::parse_claimant(&b));
    if let Some(prev) = previous {
        let _ = std::fs::remove_dir_all(layout::dump_tmp(crash, &prev.claimant));
    }
    let _ = std::fs::remove_dir_all(layout::dump_tmp(crash, claimant));
    let mut w = ByteWriter::new();
    format::claimant::render(&mut w, claimant, crate::bootclock::wall_ms() as i64);
    claim.write_record(format::claimant::RECORD_OFFSET, w.as_bytes())?;
    Ok(ClaimResult::Won(DumpClaim {
        claim,
        crash: crash.to_path_buf(),
        claimant: claimant.to_string(),
    }))
}

impl DumpClaim {
    /// The claimant's name.
    pub fn claimant(&self) -> &str {
        &self.claimant
    }

    /// Whether the kernel enforces this claim against other processes (see
    /// [`Claim::is_os_locked`]).
    pub fn is_os_locked(&self) -> bool {
        self.claim.is_os_locked()
    }

    /// Open the claimant's private staging directory, `dump-<claimant>-tmp/`. It
    /// fails if the generation's `crash/` directory is gone (the session was
    /// collected): the writer then has nothing to write into.
    pub fn stage(&self) -> io::Result<Staging> {
        let tmp = layout::dump_tmp(&self.crash, &self.claimant);
        std::fs::create_dir(&tmp)?;
        Ok(Staging { tmp, done: false })
    }

    /// Finish the dump: re-check, under the claim, that no other complete dump
    /// has appeared; write `crash_done.bgsmeta` last inside the staging directory;
    /// and rename it, once, to `dump-<claimant>/`. If another writer finished
    /// first, nothing is published and the staging directory is removed.
    pub fn publish(&self, mut staging: Staging, level: DumpLevel) -> io::Result<Published> {
        if !crate::parse::complete_dumps(&self.crash).is_empty() {
            return Ok(Published::Superseded);
        }
        write_crash_done(&staging.tmp, &self.claimant, level)?;
        let dir = layout::dump_dir(&self.crash, &self.claimant);
        std::fs::rename(&staging.tmp, &dir)?;
        staging.done = true;
        Ok(Published::Done(dir))
    }
}

/// What [`DumpClaim::publish`] did.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Published {
    /// The directory is now `dump-<claimant>/`.
    Done(PathBuf),
    /// Another complete dump existed: nothing was published.
    Superseded,
}

/// A dump writer's staging directory. Ignored by every reader until it is renamed;
/// removed again if it is dropped without being published, which covers every
/// abandon path of the writer.
#[derive(Debug)]
pub struct Staging {
    tmp: PathBuf,
    done: bool,
}

impl Staging {
    /// Where the dump files go.
    pub fn path(&self) -> &Path {
        &self.tmp
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        if !self.done {
            let _ = std::fs::remove_dir_all(&self.tmp);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::{self, Claimant, ExitClass};

    struct Tmp(PathBuf);
    impl Tmp {
        fn new(tag: &str) -> Tmp {
            static N: AtomicU64 = AtomicU64::new(0);
            let p = std::env::temp_dir().join(format!(
                "bugsee-store-{tag}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&p).unwrap();
            Tmp(p)
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn write_atomic_replaces_and_leaves_no_temp() {
        let t = Tmp::new("atomic");
        let p = t.0.join("f.bgsmeta");
        write_atomic(&p, b"one").unwrap();
        write_atomic(&p, b"two").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"two");
        let names: Vec<_> = std::fs::read_dir(&t.0).unwrap().flatten().collect();
        assert_eq!(names.len(), 1, "{names:?}");
        assert!(write_atomic(&t.0.join("missing").join("f"), b"x").is_err());
    }

    #[test]
    fn modules_render_and_read_back() {
        let t = Tmp::new("modules");
        let mods = vec![
            parse::ModuleEntry {
                base: 0x1000,
                size: 0x200,
                code_id: "abc".into(),
                name: "/lib/a.so".into(),
            },
            parse::ModuleEntry {
                base: 0x9000,
                size: 0x10,
                code_id: String::new(),
                name: "b".into(),
            },
        ];
        write_crash_modules(&t.0, &mods).unwrap();
        assert_eq!(
            std::fs::read_to_string(t.0.join(layout::MODULES_NAME)).unwrap(),
            "1000\t200\tabc\t/lib/a.so\n9000\t10\t\tb\n"
        );
        assert_eq!(parse::read_modules(&t.0.join(layout::MODULES_NAME)), mods);
    }

    #[test]
    fn crash_info_round_trips_through_the_handler_renderers() {
        let t = Tmp::new("info");
        let info = CrashInfo {
            signo: 11,
            code: 1,
            addr: 0xdead,
            time_ms: 1_700_000_000_000,
            pc: 0x1000,
            frames: vec![0x2000, 0x3000],
        };
        write_crash_info(&t.0, &info).unwrap();
        let text = std::fs::read_to_string(t.0.join(layout::CRASH_INFO_NAME)).unwrap();
        assert_eq!(
            text,
            "signal=11\ncode=1\naddress=0xdead\ntime=1700000000000\nframe=0x1000\nframe=0x2000\nframe=0x3000\n"
        );
        let parsed = parse::parse_crash_info(&text);
        assert_eq!(parsed.number, 11);
        assert_eq!(parsed.frames, vec![0x1000, 0x2000, 0x3000]);
    }

    #[test]
    fn exit_record_round_trips() {
        let t = Tmp::new("exit");
        let rec = ExitRecord {
            class: Some(ExitClass::FastFail),
            exit_code: Some(3_221_226_505),
            signal: None,
            core: Some(false),
            mem_hint: Some(MemHint::Low),
            rss_kb: Some(1234),
            threads: Some(8),
            app_state: Some("fore\nground".into()),
            monitor_version: Some("1".into()),
            time: 5,
        };
        write_crash_exit(&t.0, &rec).unwrap();
        let back = parse::read_exit(&t.0.join(layout::CRASH_EXIT_NAME)).unwrap();
        assert_eq!(
            back,
            ExitRecord {
                app_state: Some("fore ground".into()),
                ..rec
            }
        );
        // A record with nothing but a time still parses.
        let min = ExitRecord {
            time: 9,
            ..Default::default()
        };
        write_crash_exit(&t.0, &min).unwrap();
        assert_eq!(
            parse::read_exit(&t.0.join(layout::CRASH_EXIT_NAME)).unwrap(),
            min
        );
    }

    #[test]
    fn monitor_start_and_stall_round_trip_for_every_clock_kind() {
        let t = Tmp::new("clock");
        for stamp in [
            Stamp {
                kind: ClockKind::Boot,
                boot_id: "abc-123".into(),
                ms: 42,
            },
            Stamp {
                kind: ClockKind::Tick,
                boot_id: String::new(),
                ms: 43,
            },
            Stamp {
                kind: ClockKind::Wall,
                boot_id: String::new(),
                ms: 44,
            },
        ] {
            let start = MonitorStart {
                stamp: stamp.clone(),
                wall_ms: 7,
            };
            write_monitor_start_record(&t.0, &start).unwrap();
            assert_eq!(
                parse::read_monitor_start(&t.0.join(layout::MONITOR_START_NAME)),
                Some(start)
            );
            let rec = StallRecord {
                first: stamp.clone(),
                progress: Some(3),
                changed: Stamp {
                    ms: stamp.ms + 5,
                    ..stamp.clone()
                },
            };
            write_stall(&t.0, &rec).unwrap();
            let name = layout::recover_stall_name(stamp.kind.as_str());
            assert_eq!(parse::read_stall(&t.0.join(name)), Some(rec));
        }
        // A boot stamp with no boot id is not usable; neither is junk.
        assert_eq!(parse::parse_monitor_start("clock=boot\nms=1\n"), None);
        assert_eq!(parse::parse_monitor_start("hello"), None);
        assert_eq!(parse::parse_stall("first_clock=wall\nfirst_ms=1\n"), None);
    }

    #[test]
    fn progress_and_done_markers() {
        let t = Tmp::new("progress");
        write_monitor_progress(&t.0, 17).unwrap();
        assert_eq!(
            parse::read_progress(&t.0.join(layout::MONITOR_PROGRESS_NAME)),
            Some(17)
        );
        write_monitor_done(&t.0).unwrap();
        assert!(t.0.join(layout::MONITOR_DONE_NAME).is_file());
        assert_eq!(parse::parse_progress("x"), None);
    }

    #[test]
    fn the_claim_is_taken_published_and_then_complete() {
        let t = Tmp::new("claim");
        let ClaimResult::Won(claim) = claim_dump(&t.0, "monitor").unwrap() else {
            panic!("first claimant must win");
        };
        // While held, a second writer (here another thread's attempt) is told so.
        assert!(matches!(
            claim_dump(&t.0, "wer").unwrap(),
            ClaimResult::Skipped(Skip::Held)
        ));
        // The record is past the locked byte, and the claimant can read its own.
        assert_eq!(
            parse::read_claimant(&t.0.join(layout::DUMP_CLAIM_NAME)),
            Claimant::HeldHere
        );
        let staging = claim.stage().unwrap();
        std::fs::write(staging.path().join(layout::MINIDUMP_NAME), b"MDMP").unwrap();
        // Staging is invisible until the rename.
        assert!(parse::complete_dumps(&t.0).is_empty());
        let Published::Done(dir) = claim.publish(staging, DumpLevel::Stacks).unwrap() else {
            panic!("published");
        };
        assert_eq!(dir, layout::dump_dir(&t.0, "monitor"));
        assert!(!layout::dump_tmp(&t.0, "monitor").exists());
        let done = parse::read_done(&dir.join(layout::CRASH_DONE_NAME)).unwrap();
        assert_eq!(done.claimant.as_deref(), Some("monitor"));
        assert_eq!(done.level, DumpLevel::Stacks);
        let complete = parse::complete_dumps(&t.0);
        assert_eq!(complete.len(), 1);
        drop(claim);
        // After release the claim is free, but the finished dump stands.
        assert!(matches!(
            claim_dump(&t.0, "wer").unwrap(),
            ClaimResult::Skipped(Skip::Complete { claimant }) if claimant == "monitor"
        ));
        assert_eq!(
            parse::read_claimant(&t.0.join(layout::DUMP_CLAIM_NAME)),
            Claimant::Named(parse::ClaimantRecord {
                claimant: "monitor".into(),
                time: match parse::read_claimant(&t.0.join(layout::DUMP_CLAIM_NAME)) {
                    Claimant::Named(r) => r.time,
                    other => panic!("{other:?}"),
                },
            })
        );
    }

    #[test]
    fn an_abandoned_claim_is_taken_over_and_its_staging_removed() {
        let t = Tmp::new("takeover");
        {
            let ClaimResult::Won(claim) = claim_dump(&t.0, "monitor").unwrap() else {
                panic!()
            };
            let staging = claim.stage().unwrap();
            std::fs::write(staging.path().join("minidump.bgsfile"), b"half").unwrap();
            // The writer dies: its staging is left behind (forgotten, not dropped)
            // and its lock goes with its claim.
            std::mem::forget(staging);
        }
        assert!(layout::dump_tmp(&t.0, "monitor").is_dir());
        let ClaimResult::Won(taker) = claim_dump(&t.0, "wer").unwrap() else {
            panic!("a free claim is abandoned and may be taken over");
        };
        assert!(
            !layout::dump_tmp(&t.0, "monitor").exists(),
            "the dead claimant's staging goes with its claim"
        );
        // The record now names the new claimant: read through the claim itself.
        let bytes = taker
            .claim
            .read_record(format::claimant::RECORD_OFFSET, 128)
            .unwrap();
        assert_eq!(parse::parse_claimant(&bytes).unwrap().claimant, "wer");
        // A dropped, unpublished staging directory removes itself.
        let staging = taker.stage().unwrap();
        let path = staging.path().to_path_buf();
        drop(staging);
        assert!(!path.exists());
    }

    #[test]
    fn a_taker_that_loses_the_race_to_a_published_dump_publishes_nothing() {
        let t = Tmp::new("paused");
        let ClaimResult::Won(creator) = claim_dump(&t.0, "wer").unwrap() else {
            panic!()
        };
        let staging = creator.stage().unwrap();
        // Another writer's complete dump appears meanwhile.
        let other = layout::dump_dir(&t.0, "monitor");
        std::fs::create_dir(&other).unwrap();
        write_crash_done(&other, "monitor", DumpLevel::Minimal).unwrap();
        let path = staging.path().to_path_buf();
        assert_eq!(
            creator.publish(staging, DumpLevel::Stacks).unwrap(),
            Published::Superseded
        );
        assert!(!path.exists(), "the staging directory is removed");
        assert!(!layout::dump_dir(&t.0, "wer").exists());
    }

    #[cfg(unix)]
    #[test]
    fn staging_needs_the_generation_to_exist() {
        let t = Tmp::new("gone");
        let crash = t.0.join("crash");
        std::fs::create_dir(&crash).unwrap();
        let ClaimResult::Won(claim) = claim_dump(&crash, "monitor").unwrap() else {
            panic!()
        };
        std::fs::remove_dir_all(&t.0).unwrap();
        assert!(
            claim.stage().is_err(),
            "nothing is written into a gone session"
        );
    }

    #[test]
    fn the_monitor_lock_is_exclusive_and_rides_out_a_probe() {
        let t = Tmp::new("monlock");
        let first = claim_monitor_lock(&t.0).expect("free");
        assert!(matches!(claim_monitor_lock(&t.0), Err(Skip::Held)));
        drop(first);
        let path = t.0.join(layout::MONITOR_LOCK_NAME);
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&stop);
        let p = path.clone();
        let prober = std::thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                let _ = lock::probe(&p);
                std::thread::sleep(std::time::Duration::from_micros(500));
            }
        });
        std::thread::sleep(std::time::Duration::from_millis(5));
        let got = claim_monitor_lock(&t.0);
        stop.store(true, Ordering::Relaxed);
        prober.join().unwrap();
        assert!(got.is_ok(), "a probe must not cost the monitor its lock");
    }

    #[test]
    fn a_probe_that_briefly_holds_the_lock_does_not_cost_the_claim() {
        let t = Tmp::new("probe");
        let claim_path = t.0.join(layout::DUMP_CLAIM_NAME);
        std::fs::write(&claim_path, b"").unwrap();
        // Recovery's probe, in a tight loop with gaps shorter than the claim's retry.
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&stop);
        let path = claim_path.clone();
        let prober = std::thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                let _ = lock::probe(&path);
                std::thread::sleep(std::time::Duration::from_micros(500));
            }
        });
        std::thread::sleep(std::time::Duration::from_millis(5));
        let r = claim_dump(&t.0, "wer").unwrap();
        stop.store(true, Ordering::Relaxed);
        prober.join().unwrap();
        assert!(
            matches!(r, ClaimResult::Won(_)),
            "a claim must ride out a probe: {r:?}"
        );
    }

    #[test]
    fn a_missing_directory_or_a_bad_name_never_yields_a_claim() {
        let t = Tmp::new("bad");
        assert!(claim_dump(&t.0, "Bad-Name").is_err());
        let r = claim_dump(&t.0.join("nope"), "monitor").unwrap();
        // The lock file cannot be created: never permission to write a dump.
        assert!(matches!(r, ClaimResult::Skipped(Skip::Unavailable(u)) if u.is_missing_parent()));
    }

    #[test]
    fn complete_dumps_ignore_staging_and_unfinished_directories_and_sort_by_name() {
        let t = Tmp::new("complete");
        for (dir, done) in [
            ("dump-wer", true),
            ("dump-monitor", true),
            ("dump-zed", false),
            ("dump-monitor-tmp", true),
            ("other", true),
        ] {
            let d = t.0.join(dir);
            std::fs::create_dir(&d).unwrap();
            if done {
                std::fs::write(d.join(layout::CRASH_DONE_NAME), b"level=off\n").unwrap();
            }
        }
        let names: Vec<_> = parse::complete_dumps(&t.0)
            .into_iter()
            .map(|c| c.claimant)
            .collect();
        assert_eq!(names, ["monitor", "wer"]);
    }
}
