//
//  engine.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The dump engine contract and the per-dump size budget.
//!
//! A dump engine is whatever turns a dying process into a minidump. It is
//! always wrapped behind [`OopEngine`], so no engine crate's types leave the
//! monitor and an engine can be replaced without touching the callers.
//!
//! Engines write into a [`DumpDest`], a file the monitor owns. Two things hold
//! whatever the engine does:
//!
//! * The destination offers a capped, seekable writer ([`DumpDest::writer`]) for
//!   engines that write through `Write + Seek`: the write that would cross the
//!   cap fails, so the engine stops early. The cap bounds what reaches the disk,
//!   not the engine's own memory or time: a writer that builds a stream in memory
//!   and writes it once has built it before the write is refused. It also offers the raw file
//!   ([`DumpDest::file`]) for APIs that take a `File` themselves and cannot be
//!   capped mid-way.
//! * [`run_capped`] decides the outcome from the destination itself: the cap flag
//!   of the writer, a failed write or seek through the writer that the engine swallowed
//!   (a raw write through [`DumpDest::file`] must be propagated by the engine), and the file's final
//!   length. An over-cap dump is reported as [`DumpOutcome::Dropped`] and the
//!   caller discards the file. The header evidence the host wrote is never
//!   touched by any of this, so an over-cap dump costs only the dump.

#![forbid(unsafe_code)]

use std::fmt;
use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};

use bugsee_native_api::DumpLevel;

/// The default per-dump size cap: 2 MiB.
pub const DEFAULT_DUMP_SIZE_CAP: u64 = 2 * 1024 * 1024;

/// Whether the monitor on this target has an engine that writes real dumps.
///
/// It does not on any target yet: the only engine is the no-op one, which answers
/// every fatal record with "no dump". A monitor with that engine adds a process to
/// the host and nothing to a crash report, so the facade's `Auto` choice stays
/// in-process until this is `true` for the target; an explicit request for the
/// monitor is still honoured. Each engine step flips its own target here (one
/// `cfg` arm each), so one target's engine does not switch `Auto` on for another.
pub const fn dump_engine_available() -> bool {
    imp::AVAILABLE
}

mod imp {
    #[cfg(target_os = "windows")]
    pub(super) const AVAILABLE: bool = false;
    #[cfg(target_os = "linux")]
    pub(super) const AVAILABLE: bool = false;
    #[cfg(target_os = "macos")]
    pub(super) const AVAILABLE: bool = false;
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    pub(super) const AVAILABLE: bool = false;
}

/// The largest number of bytes one dump may occupy.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DumpSizeCap(u64);

impl DumpSizeCap {
    /// A cap of `bytes`. A cap of zero drops every non-empty dump.
    pub const fn new(bytes: u64) -> Self {
        DumpSizeCap(bytes)
    }

    /// The cap in bytes.
    pub const fn bytes(self) -> u64 {
        self.0
    }
}

impl Default for DumpSizeCap {
    fn default() -> Self {
        DumpSizeCap(DEFAULT_DUMP_SIZE_CAP)
    }
}

/// What the monitor asks an engine to dump.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct DumpRequest {
    /// The process to dump. The engine must refuse a pid it cannot prove is the
    /// host (an engine that holds a process handle uses that, not this number).
    pub pid: u32,
    /// How much to record. [`DumpLevel::Off`] never reaches an engine.
    pub level: DumpLevel,
}

impl DumpRequest {
    /// A request for `pid` at `level`.
    pub const fn new(pid: u32, level: DumpLevel) -> Self {
        DumpRequest { pid, level }
    }
}

/// Liveness reported while a dump is written.
///
/// The monitor advances its recovery-visible progress stamp from here. The
/// capped writer ticks on every successful write, which is the baseline for an
/// engine whose writer has no hook of its own; an engine with a natural unit
/// (a thread, a memory chunk) also calls [`tick`](Self::tick) from its writing
/// loop. Never from a timer thread: a timer would stay fresh while the dump call
/// is wedged, which is exactly what the stamp must reveal.
pub trait Progress {
    /// One unit of work (a thread, a memory chunk) is done.
    fn tick(&self);

    /// Whether the dump should be abandoned (its session was collected, so nobody
    /// will read it). The capped writer then refuses every write, which ends an
    /// engine that writes through [`DumpDest::writer`] early; a raw write through
    /// [`DumpDest::file`] cannot be stopped this way, and is dropped at the end.
    fn aborted(&self) -> bool {
        false
    }
}

/// A [`Progress`] that ignores every tick.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoProgress;

impl Progress for NoProgress {
    fn tick(&self) {}
}

/// An engine's failure. Opaque on purpose: it is logged, never matched on.
#[derive(Debug)]
pub struct EngineError {
    message: String,
}

impl EngineError {
    /// An error carrying `message`.
    pub fn new(message: impl Into<String>) -> Self {
        EngineError {
            message: message.into(),
        }
    }
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for EngineError {}

impl From<io::Error> for EngineError {
    fn from(e: io::Error) -> Self {
        EngineError::new(e.to_string())
    }
}

/// The destination of one dump: a file the monitor owns, the cap, and what the
/// writes through it did.
pub struct DumpDest<'a> {
    file: &'a mut File,
    cap: u64,
    progress: &'a dyn Progress,
    exceeded: bool,
    /// The first write error that was not an interrupted write, kept in case the
    /// engine swallows it.
    write_error: Option<String>,
}

impl<'a> DumpDest<'a> {
    /// A capped, seekable writer over the destination. The write that would
    /// take the dump past the cap fails with [`io::ErrorKind::FileTooLarge`]
    /// and writes nothing; every later write fails too.
    pub fn writer(&mut self) -> CappedFile<'_, 'a> {
        let pos = match self.file.stream_position() {
            Ok(pos) => pos,
            Err(e) => {
                // Without a position the cap cannot be accounted: refuse to write.
                self.write_error.get_or_insert_with(|| e.to_string());
                u64::MAX
            }
        };
        CappedFile { dest: self, pos }
    }

    /// The raw destination file, for an API that writes to a `File` itself
    /// (`MiniDumpWriteDump`). Nothing is enforced while it writes: the cap is
    /// checked against the file's final length by [`run_capped`].
    pub fn file(&mut self) -> &mut File {
        self.file
    }

    /// The cap in bytes.
    pub fn cap(&self) -> DumpSizeCap {
        DumpSizeCap(self.cap)
    }

    /// The progress sink of this dump, for an engine to tick once per thread or
    /// memory chunk. The capped writer already ticks on every successful write.
    pub fn progress(&self) -> &'a dyn Progress {
        self.progress
    }
}

/// The capped writer of a [`DumpDest`]. It tracks its own position so that an
/// engine which seeks back to patch a header (the minidump directory) is not
/// counted twice.
pub struct CappedFile<'d, 'a> {
    dest: &'d mut DumpDest<'a>,
    pos: u64,
}

impl Write for CappedFile<'_, '_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.dest.exceeded {
            return Err(over_cap());
        }
        if self.dest.progress.aborted() {
            self.dest
                .write_error
                .get_or_insert_with(|| "the dump was abandoned".into());
            return Err(io::Error::other("the dump was abandoned"));
        }
        if self.pos == u64::MAX {
            return Err(io::Error::other("the dump position is unknown"));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let end = self.pos.saturating_add(buf.len() as u64);
        if end > self.dest.cap {
            // Nothing past the cap reaches the file; the engine is told to stop
            // and the caller drops the dump.
            self.dest.exceeded = true;
            return Err(over_cap());
        }
        match self.dest.file.write(buf) {
            Ok(0) => {
                // `write_all` turns this into an error the engine may swallow.
                self.dest
                    .write_error
                    .get_or_insert_with(|| "the dump file accepted no bytes".into());
                Ok(0)
            }
            Ok(n) => {
                self.pos += n as u64;
                self.dest.progress.tick();
                Ok(n)
            }
            Err(e) => {
                // `write_all` retries an interrupted write; anything else is a
                // real failure, remembered in case the engine swallows it.
                if e.kind() != io::ErrorKind::Interrupted {
                    self.dest.write_error.get_or_insert_with(|| e.to_string());
                }
                Err(e)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.dest.file.flush()
    }
}

impl Seek for CappedFile<'_, '_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        match self.dest.file.seek(to) {
            Ok(at) => {
                self.pos = at;
                Ok(at)
            }
            Err(e) => {
                // A swallowed failed seek would land the next write at the old
                // position (a header patch appended at the end), so it counts
                // like a failed write.
                self.dest.write_error.get_or_insert_with(|| e.to_string());
                Err(e)
            }
        }
    }
}

fn over_cap() -> io::Error {
    io::Error::new(io::ErrorKind::FileTooLarge, "dump size cap exceeded")
}

/// A dump engine: writes one minidump of a process into `dest`.
///
/// Implementations write through `dest` only, use [`DumpDest::writer`] wherever
/// the underlying API takes a `Write + Seek`, tick [`DumpDest::progress`] from the
/// writing loop, and leave the process they dump untouched beyond what the dump needs.
/// An engine runs in the monitor, never in the host, so it may allocate and take
/// locks; it must still finish: the host is blocked until it does, and the
/// host's own deadline decides when to give up.
pub trait OopEngine: Send {
    /// A short, stable name for logs.
    fn name(&self) -> &'static str;

    /// Write a dump of `req.pid` into `dest`.
    fn write_dump(&mut self, req: &DumpRequest, dest: &mut DumpDest<'_>)
        -> Result<(), EngineError>;
}

/// The engine that writes nothing. It is what the monitor runs until a platform
/// engine exists, so every launch path is exercised without producing a dump.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopEngine;

impl OopEngine for NoopEngine {
    fn name(&self) -> &'static str {
        "noop"
    }

    fn write_dump(
        &mut self,
        _req: &DumpRequest,
        _dest: &mut DumpDest<'_>,
    ) -> Result<(), EngineError> {
        Ok(())
    }
}

/// How one capped dump ended.
#[derive(Debug)]
#[non_exhaustive]
pub enum DumpOutcome {
    /// The level was [`DumpLevel::Off`]; the engine was not run.
    Skipped,
    /// The engine ran and the file is empty: there is no dump, and the caller
    /// removes the file.
    Empty,
    /// The dump is complete and within the cap.
    Written {
        /// The size of the dump.
        bytes: u64,
    },
    /// The dump crossed the cap. What reached the file is partial or too large:
    /// the caller must discard it and keep only the header evidence.
    Dropped {
        /// The cap that was crossed.
        cap: DumpSizeCap,
    },
    /// The engine failed, or a write to the file failed. The file may hold
    /// partial output the caller must discard.
    Failed(EngineError),
}

impl DumpOutcome {
    /// Whether the file holds a complete dump worth keeping.
    pub const fn is_complete(&self) -> bool {
        matches!(self, DumpOutcome::Written { .. })
    }
}

/// Run `engine` for `req`, writing into `file` under `cap`.
///
/// `file` is the monitor's temporary destination: a regular file the monitor
/// created for this dump, empty, with its cursor at 0, and not opened in append
/// mode (an append-mode file ignores seeks, which the accounting relies on; std
/// cannot report the mode, so this is the caller's obligation). Level [`DumpLevel::Off`] skips the engine. Otherwise, in this
/// order:
///
/// 1. [`Dropped`](DumpOutcome::Dropped) when the capped writer refused a write,
///    or the file is longer than the cap when the engine returns (an engine that
///    wrote through [`DumpDest::file`]), whatever the engine returned: one that
///    swallows the write error is still dropped;
/// 2. [`Failed`](DumpOutcome::Failed) when a write to the file failed (even if
///    the engine swallowed it), the engine returned an error, or the final sync
///    failed;
/// 3. [`Written`](DumpOutcome::Written) or [`Empty`](DumpOutcome::Empty) by the
///    file's length.
///
/// Only `Written` leaves a dump worth keeping: on every other outcome the caller
/// discards the file. A file that does not start empty, or whose cursor is not at
/// 0, is refused as `Failed`.
///
/// Write and seek errors are caught where the destination observes them: through
/// [`DumpDest::writer`]. An engine that writes through [`DumpDest::file`] must
/// propagate a failed write itself; a swallowed raw write error is not visible
/// here (the length check and sync cannot prove every requested byte landed).
pub fn run_capped(
    engine: &mut dyn OopEngine,
    req: &DumpRequest,
    cap: DumpSizeCap,
    file: &mut File,
    progress: &dyn Progress,
) -> DumpOutcome {
    if req.level == DumpLevel::Off {
        return DumpOutcome::Skipped;
    }
    match file.metadata() {
        Ok(m) if m.len() == 0 => {}
        Ok(_) => return DumpOutcome::Failed(EngineError::new("the dump file is not empty")),
        Err(e) => return DumpOutcome::Failed(e.into()),
    }
    match file.stream_position() {
        Ok(0) => {}
        Ok(_) => return DumpOutcome::Failed(EngineError::new("the dump file cursor is not at 0")),
        Err(e) => return DumpOutcome::Failed(e.into()),
    }
    let mut dest = DumpDest {
        file,
        cap: cap.bytes(),
        progress,
        exceeded: false,
        write_error: None,
    };
    let result = engine.write_dump(req, &mut dest);
    if dest.exceeded {
        return DumpOutcome::Dropped { cap };
    }
    let len = match dest.file.metadata() {
        Ok(m) => m.len(),
        Err(e) => return DumpOutcome::Failed(e.into()),
    };
    if len > cap.bytes() {
        return DumpOutcome::Dropped { cap };
    }
    if let Some(e) = dest.write_error {
        return DumpOutcome::Failed(EngineError::new(format!(
            "a write to the dump file failed: {e}"
        )));
    }
    if let Err(e) = result {
        return DumpOutcome::Failed(e);
    }
    if len == 0 {
        return DumpOutcome::Empty;
    }
    // The dump is renamed into place next, so make it durable first.
    if let Err(e) = dest.file.sync_data() {
        return DumpOutcome::Failed(e.into());
    }
    DumpOutcome::Written { bytes: len }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::io::Read;
    use std::path::PathBuf;

    /// A unique scratch file, removed on drop.
    struct Scratch(PathBuf);
    impl Scratch {
        fn new(tag: &str) -> (Self, File) {
            use std::sync::atomic::{AtomicU32, Ordering};
            static N: AtomicU32 = AtomicU32::new(0);
            let path = std::env::temp_dir().join(format!(
                "bugsee-engine-{}-{}-{tag}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
                .unwrap();
            (Scratch(path), file)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// A progress that says the dump is no longer wanted.
    struct Abandoned;
    impl Progress for Abandoned {
        fn tick(&self) {}
        fn aborted(&self) -> bool {
            true
        }
    }

    #[test]
    fn an_abandoned_dump_stops_at_its_first_write_and_is_a_failure() {
        let (_s, mut file) = Scratch::new("abandoned");
        let mut engine = Chunky {
            chunks: 5,
            size: 16,
            swallow_errors: true,
        };
        let out = run_capped(
            &mut engine,
            &DumpRequest::new(1, DumpLevel::Minimal),
            DumpSizeCap::default(),
            &mut file,
            &Abandoned,
        );
        assert!(matches!(out, DumpOutcome::Failed(_)), "{out:?}");
        assert_eq!(len(&file), 0, "nothing reached the file");
    }

    fn len(f: &File) -> u64 {
        f.metadata().unwrap().len()
    }

    /// Writes `chunks` chunks of `size` bytes through the capped writer.
    struct Chunky {
        chunks: usize,
        size: usize,
        swallow_errors: bool,
    }

    impl OopEngine for Chunky {
        fn name(&self) -> &'static str {
            "chunky"
        }
        fn write_dump(
            &mut self,
            _req: &DumpRequest,
            dest: &mut DumpDest<'_>,
        ) -> Result<(), EngineError> {
            let progress = dest.progress();
            let chunk = vec![0xAB; self.size];
            let mut out = dest.writer();
            for _ in 0..self.chunks {
                match out.write_all(&chunk) {
                    Ok(()) => progress.tick(),
                    Err(_) if self.swallow_errors => {}
                    Err(e) => return Err(e.into()),
                }
            }
            Ok(())
        }
    }

    /// Writes `size` bytes straight to the raw file, as `MiniDumpWriteDump` does.
    struct Raw {
        size: usize,
    }
    impl OopEngine for Raw {
        fn name(&self) -> &'static str {
            "raw"
        }
        fn write_dump(
            &mut self,
            _: &DumpRequest,
            dest: &mut DumpDest<'_>,
        ) -> Result<(), EngineError> {
            dest.file().write_all(&vec![1; self.size])?;
            Ok(())
        }
    }

    /// Writes a placeholder directory, a body, then seeks back and patches the
    /// directory, as the minidump writers do.
    struct Patcher;
    impl OopEngine for Patcher {
        fn name(&self) -> &'static str {
            "patcher"
        }
        fn write_dump(
            &mut self,
            _: &DumpRequest,
            dest: &mut DumpDest<'_>,
        ) -> Result<(), EngineError> {
            let mut out = dest.writer();
            out.write_all(&[0; 32])?;
            out.write_all(&[7; 64])?;
            for _ in 0..5 {
                out.seek(SeekFrom::Start(0))?;
                out.write_all(&[9; 32])?;
            }
            Ok(())
        }
    }

    struct Failing;
    impl OopEngine for Failing {
        fn name(&self) -> &'static str {
            "failing"
        }
        fn write_dump(
            &mut self,
            _: &DumpRequest,
            dest: &mut DumpDest<'_>,
        ) -> Result<(), EngineError> {
            dest.writer().write_all(b"partial")?;
            Err(EngineError::new("the target went away"))
        }
    }

    /// Writes, then ignores a write error the destination returns.
    struct Swallower;
    impl OopEngine for Swallower {
        fn name(&self) -> &'static str {
            "swallower"
        }
        fn write_dump(
            &mut self,
            _: &DumpRequest,
            dest: &mut DumpDest<'_>,
        ) -> Result<(), EngineError> {
            let mut out = dest.writer();
            // The test hands in a read-only file, so every write fails; this
            // engine ignores all of them and reports success.
            let _ = out.write_all(&[1; 10]);
            let _ = out.write_all(&[2; 10]);
            Ok(())
        }
    }

    #[derive(Default)]
    struct Ticks(Cell<u32>);
    impl Progress for Ticks {
        fn tick(&self) {
            self.0.set(self.0.get() + 1);
        }
    }

    fn req(level: DumpLevel) -> DumpRequest {
        DumpRequest::new(1, level)
    }

    fn chunky(chunks: usize, size: usize) -> Chunky {
        Chunky {
            chunks,
            size,
            swallow_errors: false,
        }
    }

    #[test]
    fn the_default_cap_is_two_mebibytes() {
        assert_eq!(DumpSizeCap::default().bytes(), 2 * 1024 * 1024);
    }

    #[test]
    fn a_dump_within_the_cap_is_written_whole() {
        let (_s, mut f) = Scratch::new("within");
        let ticks = Ticks::default();
        let out = run_capped(
            &mut chunky(4, 100),
            &req(DumpLevel::Stacks),
            DumpSizeCap::new(400),
            &mut f,
            &ticks,
        );
        // Exactly at the cap is within it.
        assert!(
            matches!(out, DumpOutcome::Written { bytes: 400 }),
            "{out:?}"
        );
        assert!(out.is_complete());
        assert_eq!(len(&f), 400);
        // The engine's tick per chunk plus the writer's tick per write.
        assert_eq!(ticks.0.get(), 8);
    }

    #[test]
    fn a_dump_over_the_cap_is_dropped_and_nothing_past_the_cap_is_written() {
        let (_s, mut f) = Scratch::new("over");
        let out = run_capped(
            &mut chunky(10, 100),
            &req(DumpLevel::Stacks),
            DumpSizeCap::new(350),
            &mut f,
            &NoProgress,
        );
        assert!(
            matches!(out, DumpOutcome::Dropped { cap } if cap.bytes() == 350),
            "{out:?}"
        );
        assert!(!out.is_complete());
        assert!(len(&f) <= 350, "wrote {} past the cap", len(&f));
    }

    #[test]
    fn an_engine_that_swallows_the_cap_error_is_still_dropped() {
        let (_s, mut f) = Scratch::new("swallow-cap");
        let mut engine = Chunky {
            chunks: 10,
            size: 100,
            swallow_errors: true,
        };
        let out = run_capped(
            &mut engine,
            &req(DumpLevel::Minimal),
            DumpSizeCap::new(250),
            &mut f,
            &NoProgress,
        );
        assert!(matches!(out, DumpOutcome::Dropped { .. }), "{out:?}");
        assert!(len(&f) <= 250);
    }

    #[test]
    fn a_raw_file_write_over_the_cap_is_dropped_by_the_final_length() {
        let (_s, mut f) = Scratch::new("raw-over");
        let out = run_capped(
            &mut Raw { size: 500 },
            &req(DumpLevel::Stacks),
            DumpSizeCap::new(100),
            &mut f,
            &NoProgress,
        );
        assert!(matches!(out, DumpOutcome::Dropped { .. }), "{out:?}");
        let (_s, mut f) = Scratch::new("raw-within");
        let out = run_capped(
            &mut Raw { size: 100 },
            &req(DumpLevel::Stacks),
            DumpSizeCap::new(100),
            &mut f,
            &NoProgress,
        );
        assert!(
            matches!(out, DumpOutcome::Written { bytes: 100 }),
            "{out:?}"
        );
    }

    #[test]
    fn seeking_back_to_patch_a_header_is_not_counted_twice() {
        let (_s, mut f) = Scratch::new("patch");
        // 96 bytes in the file; the five 32-byte patches would total 256 if
        // counted as running output.
        let out = run_capped(
            &mut Patcher,
            &req(DumpLevel::Minimal),
            DumpSizeCap::new(96),
            &mut f,
            &NoProgress,
        );
        assert!(matches!(out, DumpOutcome::Written { bytes: 96 }), "{out:?}");
        let mut head = [0u8; 32];
        f.seek(SeekFrom::Start(0)).unwrap();
        f.read_exact(&mut head).unwrap();
        assert_eq!(head, [9; 32]);
    }

    #[test]
    fn a_zero_cap_drops_any_output_and_allows_empty_writes() {
        let (_s, mut f) = Scratch::new("zero");
        let out = run_capped(
            &mut chunky(1, 1),
            &req(DumpLevel::Minimal),
            DumpSizeCap::new(0),
            &mut f,
            &NoProgress,
        );
        assert!(matches!(out, DumpOutcome::Dropped { .. }), "{out:?}");
        assert_eq!(len(&f), 0);

        // A zero-length write is no output, at the cap or past it.
        let (_s, mut f) = Scratch::new("zero-len");
        let out = run_capped(
            &mut chunky(3, 0),
            &req(DumpLevel::Minimal),
            DumpSizeCap::new(0),
            &mut f,
            &NoProgress,
        );
        assert!(matches!(out, DumpOutcome::Empty), "{out:?}");
    }

    #[test]
    fn a_file_that_does_not_start_empty_is_refused() {
        let (_s, mut f) = Scratch::new("dirty");
        f.write_all(b"left over").unwrap();
        let ticks = Ticks::default();
        let out = run_capped(
            &mut chunky(1, 1),
            &req(DumpLevel::Minimal),
            DumpSizeCap::default(),
            &mut f,
            &ticks,
        );
        assert!(matches!(out, DumpOutcome::Failed(_)), "{out:?}");
        assert_eq!(ticks.0.get(), 0, "the engine must not have run");
    }

    #[test]
    fn a_write_after_seeking_past_the_cap_is_refused() {
        struct SeekFar;
        impl OopEngine for SeekFar {
            fn name(&self) -> &'static str {
                "seek-far"
            }
            fn write_dump(
                &mut self,
                _: &DumpRequest,
                dest: &mut DumpDest<'_>,
            ) -> Result<(), EngineError> {
                let mut out = dest.writer();
                out.write_all(&[1; 8])?;
                out.seek(SeekFrom::Start(1000))?;
                out.write_all(&[2; 8])?;
                Ok(())
            }
        }
        let (_s, mut f) = Scratch::new("seek-far");
        let out = run_capped(
            &mut SeekFar,
            &req(DumpLevel::Minimal),
            DumpSizeCap::new(100),
            &mut f,
            &NoProgress,
        );
        assert!(matches!(out, DumpOutcome::Dropped { .. }), "{out:?}");
        assert_eq!(len(&f), 8);
    }

    #[test]
    fn the_writer_picks_up_the_position_after_raw_file_writes() {
        struct RawThenCapped;
        impl OopEngine for RawThenCapped {
            fn name(&self) -> &'static str {
                "raw-then-capped"
            }
            fn write_dump(
                &mut self,
                _: &DumpRequest,
                dest: &mut DumpDest<'_>,
            ) -> Result<(), EngineError> {
                dest.file().write_all(&[1; 90])?;
                dest.writer().write_all(&[2; 20])?;
                Ok(())
            }
        }
        let (_s, mut f) = Scratch::new("raw-then-capped");
        let out = run_capped(
            &mut RawThenCapped,
            &req(DumpLevel::Minimal),
            DumpSizeCap::new(100),
            &mut f,
            &NoProgress,
        );
        assert!(matches!(out, DumpOutcome::Dropped { .. }), "{out:?}");
    }

    #[test]
    fn a_file_whose_cursor_is_not_at_the_start_is_refused() {
        let (_s, mut f) = Scratch::new("cursor");
        f.set_len(0).unwrap();
        f.seek(SeekFrom::Start(100)).unwrap();
        let ticks = Ticks::default();
        let out = run_capped(
            &mut chunky(1, 1),
            &req(DumpLevel::Minimal),
            DumpSizeCap::default(),
            &mut f,
            &ticks,
        );
        assert!(matches!(out, DumpOutcome::Failed(_)), "{out:?}");
        assert_eq!(ticks.0.get(), 0, "the engine must not have run");
    }

    #[test]
    fn a_swallowed_failed_seek_is_a_failure() {
        struct BadSeek;
        impl OopEngine for BadSeek {
            fn name(&self) -> &'static str {
                "bad-seek"
            }
            fn write_dump(
                &mut self,
                _: &DumpRequest,
                dest: &mut DumpDest<'_>,
            ) -> Result<(), EngineError> {
                let mut out = dest.writer();
                out.write_all(&[0; 16])?;
                // A negative absolute position is an error on every platform;
                // the engine ignores it and patches at the wrong place.
                let _ = out.seek(SeekFrom::Current(-1000));
                out.write_all(&[9; 8])?;
                Ok(())
            }
        }
        let (_s, mut f) = Scratch::new("bad-seek");
        let out = run_capped(
            &mut BadSeek,
            &req(DumpLevel::Minimal),
            DumpSizeCap::default(),
            &mut f,
            &NoProgress,
        );
        assert!(matches!(out, DumpOutcome::Failed(_)), "{out:?}");
    }

    #[test]
    fn level_off_never_runs_the_engine() {
        let (_s, mut f) = Scratch::new("off");
        let ticks = Ticks::default();
        let out = run_capped(
            &mut chunky(3, 10),
            &req(DumpLevel::Off),
            DumpSizeCap::default(),
            &mut f,
            &ticks,
        );
        assert!(matches!(out, DumpOutcome::Skipped), "{out:?}");
        assert_eq!(len(&f), 0);
        assert_eq!(ticks.0.get(), 0);
    }

    #[test]
    fn the_noop_engine_writes_nothing() {
        let (_s, mut f) = Scratch::new("noop");
        let out = run_capped(
            &mut NoopEngine,
            &req(DumpLevel::Stacks),
            DumpSizeCap::default(),
            &mut f,
            &NoProgress,
        );
        assert!(matches!(out, DumpOutcome::Empty), "{out:?}");
        assert!(!out.is_complete());
        assert_eq!(NoopEngine.name(), "noop");
    }

    #[test]
    fn an_engine_error_is_reported_as_failed() {
        let (_s, mut f) = Scratch::new("failing");
        let out = run_capped(
            &mut Failing,
            &req(DumpLevel::Minimal),
            DumpSizeCap::default(),
            &mut f,
            &NoProgress,
        );
        match out {
            DumpOutcome::Failed(e) => assert_eq!(e.to_string(), "the target went away"),
            other => panic!("{other:?}"),
        }
        assert!(len(&f) > 0, "the caller is told to discard this");
    }

    #[test]
    fn a_destination_error_is_a_failure_even_when_the_engine_swallows_it() {
        // A file opened read-only: the first write fails with a real I/O error.
        let (s, f) = Scratch::new("readonly");
        drop(f);
        let mut ro = File::open(&s.0).unwrap();
        let mut swallowing_chunks = Chunky {
            chunks: 2,
            size: 10,
            swallow_errors: true,
        };
        for engine in [
            &mut swallowing_chunks as &mut dyn OopEngine,
            &mut Swallower,
            &mut chunky(2, 10),
        ] {
            let out = run_capped(
                engine,
                &req(DumpLevel::Minimal),
                DumpSizeCap::default(),
                &mut ro,
                &NoProgress,
            );
            assert!(matches!(out, DumpOutcome::Failed(_)), "{out:?}");
        }
    }

    #[test]
    fn a_swallowed_destination_error_after_some_output_is_not_reported_written() {
        // Output lands, then the destination fails; the engine ignores it and
        // returns Ok. The dump is truncated, so it must not count as complete.
        struct HalfThenFail;
        impl OopEngine for HalfThenFail {
            fn name(&self) -> &'static str {
                "half"
            }
            fn write_dump(
                &mut self,
                _: &DumpRequest,
                dest: &mut DumpDest<'_>,
            ) -> Result<(), EngineError> {
                dest.writer().write_all(&[1; 10])?;
                dest.write_error = Some("simulated".into());
                Ok(())
            }
        }
        let (_s, mut f) = Scratch::new("half");
        let out = run_capped(
            &mut HalfThenFail,
            &req(DumpLevel::Minimal),
            DumpSizeCap::default(),
            &mut f,
            &NoProgress,
        );
        assert!(matches!(out, DumpOutcome::Failed(_)), "{out:?}");
        assert!(!out.is_complete());
    }
}
