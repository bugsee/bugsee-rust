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
//! The engine never decides how much it may write. The monitor hands it a
//! writer that enforces the cap ([`run_capped`]): once the cap is crossed the
//! engine's next write fails, the dump is reported as [`DumpOutcome::Dropped`]
//! and the caller discards the partial output. The header evidence the host
//! wrote is never touched by any of this, so an over-cap dump costs only the
//! dump.

use std::fmt;
use std::io::{self, Write};

use bugsee_native_api::DumpLevel;

/// The default per-dump size cap: 2 MiB.
pub const DEFAULT_DUMP_SIZE_CAP: u64 = 2 * 1024 * 1024;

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

/// Liveness reported by an engine while it writes.
///
/// The monitor advances its recovery-visible progress stamp from here. An engine
/// calls [`tick`](Self::tick) once per thread or per memory chunk, from the
/// writing loop itself and never from a timer thread: a timer would stay fresh
/// while the dump call is wedged, which is exactly what the stamp must reveal.
pub trait Progress {
    /// One unit of work (a thread, a memory chunk) is done.
    fn tick(&self);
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

/// A dump engine: writes one minidump of a process into `out`.
///
/// Implementations must write through `out` only (it enforces the size cap),
/// call `progress` from the writing loop, and leave the process they dump
/// untouched beyond what the dump needs. An engine runs in the monitor, never in
/// the host, so it may allocate and take locks; it must still finish: the host
/// is blocked until it does, and the host's own deadline decides when to give up.
pub trait OopEngine: Send {
    /// A short, stable name for logs.
    fn name(&self) -> &'static str;

    /// Write a dump of `req.pid` into `out`.
    fn write_dump(
        &mut self,
        req: &DumpRequest,
        out: &mut dyn Write,
        progress: &dyn Progress,
    ) -> Result<(), EngineError>;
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
        _out: &mut dyn Write,
        _progress: &dyn Progress,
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
    /// The engine ran and wrote nothing.
    Empty,
    /// The dump is complete and within the cap.
    Written {
        /// The size of the dump.
        bytes: u64,
    },
    /// The dump crossed the cap. What reached the destination is partial: the
    /// caller must discard it and keep only the header evidence.
    Dropped {
        /// The cap that was crossed.
        cap: DumpSizeCap,
    },
    /// The engine failed. The destination may hold partial output the caller
    /// must discard.
    Failed(EngineError),
}

impl DumpOutcome {
    /// Whether the destination holds a complete dump worth keeping.
    pub const fn is_complete(&self) -> bool {
        matches!(self, DumpOutcome::Written { .. })
    }
}

/// A writer that passes at most `cap` bytes through and then fails.
struct Capped<'a, W: Write + ?Sized> {
    inner: &'a mut W,
    cap: u64,
    written: u64,
    exceeded: bool,
}

impl<W: Write + ?Sized> Write for Capped<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.exceeded {
            return Err(over_cap());
        }
        let room = self.cap.saturating_sub(self.written);
        if (buf.len() as u64) > room {
            // Nothing past the cap reaches the destination; the engine is told
            // to stop and the whole dump is dropped by the caller.
            self.exceeded = true;
            return Err(over_cap());
        }
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn over_cap() -> io::Error {
    io::Error::new(io::ErrorKind::FileTooLarge, "dump size cap exceeded")
}

/// Run `engine` for `req`, writing into `dest` under `cap`.
///
/// Level [`DumpLevel::Off`] skips the engine. Otherwise the outcome is
/// [`Dropped`](DumpOutcome::Dropped) when the engine tried to write past the cap
/// (whatever it then returned: an engine that swallows the write error is still
/// dropped), [`Failed`](DumpOutcome::Failed) when it errored for another reason,
/// and [`Written`](DumpOutcome::Written) or [`Empty`](DumpOutcome::Empty)
/// otherwise. On anything but `Written`, `Empty` and `Skipped` the caller
/// discards what `dest` holds.
pub fn run_capped(
    engine: &mut dyn OopEngine,
    req: &DumpRequest,
    cap: DumpSizeCap,
    dest: &mut dyn Write,
    progress: &dyn Progress,
) -> DumpOutcome {
    if req.level == DumpLevel::Off {
        return DumpOutcome::Skipped;
    }
    let mut capped = Capped {
        inner: dest,
        cap: cap.bytes(),
        written: 0,
        exceeded: false,
    };
    let result = engine.write_dump(req, &mut capped, progress);
    if capped.exceeded {
        return DumpOutcome::Dropped { cap };
    }
    match result {
        Err(e) => DumpOutcome::Failed(e),
        Ok(()) if capped.written == 0 => DumpOutcome::Empty,
        Ok(()) => DumpOutcome::Written {
            bytes: capped.written,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// Writes `chunks` chunks of `size` bytes, ticking after each.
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
            out: &mut dyn Write,
            progress: &dyn Progress,
        ) -> Result<(), EngineError> {
            let chunk = vec![0xAB; self.size];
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

    struct Failing;
    impl OopEngine for Failing {
        fn name(&self) -> &'static str {
            "failing"
        }
        fn write_dump(
            &mut self,
            _: &DumpRequest,
            out: &mut dyn Write,
            _: &dyn Progress,
        ) -> Result<(), EngineError> {
            out.write_all(b"partial")?;
            Err(EngineError::new("the target went away"))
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
        let mut dest = Vec::new();
        let ticks = Ticks::default();
        let out = run_capped(
            &mut chunky(4, 100),
            &req(DumpLevel::Stacks),
            DumpSizeCap::new(400),
            &mut dest,
            &ticks,
        );
        // Exactly at the cap is within it.
        assert!(
            matches!(out, DumpOutcome::Written { bytes: 400 }),
            "{out:?}"
        );
        assert!(out.is_complete());
        assert_eq!(dest.len(), 400);
        assert_eq!(ticks.0.get(), 4);
    }

    #[test]
    fn a_dump_over_the_cap_is_dropped_and_nothing_past_the_cap_is_written() {
        let mut dest = Vec::new();
        let out = run_capped(
            &mut chunky(10, 100),
            &req(DumpLevel::Stacks),
            DumpSizeCap::new(350),
            &mut dest,
            &NoProgress,
        );
        assert!(
            matches!(out, DumpOutcome::Dropped { cap } if cap.bytes() == 350),
            "{out:?}"
        );
        assert!(!out.is_complete());
        assert!(dest.len() <= 350, "wrote {} past the cap", dest.len());
    }

    #[test]
    fn an_engine_that_swallows_the_cap_error_is_still_dropped() {
        let mut dest = Vec::new();
        let mut engine = Chunky {
            chunks: 10,
            size: 100,
            swallow_errors: true,
        };
        let out = run_capped(
            &mut engine,
            &req(DumpLevel::Minimal),
            DumpSizeCap::new(250),
            &mut dest,
            &NoProgress,
        );
        assert!(matches!(out, DumpOutcome::Dropped { .. }), "{out:?}");
        assert!(dest.len() <= 250);
    }

    #[test]
    fn a_zero_cap_drops_any_output() {
        let mut dest = Vec::new();
        let out = run_capped(
            &mut chunky(1, 1),
            &req(DumpLevel::Minimal),
            DumpSizeCap::new(0),
            &mut dest,
            &NoProgress,
        );
        assert!(matches!(out, DumpOutcome::Dropped { .. }), "{out:?}");
        assert!(dest.is_empty());
    }

    #[test]
    fn level_off_never_runs_the_engine() {
        let mut dest = Vec::new();
        let ticks = Ticks::default();
        let out = run_capped(
            &mut chunky(3, 10),
            &req(DumpLevel::Off),
            DumpSizeCap::default(),
            &mut dest,
            &ticks,
        );
        assert!(matches!(out, DumpOutcome::Skipped), "{out:?}");
        assert!(dest.is_empty());
        assert_eq!(ticks.0.get(), 0);
    }

    #[test]
    fn the_noop_engine_writes_nothing() {
        let mut dest = Vec::new();
        let out = run_capped(
            &mut NoopEngine,
            &req(DumpLevel::Stacks),
            DumpSizeCap::default(),
            &mut dest,
            &NoProgress,
        );
        assert!(matches!(out, DumpOutcome::Empty), "{out:?}");
        assert!(!out.is_complete());
        assert!(dest.is_empty());
        assert_eq!(NoopEngine.name(), "noop");
    }

    #[test]
    fn an_engine_error_is_reported_as_failed() {
        let mut dest = Vec::new();
        let out = run_capped(
            &mut Failing,
            &req(DumpLevel::Minimal),
            DumpSizeCap::default(),
            &mut dest,
            &NoProgress,
        );
        match out {
            DumpOutcome::Failed(e) => assert_eq!(e.to_string(), "the target went away"),
            other => panic!("{other:?}"),
        }
        assert!(!dest.is_empty(), "the caller is told to discard this");
    }

    #[test]
    fn a_destination_error_is_a_failure_not_a_drop() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("disk full"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let out = run_capped(
            &mut chunky(2, 10),
            &req(DumpLevel::Minimal),
            DumpSizeCap::default(),
            &mut Broken,
            &NoProgress,
        );
        assert!(matches!(out, DumpOutcome::Failed(_)), "{out:?}");
    }
}
