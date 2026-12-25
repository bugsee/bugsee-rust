//
//  lib.rs
//  bugsee-native-api
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The abstraction every native fatal-crash backend implements.
//!
//! The SDK does not care HOW a fatal crash is caught — an in-process handler
//! written in Rust, PLCrashReporter on Apple platforms, Crashpad on Android —
//! only that, once installed, a crash leaves behind what next-launch recovery
//! needs. A backend is therefore a small thing: it can be [installed](CrashBackend::install)
//! for the current session, and installing returns a guard that keeps it active.
//!
//! This crate holds only that contract, with no dependencies, so that backend
//! crates (which may wrap large third-party C/C++ code and carry its licence)
//! depend on the contract rather than on the SDK or on each other.

mod event;
mod sink;

const _: () = assert!(std::mem::size_of::<CrashEvent>() <= 128);

pub use event::{
    CrashEvent, DumpLevel, EventKind, FrameDemand, Origin, Outcome, SavedRegs, SetTicket, Ticket,
};
pub use sink::{CrashObserver, EvidenceSink};

use std::fmt;
use std::io;
use std::ops::{BitAnd, BitOr, BitOrAssign, Sub};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// How long the crash handler may run before the process is killed outright, in
/// seconds.
///
/// The handler must never be able to turn a crash into a hang: it takes locks
/// (the allocator inside the unwinder), writes to the filesystem (which can block
/// forever on a dead network mount), and can itself fault with a different
/// signal than the one it is handling.
pub const HANDLER_BUDGET_SECS: u32 = 5;

/// The longest an out-of-process acknowledgement may be waited for, given
/// `reserve` kept back for the local fallback write:
/// `ack_timeout + reserve <= HANDLER_BUDGET_SECS`. Saturates at zero when the
/// reserve is the whole budget or more. A caller clamps its configured timeout
/// to the result.
pub const fn ack_budget(reserve: Duration) -> Duration {
    Duration::from_secs(HANDLER_BUDGET_SECS as u64).saturating_sub(reserve)
}

/// Which native crash kinds the SDK intercepts: a 16-bit flag set.
///
/// The six fault bits (`ABRT` to `TRAP`, bits 0-5) match the Bugsee mobile SDKs;
/// `SYS`, `QUIT` and `PIPE` are this SDK's own, and `DEFAULT` and `ALL` are
/// defined differently here (see below). Combine kinds
/// with `|`:
///
/// ```
/// use bugsee_native_api::CrashSignals;
/// let set = CrashSignals::ABRT | CrashSignals::ILL | CrashSignals::TRAP;
/// assert_eq!(set.bits(), 0b101001);
/// // Everything except what a managed runtime uses itself:
/// let set = CrashSignals::ALL - CrashSignals::SEGV - CrashSignals::BUS;
/// assert!(!set.contains(CrashSignals::SEGV));
/// // The default kinds plus an opt-in one:
/// let set = CrashSignals::ALL | CrashSignals::PIPE;
/// assert!(set.contains(CrashSignals::PIPE));
/// ```
///
/// On Unix each kind is a signal the SDK does or does not install a handler for.
/// On Windows it selects exception kinds: `SEGV` is access violation, stack
/// overflow and array bounds; `BUS` datatype misalignment (and a failed page-in);
/// `ILL` illegal or privileged instruction; `FPE` integer and floating-point
/// arithmetic faults; `TRAP` breakpoint; `ABRT` CRT `abort()`, invalid parameter,
/// purecall and heap corruption (and the other fail-fast codes). `SYS`, `QUIT`
/// and `PIPE` have no Windows counterpart and are ignored there.
///
/// On Apple platforms the kernel reports memory-protection faults (a stack
/// overflow, a write to read-only memory) as `SIGBUS`, so select `SEGV | BUS`
/// together there to cover null dereferences and those alike.
///
/// # Optional signals: `SYS`, `QUIT`, `PIPE`
///
/// These three are not faults of the program's own instructions, and a host
/// often owns them, so the SDK treats them more carefully than the six above:
///
/// * the SDK never installs a handler for one whose disposition is `SIG_IGN`
///   when the SDK installs (an application or runtime that ignores a signal
///   keeps ignoring it, and the process is never reported dead of it);
/// * a handler that is already installed is chained to: the SDK records the
///   signal, calls it, and discards the record again if the process survives.
///   `SYS` is the exception: a non-default handler for `SIGSYS` means a sandbox
///   or a runtime owns the signal (a `seccomp` trap handler emulates or
///   diagnoses the blocked call), so the SDK leaves it alone. On Android, a handler
///   that is the platform's own crash dumper is chained to like the fault
///   signals; any other handler there is left alone.
///
/// `SYS` (`SIGSYS`) is part of `DEFAULT`. It is raised for a system call a
/// `seccomp` filter answers with `SECCOMP_RET_TRAP`, and on Apple platforms for
/// a system call that does not exist. The `SECCOMP_RET_KILL_PROCESS` and
/// `SECCOMP_RET_KILL_THREAD` actions are different: the kernel ends the process
/// (or the calling thread, and the process only if it was the last) of `SIGSYS`
/// without running any handler, so no in-process code, this SDK included, can see
/// it; such a death is visible only to a parent process as an exit status (or, on
/// Android, as the next launch's exit-reason record).
///
/// `QUIT` (`SIGQUIT`) is opt-in and is NOT part of `DEFAULT` or `ALL`. Runtimes
/// use it for thread dumps (the JVM, Android's ART, Mono, CoreCLR, Go), and
/// `kill -QUIT` is a developer's way of asking for one, so the default is to
/// leave it alone. Where a host runtime has a handler the SDK chains to it.
/// It is ignored on Android, where ART owns the signal.
///
/// `PIPE` (`SIGPIPE`) is opt-in and is NOT part of `DEFAULT` or `ALL`. Rust's
/// standard library sets `SIGPIPE` to `SIG_IGN` before `main`, so in a Rust
/// program the SDK finds it ignored and installs nothing; the bit matters in a
/// host that keeps or restores the default action (a C or C++ program, or an
/// interpreter embedding the SDK through the C ABI), where a write to a closed
/// pipe or socket would otherwise end the process silently. A report names the
/// signal as a closed pipe unless its `si_code` says it was sent (`raise`, a queued
/// signal); on Linux a plain `kill(SIGPIPE)` carries the same code as the kernel's
/// own and so is indistinguishable from a real broken pipe.
///
/// A host handler that ends the process from inside itself (`_exit`, `exit`) leaves
/// the crash marker the SDK wrote before calling it, so the next launch reports a
/// crash: a host that uses `QUIT` or `PIPE` for a graceful shutdown by exiting in
/// its handler should not select them.
///
/// A chained host handler runs with its own `sa_mask` blocked, and `SA_NODEFER`
/// is honoured for `QUIT` and `PIPE`: a host that raises the signal again from
/// inside its handler gets the nested delivery there (a host that does so to end
/// the process, resetting the default and raising it again, ends it inside its own
/// handler: the report of that `QUIT` or `PIPE` is then the header alone, as the
/// SDK never gets to finish it). The fault signals (and
/// `SYS`) keep the plain chaining, which leaves the signal blocked while the host
/// runs: a known limit, tracked in #218.
///
/// The "not over a sandbox's handler" rule is checked when the SDK installs. A host
/// that starts a `seccomp` trap sandbox after launching the SDK should leave `SYS`
/// out: the sandbox's own `sigaction` replaces ours, but one that expects the
/// default disposition may complain.
///
/// `SIGHUP` has no bit: it is a terminal hang-up or a reload request, not a
/// crash.
///
/// # Reserved bits
///
/// Bits 7 and 10-14 are reserved for future kinds (bit 7 is the numeric value of
/// the mobile SDKs' `Default`, which this SDK treats as an unknown bit). Reserved
/// kinds are part of [`ALL`](Self::ALL) by definition, so `ALL` covers new
/// default kinds as the SDK learns them, while only the kinds the SDK supports
/// today take effect. `ALL` is every bit except [`DEFAULT`](Self::DEFAULT) and
/// the opt-in kinds (`QUIT`, `PIPE`): `0x7CFF`. The set is fixed once a backend
/// is installed.
///
/// Raw values are interpreted by [`resolve`](Self::resolve); a backend and the
/// facade both call it, so a raw `u16` that came from a host is always safe to
/// pass in through [`from_bits`](Self::from_bits).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct CrashSignals(u16);

impl CrashSignals {
    /// No native crash capture.
    pub const NONE: Self = Self(0);
    /// `SIGABRT` (`abort()`); on Windows the CRT abort / invalid-parameter / purecall / heap-corruption paths.
    pub const ABRT: Self = Self(1 << 0);
    /// `SIGSEGV`.
    pub const SEGV: Self = Self(1 << 1);
    /// `SIGBUS`.
    pub const BUS: Self = Self(1 << 2);
    /// `SIGILL`.
    pub const ILL: Self = Self(1 << 3);
    /// `SIGFPE`.
    pub const FPE: Self = Self(1 << 4);
    /// `SIGTRAP`.
    pub const TRAP: Self = Self(1 << 5);
    /// `SIGSYS` (Unix only; in `DEFAULT`): a system call a `seccomp` filter
    /// traps, or one that does not exist (Apple). Not installed over a
    /// non-default handler, which means a sandbox owns the signal (except on
    /// Android, where it is chained to the platform's crash dumper). Cannot see
    /// `SECCOMP_RET_KILL_*`, which end the process (or thread) with no handler run.
    pub const SYS: Self = Self(1 << 6);
    /// `SIGQUIT` (Unix only, **opt-in**: not in `DEFAULT` or `ALL`). Ignored on
    /// Android, where the runtime owns it; elsewhere a host handler is chained to.
    pub const QUIT: Self = Self(1 << 8);
    /// `SIGPIPE` (Unix only, **opt-in**: not in `DEFAULT` or `ALL`). Installed only
    /// where the disposition is not `SIG_IGN`, which Rust's standard library sets
    /// before `main`, so it takes effect in hosts that keep or restore the default.
    pub const PIPE: Self = Self(1 << 9);
    /// Every default kind: all bits except [`DEFAULT`](Self::DEFAULT) and the
    /// opt-in kinds ([`QUIT`](Self::QUIT), [`PIPE`](Self::PIPE)), including the
    /// bits reserved for kinds added later. [`resolve`](Self::resolve) narrows it
    /// to the kinds supported today.
    pub const ALL: Self = Self(0x7FFF & !Self::OPT_IN.0);
    /// "The SDK chooses". Counts only when it is the sole bit set; resolves to
    /// every default kind the SDK supports today (not the opt-in ones).
    pub const DEFAULT: Self = Self(1 << 15);
    /// The kinds that are never selected unless named: `QUIT` and `PIPE`.
    const OPT_IN: Self = Self((1 << 8) | (1 << 9));
    /// The kinds the SDK acts on by default (`ABRT` to `TRAP`, and `SYS`).
    const DEFAULT_KINDS: Self = Self(0x7F);
    /// The kinds the SDK can intercept today (internal, not part of the public set).
    const SUPPORTED: Self = Self(Self::DEFAULT_KINDS.0 | Self::OPT_IN.0);

    /// The set with exactly these raw bits, whatever they are (unknown bits are
    /// kept here and dropped by [`resolve`](Self::resolve)).
    pub const fn from_bits(bits: u16) -> Self {
        Self(bits)
    }

    /// The raw bits.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Whether every bit of `other` is set in `self` (raw, before resolution).
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The set the SDK acts on: only kinds supported today, or [`NONE`](Self::NONE).
    ///
    /// * an explicit `0` is `NONE`;
    /// * `DEFAULT` alone is every default kind (`ABRT` to `TRAP` and `SYS`);
    /// * otherwise `DEFAULT` and the bits not supported yet are dropped and the rest
    ///   applies, so `ALL` is every default kind (and more as they are added);
    ///   `QUIT` and `PIPE` are in the result only if named;
    /// * a non-zero value left with no supported bit is every default kind, so a
    ///   typo cannot silently turn crash reporting off.
    ///
    /// Platform filtering (`QUIT` on Android, everything outside `ABRT` to `TRAP`
    /// on Windows) happens at install, not here, so the result is the same on every
    /// target.
    pub const fn resolve(self) -> Self {
        if self.0 == 0 {
            return Self::NONE;
        }
        let valid = self.0 & Self::SUPPORTED.0;
        if valid == 0 {
            Self::DEFAULT_KINDS
        } else {
            Self(valid)
        }
    }
}

impl Default for CrashSignals {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl BitOr for CrashSignals {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitAnd for CrashSignals {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

/// The kinds in `self` that are not in `rhs`: `CrashSignals::ALL - CrashSignals::SEGV
/// - CrashSignals::BUS` is every kind but the two a managed runtime uses itself.
///
/// Subtracting every supported kind leaves only the reserved bits, which
/// [`CrashSignals::resolve`] treats as "no supported bit" and so as every
/// default kind; to select nothing, use [`CrashSignals::NONE`].
impl Sub for CrashSignals {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Self(self.0 & !rhs.0)
    }
}

impl BitOrAssign for CrashSignals {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// What a backend needs to know to install itself for one session.
///
/// `#[non_exhaustive]`: backends need more knobs over time (a storage directory
/// that must not collide with the host app's own crash reporter, for one), and
/// adding a field must not break every backend. Build one with [`BackendConfig::new`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct BackendConfig {
    /// Where this session's crash marker is written. Its parent directory is the
    /// generation's `crash/` directory, which backends may also use for sidecar
    /// files.
    pub crash_info_path: PathBuf,
    /// Which crash kinds to intercept. A backend calls
    /// [`CrashSignals::resolve`] on it; `NONE` means install nothing.
    pub crash_signals: CrashSignals,
    /// How much an out-of-process dump engine records (default
    /// [`DumpLevel::Minimal`]). The in-process backend carries it without
    /// interpreting it.
    pub dump_level: DumpLevel,
    sinks: Vec<SinkHandle>,
    observers: Vec<ObserverHandle>,
}

/// A configured sink, wrapped so `BackendConfig` keeps `Debug` and `Clone`.
#[derive(Clone)]
struct SinkHandle(Arc<dyn EvidenceSink + Send + Sync>);

impl fmt::Debug for SinkHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EvidenceSink")
    }
}

/// A configured observer, wrapped like [`SinkHandle`].
#[derive(Clone)]
struct ObserverHandle(Arc<dyn CrashObserver + Send + Sync>);

impl fmt::Debug for ObserverHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CrashObserver")
    }
}

impl BackendConfig {
    /// A configuration for the session whose crash marker lives at `crash_info_path`.
    pub fn new(crash_info_path: impl Into<PathBuf>) -> Self {
        Self {
            crash_info_path: crash_info_path.into(),
            crash_signals: CrashSignals::DEFAULT,
            dump_level: DumpLevel::default(),
            sinks: Vec::new(),
            observers: Vec::new(),
        }
    }

    /// Choose which crash kinds to intercept (default [`CrashSignals::DEFAULT`]).
    pub fn with_crash_signals(mut self, crash_signals: CrashSignals) -> Self {
        self.crash_signals = crash_signals;
        self
    }

    /// Choose the dump level (default [`DumpLevel::Minimal`]).
    pub fn with_dump_level(mut self, dump_level: DumpLevel) -> Self {
        self.dump_level = dump_level;
        self
    }

    /// Add a secondary evidence sink, in addition to the backend's own writer.
    /// The `Arc` is the one ownership: the backend keeps a clone until no crash
    /// handler can still call the sink. A set holds at most two secondary sinks;
    /// the backend must reject or report any further ones, not drop them silently.
    pub fn with_sink(mut self, sink: Arc<dyn EvidenceSink + Send + Sync>) -> Self {
        self.sinks.push(SinkHandle(sink));
        self
    }

    /// Add a crash observer, notified after the sinks. Same ownership rule as
    /// [`with_sink`](Self::with_sink); a set holds at most two observers.
    pub fn with_observer(mut self, observer: Arc<dyn CrashObserver + Send + Sync>) -> Self {
        self.observers.push(ObserverHandle(observer));
        self
    }

    /// The configured secondary sinks, in the order they were added.
    pub fn sinks(&self) -> impl ExactSizeIterator<Item = &Arc<dyn EvidenceSink + Send + Sync>> {
        self.sinks.iter().map(|h| &h.0)
    }

    /// The configured observers, in the order they were added.
    pub fn observers(
        &self,
    ) -> impl ExactSizeIterator<Item = &Arc<dyn CrashObserver + Send + Sync>> {
        self.observers.iter().map(|h| &h.0)
    }

    /// The generation's `crash/` directory (the marker's parent), if it has one.
    /// Everything about the run that is not captured data lives there, and an
    /// out-of-process writer writes only inside it.
    pub fn crash_dir(&self) -> Option<&Path> {
        self.crash_info_path.parent()
    }
}

/// The outcome of checking that the crash handlers are still the ones in force
/// (see the facade's `Bugsee::reassert_crash_handlers`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HandlerCheck {
    /// No check here: a target other than Windows (only Windows needs one: there a
    /// slot can only be swapped and never read, so the SDK has no other way to see
    /// a replacement), or a build without native capture.
    Unsupported,
    /// No crash handler is installed (the SDK is not launched or was stopped, no
    /// crash kind is selected, or the handler could not be installed).
    NotInstalled,
    /// The handlers were checked. `replaced` is how many of them another
    /// component had taken over and the SDK put back in front. It is 0 when all
    /// were in place, and also when the only differences were a slot found empty
    /// (the check filled it; a host reading a slot by swapping looks the same) or
    /// a `SIGABRT` disposition found ignored for the first time (left until the
    /// next check). A replacement is still called after the SDK's handler, unless
    /// its module has been unloaded by then, or three more replacements have been
    /// adopted since (the oldest is dropped), or the host installed between the
    /// SDK's two swaps (the handler found is then left out of every chain).
    Checked {
        /// How many handlers had been replaced.
        replaced: u32,
    },
}

/// Keeps an installed backend active. Dropping it uninstalls the backend.
///
/// `Send` because the SDK stores the guard in a process-wide slot that is
/// replaced and dropped from whichever thread relaunches or shuts down.
pub trait BackendGuard: Send {}

/// A native fatal-crash backend.
pub trait CrashBackend {
    /// A short, stable identifier (`"in-process"`, `"plcrashreporter"`, ...),
    /// used for diagnostics and for choosing a backend explicitly.
    fn name(&self) -> &'static str;

    /// Install the backend for the session described by `config`.
    ///
    /// Failing is not fatal to the SDK: the caller treats an error as "no native
    /// capture this run" and carries on. Return [`io::ErrorKind::Unsupported`]
    /// for a backend that cannot work on this target.
    fn install(&self, config: &BackendConfig) -> io::Result<Box<dyn BackendGuard>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_values() {
        assert_eq!(CrashSignals::NONE.bits(), 0);
        assert_eq!(CrashSignals::ABRT.bits(), 1);
        assert_eq!(CrashSignals::SEGV.bits(), 2);
        assert_eq!(CrashSignals::BUS.bits(), 4);
        assert_eq!(CrashSignals::ILL.bits(), 8);
        assert_eq!(CrashSignals::FPE.bits(), 16);
        assert_eq!(CrashSignals::TRAP.bits(), 32);
        assert_eq!(CrashSignals::SYS.bits(), 0x40);
        // Bit 7 stays free: it is the numeric value of the mobile SDKs' `Default`.
        assert_eq!(CrashSignals::QUIT.bits(), 0x100);
        assert_eq!(CrashSignals::PIPE.bits(), 0x200);
        assert_eq!(CrashSignals::ALL.bits(), 0x7CFF);
        assert_eq!(CrashSignals::DEFAULT.bits(), 0x8000);
        // ALL is everything but DEFAULT and the opt-in kinds.
        assert_eq!(
            CrashSignals::ALL.bits()
                | CrashSignals::DEFAULT.bits()
                | CrashSignals::QUIT.bits()
                | CrashSignals::PIPE.bits(),
            0xFFFF
        );
        assert_eq!(CrashSignals::ALL.bits() & CrashSignals::DEFAULT.bits(), 0);
        assert_eq!(CrashSignals::ALL & CrashSignals::QUIT, CrashSignals::NONE);
        assert_eq!(CrashSignals::ALL & CrashSignals::PIPE, CrashSignals::NONE);
        let six = CrashSignals::ABRT
            | CrashSignals::SEGV
            | CrashSignals::BUS
            | CrashSignals::ILL
            | CrashSignals::FPE
            | CrashSignals::TRAP;
        assert_eq!(six.bits(), 0x3F);
        assert_eq!(
            (CrashSignals::ALL - CrashSignals::SEGV - CrashSignals::BUS)
                .resolve()
                .bits(),
            0x79
        );
        assert_eq!(CrashSignals::ALL & CrashSignals::TRAP, CrashSignals::TRAP);
        assert_eq!(CrashSignals::default(), CrashSignals::DEFAULT);
    }

    #[test]
    fn resolution_rules() {
        let r = |b: u16| CrashSignals::from_bits(b).resolve();
        // The default kinds: the six faults and SYS, never the opt-in ones.
        let supported = CrashSignals::from_bits(0x7F);
        assert!(supported.contains(CrashSignals::SYS));
        assert!(!supported.contains(CrashSignals::QUIT));
        assert!(!supported.contains(CrashSignals::PIPE));
        // The default set contains SYS (and not the opt-in kinds): SIGSYS is armed
        // by default on every Unix target.
        assert!(CrashSignals::DEFAULT.resolve().contains(CrashSignals::SYS));
        assert!(CrashSignals::ALL.resolve().contains(CrashSignals::SYS));
        assert_eq!(CrashSignals::DEFAULT.resolve().bits(), 0x7F);
        // An explicit 0 is NONE.
        assert_eq!(r(0), CrashSignals::NONE);
        // DEFAULT alone, and ALL, are every default kind.
        assert_eq!(r(0x8000), supported);
        assert_eq!(r(CrashSignals::DEFAULT.bits()), supported);
        assert_eq!(r(CrashSignals::ALL.bits()), supported);
        // The mobile SDKs' numeric default (128) is a bit this SDK does not know:
        // a non-zero value with no supported bit, so it is the default set too.
        assert_eq!(r(128), supported);
        // DEFAULT beside other bits is ignored.
        assert_eq!(r(0x8000 | 0x02), CrashSignals::SEGV);
        assert_eq!(r(0x8000 | 0x3F), CrashSignals::from_bits(0x3F));
        assert_eq!(r(0x8000 | 0x80 | 0x10), CrashSignals::FPE);
        // Bits not supported yet are dropped.
        assert_eq!(r(0x0400 | 0x01), CrashSignals::ABRT);
        assert_eq!(r(0x4000 | 0x80 | 0x10), CrashSignals::FPE);
        // Opt-in kinds are in the result only when named, beside others or alone.
        assert_eq!(
            r(CrashSignals::ALL.bits() | CrashSignals::QUIT.bits()).bits(),
            0x17F
        );
        assert_eq!(
            r(CrashSignals::ALL.bits() | CrashSignals::PIPE.bits()).bits(),
            0x27F
        );
        assert_eq!(r(CrashSignals::QUIT.bits()), CrashSignals::QUIT);
        assert_eq!(r(CrashSignals::PIPE.bits() | 0x8000), CrashSignals::PIPE);
        assert_eq!(
            r(CrashSignals::SYS.bits() | CrashSignals::PIPE.bits()).bits(),
            0x240
        );
        // Non-zero with no supported bit is every default kind, never NONE.
        for b in [0x80u16, 0x0400, 0x4000, 0xFC80, 0x8000 | 0x80] {
            assert_eq!(r(b), supported, "{b:#x}");
        }
        // 0xFFFF names everything, opt-in kinds included.
        assert_eq!(r(0xFFFF).bits(), 0x37F);
        // A valid set resolves to itself.
        for b in 1..=0x7F {
            assert_eq!(r(b).bits(), b);
        }
        // Idempotent.
        for b in [0u16, 1, 0x40, 0x80, 0x81, 0x100, 0x7FFF, 0x8000, 0xFFFF] {
            assert_eq!(r(b).resolve(), r(b));
        }
    }

    #[test]
    fn backend_config_defaults_to_default() {
        let c = BackendConfig::new("/x/crash_info.bgsfile");
        assert_eq!(c.crash_signals, CrashSignals::DEFAULT);
        let c = c.with_crash_signals(CrashSignals::SEGV);
        assert_eq!(c.crash_signals, CrashSignals::SEGV);
    }

    #[test]
    fn backend_config_new_fields_default_and_set() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct S(AtomicUsize);
        // SAFETY: only touches an atomic.
        unsafe impl EvidenceSink for S {
            fn end(&self) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        struct O;
        // SAFETY: does nothing.
        unsafe impl CrashObserver for O {}

        let c = BackendConfig::new("/x/crash_info.bgsfile");
        assert_eq!(c.dump_level, DumpLevel::Minimal);
        assert_eq!(c.sinks().len(), 0);
        assert_eq!(c.observers().len(), 0);

        let s = Arc::new(S(AtomicUsize::new(0)));
        let c = c
            .with_dump_level(DumpLevel::Stacks)
            .with_sink(s.clone())
            .with_observer(Arc::new(O));
        assert_eq!(c.dump_level, DumpLevel::Stacks);
        // Clone and Debug still work, and share the same sink.
        let d = c.clone();
        assert!(format!("{d:?}").contains("EvidenceSink"));
        d.sinks().next().unwrap().end();
        assert_eq!(s.0.load(Ordering::Relaxed), 1);
        assert_eq!(Arc::strong_count(&s), 3);
        assert_eq!(c.observers().len(), 1);
    }

    #[test]
    fn handler_budget_and_ack_budget() {
        assert_eq!(HANDLER_BUDGET_SECS, 5);
        assert_eq!(ack_budget(Duration::from_secs(1)), Duration::from_secs(4));
        assert_eq!(ack_budget(Duration::ZERO), Duration::from_secs(5));
        assert_eq!(ack_budget(Duration::from_secs(5)), Duration::ZERO);
        assert_eq!(ack_budget(Duration::from_secs(60)), Duration::ZERO);
        // The rule it encodes.
        let reserve = Duration::from_millis(1500);
        assert!(ack_budget(reserve) + reserve <= Duration::from_secs(HANDLER_BUDGET_SECS as u64));
    }

    fn sample_event() -> CrashEvent {
        CrashEvent {
            kind: EventKind::Signal,
            origin: Origin::Fault,
            may_recover: false,
            frames: FrameDemand::Full,
            signo: 11,
            code: 1,
            native_code: 0,
            address: 0xdead,
            pc: 1,
            fp: 2,
            sp: 3,
            tid: 4,
            fault_seq: 5,
            time_ms: 0,
            saved: std::ptr::null(),
            ctx: std::ptr::null(),
        }
    }

    #[test]
    fn crash_event_layout() {
        use std::mem::{align_of, needs_drop, offset_of, size_of};
        assert!(size_of::<CrashEvent>() <= 128);
        assert!(align_of::<CrashEvent>() <= 8);
        assert_eq!(size_of::<CrashEvent>() % align_of::<CrashEvent>(), 0);
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(size_of::<CrashEvent>(), 88);
            assert_eq!(align_of::<CrashEvent>(), 8);
        }
        // repr(C): declaration order, the four one-byte fields first.
        assert_eq!(offset_of!(CrashEvent, kind), 0);
        assert_eq!(offset_of!(CrashEvent, origin), 1);
        assert_eq!(offset_of!(CrashEvent, may_recover), 2);
        assert_eq!(offset_of!(CrashEvent, frames), 3);
        assert_eq!(offset_of!(CrashEvent, signo), 4);
        assert!(offset_of!(CrashEvent, ctx) > offset_of!(CrashEvent, saved));
        // Class S: plain data.
        assert!(!needs_drop::<CrashEvent>());
        assert!(!needs_drop::<Ticket>());
        assert!(!needs_drop::<SetTicket>());
        assert_eq!(size_of::<EventKind>(), 1);
        assert_eq!(size_of::<Origin>(), 1);
        assert_eq!(size_of::<FrameDemand>(), 1);
        assert_eq!(size_of::<Outcome>(), 1);
        assert_eq!(size_of::<DumpLevel>(), 1);
        // Copy: the event is passed by value into a copy and compares equal.
        let e = sample_event();
        let f = e;
        assert_eq!(e.address, f.address);
    }

    #[test]
    fn ticket_size_and_semantics() {
        use std::mem::size_of;
        assert_eq!(size_of::<Ticket>(), 8);
        assert_eq!(size_of::<SetTicket>(), 3 * size_of::<Ticket>());
        assert!(Ticket::NONE.is_none());
        assert_eq!(Ticket::default(), Ticket::NONE);
        assert_eq!(Ticket::from_raw(0), Ticket::NONE);
        let t = Ticket::from_raw(7);
        assert!(!t.is_none());
        assert_eq!(t.raw(), 7);

        let mut s = SetTicket::NONE;
        assert_eq!(s, SetTicket::default());
        s.set(1, t);
        assert_eq!(s.get(1), t);
        assert_eq!(s.get(0), Ticket::NONE);
        // Out of range is ignored and reads as NONE.
        s.set(SetTicket::LEN, t);
        assert_eq!(s.get(SetTicket::LEN), Ticket::NONE);
    }

    #[test]
    fn default_sink_methods_are_noops() {
        struct Bare;
        // SAFETY: relies only on the no-op defaults.
        unsafe impl EvidenceSink for Bare {}
        struct BareObserver;
        // SAFETY: relies only on the no-op defaults.
        unsafe impl CrashObserver for BareObserver {}

        let ev = sample_event();
        let s = Bare;
        assert_eq!(s.begin(&ev), Ticket::NONE);
        s.unwind(&ev, Ticket::NONE);
        assert_eq!(s.commit(&ev, Ticket::NONE), Outcome::Done);
        assert_eq!(s.commit(&ev, Ticket::from_raw(9)), Outcome::Done);
        s.fatal_decided(Ticket::NONE);
        s.end();
        s.retract(5, Ticket::from_raw(9));
        s.after_fork_child();

        let o = BareObserver;
        o.on_commit(&ev);
        o.on_retract();
        o.after_fork_child();

        // Usable as trait objects, as `with_sink` and `with_observer` need.
        let _: Arc<dyn EvidenceSink + Send + Sync> = Arc::new(Bare);
        let _: Arc<dyn CrashObserver + Send + Sync> = Arc::new(BareObserver);
    }

    #[test]
    fn dump_level_default_is_minimal() {
        assert_eq!(DumpLevel::default(), DumpLevel::Minimal);
    }
}
