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

use std::io;
use std::ops::{BitAnd, BitOr, BitOrAssign, Sub};
use std::path::{Path, PathBuf};

/// Which native crash kinds the SDK intercepts: a 16-bit flag set.
///
/// The signal bits (`ABRT` to `TRAP`, bits 0-5) match the Bugsee mobile SDKs;
/// `DEFAULT` and `ALL` are defined differently here (see below). Combine kinds
/// with `|`:
///
/// ```
/// use bugsee_native_api::CrashSignals;
/// let set = CrashSignals::ABRT | CrashSignals::ILL | CrashSignals::TRAP;
/// assert_eq!(set.bits(), 0b101001);
/// // Everything except what a managed runtime uses itself:
/// let set = CrashSignals::ALL - CrashSignals::SEGV - CrashSignals::BUS;
/// assert!(!set.contains(CrashSignals::SEGV));
/// ```
///
/// On Unix each kind is a signal the SDK does or does not install a handler for.
/// On Windows it selects exception kinds: `SEGV` is access violation, stack
/// overflow and array bounds; `BUS` datatype misalignment (and a failed page-in);
/// `ILL` illegal or privileged instruction; `FPE` integer and floating-point
/// arithmetic faults; `TRAP` breakpoint; `ABRT` CRT `abort()`, invalid parameter,
/// purecall and heap corruption (and the other fail-fast codes).
///
/// On Apple platforms the kernel reports memory-protection faults (a stack
/// overflow, a write to read-only memory) as `SIGBUS`, so select `SEGV | BUS`
/// together there to cover null dereferences and those alike.
///
/// Bits 6-14 are reserved for future kinds, and those kinds are part of
/// [`ALL`](Self::ALL) by definition: `ALL` is every bit except `DEFAULT`
/// (`0x7FFF`), so it covers new kinds as the SDK learns them, while only the
/// kinds the SDK supports today take effect. The set is fixed once a backend is
/// installed.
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
    /// Every kind: all bits except [`DEFAULT`](Self::DEFAULT), including the bits
    /// reserved for kinds added later. [`resolve`](Self::resolve) narrows it to the
    /// kinds supported today.
    pub const ALL: Self = Self(0x7FFF);
    /// "The SDK chooses". Counts only when it is the sole bit set; resolves to every
    /// kind the SDK supports today.
    pub const DEFAULT: Self = Self(1 << 15);
    /// The kinds the SDK can intercept today (internal, not part of the public set).
    const SUPPORTED: Self = Self(0x3F);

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
    /// * `DEFAULT` alone is every supported kind;
    /// * otherwise `DEFAULT` and the bits not supported yet are dropped and the rest
    ///   applies, so `ALL` is every supported kind (and more as they are added);
    /// * a non-zero value left with no supported bit is every supported kind, so a
    ///   typo cannot silently turn crash reporting off.
    pub const fn resolve(self) -> Self {
        if self.0 == 0 {
            return Self::NONE;
        }
        let valid = self.0 & Self::SUPPORTED.0;
        if valid == 0 {
            Self::SUPPORTED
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
/// supported kind; to select nothing, use [`CrashSignals::NONE`].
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
    /// session's capture directory, which backends may also use for sidecar files.
    pub crash_info_path: PathBuf,
    /// Which crash kinds to intercept. A backend calls
    /// [`CrashSignals::resolve`] on it; `NONE` means install nothing.
    pub crash_signals: CrashSignals,
}

impl BackendConfig {
    /// A configuration for the session whose crash marker lives at `crash_info_path`.
    pub fn new(crash_info_path: impl Into<PathBuf>) -> Self {
        Self {
            crash_info_path: crash_info_path.into(),
            crash_signals: CrashSignals::DEFAULT,
        }
    }

    /// Choose which crash kinds to intercept (default [`CrashSignals::DEFAULT`]).
    pub fn with_crash_signals(mut self, crash_signals: CrashSignals) -> Self {
        self.crash_signals = crash_signals;
        self
    }

    /// The session's capture directory (the marker's parent), if it has one.
    pub fn session_dir(&self) -> Option<&Path> {
        self.crash_info_path.parent()
    }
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
        assert_eq!(CrashSignals::ALL.bits(), 0x7FFF);
        assert_eq!(CrashSignals::DEFAULT.bits(), 0x8000);
        // ALL is everything but DEFAULT.
        assert_eq!(
            CrashSignals::ALL.bits() | CrashSignals::DEFAULT.bits(),
            0xFFFF
        );
        assert_eq!(CrashSignals::ALL.bits() & CrashSignals::DEFAULT.bits(), 0);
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
            0x39
        );
        assert_eq!(CrashSignals::ALL & CrashSignals::TRAP, CrashSignals::TRAP);
        assert_eq!(CrashSignals::default(), CrashSignals::DEFAULT);
    }

    #[test]
    fn resolution_rules() {
        let r = |b: u16| CrashSignals::from_bits(b).resolve();
        let supported = CrashSignals::from_bits(0x3F);
        // An explicit 0 is NONE.
        assert_eq!(r(0), CrashSignals::NONE);
        // DEFAULT alone, and ALL, are every supported kind.
        assert_eq!(r(0x8000), supported);
        assert_eq!(r(CrashSignals::DEFAULT.bits()), supported);
        assert_eq!(r(CrashSignals::ALL.bits()), supported);
        // The mobile SDKs' numeric default (128) is a bit this SDK does not know:
        // a non-zero value with no supported bit, so it is the default set too.
        assert_eq!(r(128), supported);
        // DEFAULT beside other bits is ignored.
        assert_eq!(r(0x8000 | 0x02), CrashSignals::SEGV);
        assert_eq!(r(0x8000 | 0x3F), supported);
        assert_eq!(r(0x8000 | 0x40 | 0x10), CrashSignals::FPE);
        // Bits not supported yet are dropped.
        assert_eq!(r(0x0100 | 0x01), CrashSignals::ABRT);
        assert_eq!(r(0x4000 | 0x40 | 0x10), CrashSignals::FPE);
        // Non-zero with no supported bit is every supported kind, never NONE.
        for b in [0x40u16, 0x80, 0x0100, 0x4000, 0xFFC0, 0x8000 | 0x40] {
            assert_eq!(r(b), supported, "{b:#x}");
        }
        assert_eq!(r(0xFFFF), supported);
        // A valid set resolves to itself.
        for b in 1..=0x3F {
            assert_eq!(r(b).bits(), b);
        }
        // Idempotent.
        for b in [0u16, 1, 0x40, 0x80, 0x81, 0x7FFF, 0x8000, 0xFFFF] {
            assert_eq!(r(b).resolve(), r(b));
        }
    }

    #[test]
    fn backend_config_defaults_to_default() {
        let c = BackendConfig::new("/x/crash.info");
        assert_eq!(c.crash_signals, CrashSignals::DEFAULT);
        let c = c.with_crash_signals(CrashSignals::SEGV);
        assert_eq!(c.crash_signals, CrashSignals::SEGV);
    }
}
