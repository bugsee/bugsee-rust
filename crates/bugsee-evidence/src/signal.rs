//! The signal vocabulary of the crash evidence.
//!
//! Two halves: [`windows_exception_signal`], the table that maps a Windows
//! exception code onto the POSIX signal number the wire contract uses (pure data
//! and arithmetic, no allocation, so a crash handler may call it), and
//! [`signal_name`] / [`signal_name_for`], the reader's naming of those numbers.

/// POSIX `SIGILL` (Linux and Apple numbering agree).
pub const SIGILL: i32 = 4;
/// POSIX `SIGTRAP`.
pub const SIGTRAP: i32 = 5;
/// POSIX `SIGABRT`.
pub const SIGABRT: i32 = 6;
/// `SIGBUS` in the Linux and Windows numbering (Apple/BSD number it `10`).
pub const SIGBUS: i32 = 7;
/// POSIX `SIGFPE`.
pub const SIGFPE: i32 = 8;
/// POSIX `SIGSEGV`.
pub const SIGSEGV: i32 = 11;

/// Every Windows exception code the SDK maps, with the signal number it reports.
///
/// `crash.json`'s `signal` object is shared across SDKs and consumers read a
/// POSIX signal there, so the platform vocabulary is translated once, here.
pub const WINDOWS_EXCEPTION_SIGNALS: &[(u32, i32)] = &[
    (0xC000_0005, SIGSEGV), // ACCESS_VIOLATION
    // A stack overflow IS a memory fault; reporting it as SIGSEGV keeps it
    // with the other faults rather than inventing a Windows-only number.
    (0xC000_00FD, SIGSEGV), // STACK_OVERFLOW
    (0xC000_001D, SIGILL),  // ILLEGAL_INSTRUCTION
    (0xC000_0096, SIGILL),  // PRIVILEGED_INSTRUCTION
    (0x8000_0002, SIGBUS),  // DATATYPE_MISALIGNMENT
    (0xC000_008C, SIGSEGV), // ARRAY_BOUNDS_EXCEEDED
    (0xC000_0094, SIGFPE),  // INT_DIVIDE_BY_ZERO
    (0xC000_0095, SIGFPE),  // INT_OVERFLOW
    (0xC000_008E, SIGFPE),  // FLT_DIVIDE_BY_ZERO
    (0x8000_0003, SIGTRAP), // BREAKPOINT
    // The CRT/abort family: these really are "the program gave up".
    (0xC000_0374, SIGABRT), // HEAP_CORRUPTION
    (0x4000_0015, SIGABRT), // FATAL_APP_EXIT
    (0xC000_000D, SIGABRT), // INVALID_PARAMETER
    (0xC000_0025, SIGABRT), // NONCONTINUABLE_EXCEPTION (purecall)
    // The fast-fail family. A real `__fastfail` (`int 0x29`) and
    // `RaiseFailFastException` never reach an in-process handler, but the
    // same codes DO arrive when raised as ordinary exceptions: 0xC0000420
    // from `__int2c`/`NT_ASSERT`, and third-party `RaiseException` calls
    // using these codes. They mean "the program gave up" like the above.
    (0xC000_0409, SIGABRT), // STACK_BUFFER_OVERRUN (fast-fail / `/GS`)
    (0xC000_0602, SIGABRT), // FAIL_FAST_EXCEPTION
    (0xC000_0420, SIGABRT), // ASSERTION_FAILURE
    (0xC000_0006, SIGBUS),  // IN_PAGE_ERROR (a failed mapped-file read)
    (0xC000_0090, SIGFPE),  // FLT_INVALID_OPERATION
    (0xC000_0091, SIGFPE),  // FLT_OVERFLOW
    (0xC000_0093, SIGFPE),  // FLT_UNDERFLOW
    (0xC000_008F, SIGFPE),  // FLT_INEXACT_RESULT
    (0xC000_0092, SIGFPE),  // FLT_STACK_CHECK
    (0xC000_02B4, SIGFPE),  // FLT_MULTIPLE_FAULTS
    (0xC000_02B5, SIGFPE),  // FLT_MULTIPLE_TRAPS
    (0xC000_008D, SIGFPE),  // FLT_DENORMAL_OPERAND
];

/// Map a Windows exception code onto the POSIX signal number the wire contract
/// uses, mirroring the Apple Mach mapping in the native crate.
///
/// An unrecognised exception reports 0 rather than being rounded to SIGABRT —
/// the same choice the Apple mapping makes, because a wrong signal is worse
/// than an honestly unknown one.
///
/// No allocation and no locking: it scans a `const` table, so a crash handler
/// may call it.
pub fn windows_exception_signal(code: u32) -> i32 {
    let mut i = 0;
    while i < WINDOWS_EXCEPTION_SIGNALS.len() {
        if WINDOWS_EXCEPTION_SIGNALS[i].0 == code {
            return WINDOWS_EXCEPTION_SIGNALS[i].1;
        }
        i += 1;
    }
    0
}

/// POSIX signal name for a number, in the numbering of the platform this build
/// runs on.
///
/// Recovery runs at the next launch of the same application on the same OS that
/// wrote the marker, so the build's own numbering is the right one. Windows
/// exception codes are translated to the Linux numbering by the native crate
/// (so `7` is `SIGBUS` there). Apple numbers `SIGBUS` as `10` (and `7` is
/// `SIGEMT`); the native marker records an Apple `SIGBUS` as `SIGSEGV`, so `10`
/// is named only for completeness. `0` (no marker) and anything else is
/// `UNKNOWN`.
pub fn signal_name(number: i32) -> &'static str {
    // Numbering family by the platform's own `SIGBUS` (10 on Apple/BSD/illumos and Linux on mips/sparc,
    // 7 on Linux); Windows uses the Linux numbers the native crate translates to.
    #[cfg(unix)]
    let bsd = libc::SIGBUS == 10;
    #[cfg(not(unix))]
    let bsd = false;
    signal_name_for(number, bsd)
}

/// [`signal_name`] with the numbering family explicit: `bsd` selects the
/// Apple/BSD numbering (`SIGBUS` is `10`), otherwise the Linux/Windows one
/// (`SIGBUS` is `7`).
pub fn signal_name_for(number: i32, bsd: bool) -> &'static str {
    match number {
        4 => "SIGILL",
        5 => "SIGTRAP",
        6 => "SIGABRT",
        7 if !bsd => "SIGBUS",
        8 => "SIGFPE",
        10 if bsd => "SIGBUS",
        11 => "SIGSEGV",
        _ => "UNKNOWN",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every number the mapping produces for a mapped code is named by the
    /// Windows/Linux numbering family (not by `signal_name`, which follows the
    /// build host).
    #[test]
    fn every_mapped_signal_is_named() {
        for &(code, expected) in WINDOWS_EXCEPTION_SIGNALS {
            let n = windows_exception_signal(code);
            assert_eq!(n, expected, "code {code:#x}");
            assert_ne!(n, 0, "code {code:#x}");
            assert_ne!(signal_name_for(n, false), "UNKNOWN", "code {code:#x}");
        }
    }

    #[test]
    fn table_has_no_duplicate_codes() {
        for (i, a) in WINDOWS_EXCEPTION_SIGNALS.iter().enumerate() {
            for b in &WINDOWS_EXCEPTION_SIGNALS[i + 1..] {
                assert_ne!(a.0, b.0, "duplicate code {:#x}", a.0);
            }
        }
    }

    #[test]
    fn unmapped_codes_report_zero() {
        assert_eq!(windows_exception_signal(0xDEAD_BEEF), 0);
        assert_eq!(windows_exception_signal(0), 0);
    }
}
