//! Which crash events the handler admits, and how a platform exception is named.
//!
//! Accept-by-kind (the `CrashSignals` filtering) and the Windows exception-code
//! mapping, moved out of `lib.rs` unchanged.

#[cfg(windows)]
use bugsee_native_api::CrashSignals;

/// Map a Windows exception code onto the POSIX signal number the wire contract
/// uses, mirroring `mach_to_signal` on Apple.
///
/// `crash.json`'s `signal` object is shared across SDKs and consumers read a
/// POSIX signal there, so the platform vocabulary is translated once, in
/// `bugsee_evidence::signal`; this is a thin call to it.
/// An unrecognised exception reports 0 rather than being rounded to SIGABRT —
/// the same choice the Apple mapping makes, because a wrong signal is worse
/// than an honestly unknown one.
#[cfg(any(windows, test))]
pub(crate) fn exception_to_signal(code: i32) -> i32 {
    bugsee_evidence::signal::windows_exception_signal(code as u32)
}

/// Is an event with this exception code one of the kinds in `selected` (a
/// resolved set)? Consulted by the Windows hooks before anything is recorded;
/// an event that is not passes on untouched. A code with no kind (a C++
/// exception, say) is not one a host can deselect, and what reaches the filter
/// unhandled is a real crash: it is reported whenever any kind is selected.
#[cfg(windows)]
pub(crate) fn accepts_code(code: i32, selected: u16) -> bool {
    match signal_kind(exception_to_signal(code)) {
        0 => selected != 0,
        bit => selected & bit != 0,
    }
}

/// The `CrashSignals` bit of a signal number from [`exception_to_signal`]
/// (0 for none).
#[cfg(windows)]
fn signal_kind(signo: i32) -> u16 {
    match signo {
        4 => CrashSignals::ILL.bits(),
        5 => CrashSignals::TRAP.bits(),
        6 => CrashSignals::ABRT.bits(),
        7 => CrashSignals::BUS.bits(),
        8 => CrashSignals::FPE.bits(),
        11 => CrashSignals::SEGV.bits(),
        _ => 0,
    }
}

#[cfg(test)]
mod windows_signal_tests {
    #[cfg(windows)]
    #[test]
    fn exception_kinds_follow_the_selected_set() {
        use super::accepts_code;
        use bugsee_native_api::CrashSignals as C;
        let probe = |set: C, code: u32| accepts_code(code as i32, set.bits());
        const AV: u32 = 0xC000_0005;
        const STACK: u32 = 0xC000_00FD;
        const BOUNDS: u32 = 0xC000_008C;
        const MISALIGN: u32 = 0x8000_0002;
        const ILLEGAL: u32 = 0xC000_001D;
        const DIV0: u32 = 0xC000_0094;
        const BREAK: u32 = 0x8000_0003;
        const HEAP: u32 = 0xC000_0374;
        const CPP: u32 = 0xE06D_7363;
        for (set, yes) in [
            (C::SEGV, vec![AV, STACK, BOUNDS]),
            (C::BUS, vec![MISALIGN]),
            (C::ILL, vec![ILLEGAL]),
            (C::FPE, vec![DIV0]),
            (C::TRAP, vec![BREAK]),
            (C::ABRT, vec![HEAP]),
        ] {
            for code in [AV, STACK, BOUNDS, MISALIGN, ILLEGAL, DIV0, BREAK, HEAP] {
                assert_eq!(probe(set, code), yes.contains(&code), "{set:?} {code:#x}");
            }
            // A code with no kind is not a kind a host can deselect.
            assert!(probe(set, CPP));
        }
        assert!(probe(C::ALL, CPP));
        assert!(!probe(C::NONE, CPP));
        assert!(probe(C::ALL, AV));
    }

    use super::*;

    #[test]
    fn faults_map_to_the_posix_signals_the_contract_uses() {
        // `crash.json`'s `signal` object is shared across SDKs; consumers read a
        // POSIX number there, so the Windows vocabulary is translated once.
        assert_eq!(exception_to_signal(0xC000_0005u32 as i32), 11, "SIGSEGV");
        assert_eq!(exception_to_signal(0xC000_001Du32 as i32), 4, "SIGILL");
        assert_eq!(exception_to_signal(0xC000_0094u32 as i32), 8, "SIGFPE");
        assert_eq!(exception_to_signal(0x8000_0003u32 as i32), 5, "SIGTRAP");
        assert_eq!(exception_to_signal(0x8000_0002u32 as i32), 7, "SIGBUS");
    }

    #[test]
    fn a_stack_overflow_is_reported_as_a_memory_fault() {
        // It IS one. Grouping it with the other faults beats inventing a
        // Windows-only number the rest of the pipeline has never seen.
        assert_eq!(exception_to_signal(0xC000_00FDu32 as i32), 11);
    }

    #[test]
    fn the_abort_family_maps_to_sigabrt() {
        for code in [
            0xC000_0374u32, // HEAP_CORRUPTION
            0x4000_0015,    // FATAL_APP_EXIT
            0xC000_000D,    // INVALID_PARAMETER
            0xC000_0025,    // NONCONTINUABLE_EXCEPTION (purecall)
            0xC000_0409,    // STACK_BUFFER_OVERRUN (fast-fail / `/GS`)
            0xC000_0602,    // FAIL_FAST_EXCEPTION
            0xC000_0420,    // ASSERTION_FAILURE
        ] {
            assert_eq!(exception_to_signal(code as i32), 6, "code {code:#x}");
        }
    }

    #[test]
    fn the_remaining_hardware_faults_keep_their_posix_class() {
        assert_eq!(
            exception_to_signal(0xC000_0006u32 as i32),
            7,
            "IN_PAGE_ERROR"
        );
        for code in [
            0xC000_0090u32,
            0xC000_0091,
            0xC000_0092,
            0xC000_0093,
            0xC000_008F,
            0xC000_008D,
            0xC000_02B4,
            0xC000_02B5,
        ] {
            assert_eq!(exception_to_signal(code as i32), 8, "code {code:#x}");
        }
    }

    #[test]
    fn an_unknown_exception_is_zero_not_rounded_to_sigabrt() {
        // Same choice the Apple mapping makes: a wrong signal is worse than an
        // honestly unknown one, and 0 is what the wire contract expects for
        // "could not be named".
        assert_eq!(exception_to_signal(0xDEAD_BEEFu32 as i32), 0);
        assert_eq!(exception_to_signal(0), 0);
    }

    #[test]
    fn remaining_mapped_codes_are_pinned() {
        assert_eq!(exception_to_signal(0xC000_0096u32 as i32), 4, "SIGILL");
        assert_eq!(exception_to_signal(0xC000_008Cu32 as i32), 11, "SIGSEGV");
        assert_eq!(exception_to_signal(0xC000_0095u32 as i32), 8, "SIGFPE");
        assert_eq!(exception_to_signal(0xC000_008Eu32 as i32), 8, "SIGFPE");
    }

    /// Every number the mapping produces for a mapped code is named by the
    /// Windows/Linux numbering family the reader uses (not `signal_name`,
    /// which follows the build host).
    #[test]
    fn every_mapped_signal_is_named_by_the_reader() {
        for &(code, expected) in bugsee_evidence::signal::WINDOWS_EXCEPTION_SIGNALS {
            let n = exception_to_signal(code as i32);
            assert_eq!(n, expected, "code {code:#x}");
            assert_ne!(
                bugsee_evidence::signal::signal_name_for(n, false),
                "UNKNOWN",
                "code {code:#x}"
            );
        }
    }
}
