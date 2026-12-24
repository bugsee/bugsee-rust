//! The signal vocabulary of the crash evidence.
//!
//! Two halves: [`windows_exception_signal`], the table that maps a Windows
//! exception code onto the POSIX signal number the wire contract uses (pure data
//! and arithmetic, no allocation, so a crash handler may call it), and
//! [`signal_name`] / [`signal_name_for`], the reader's naming of those numbers.

#![forbid(unsafe_code)]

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
/// uses.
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

/// The number `SIGSYS` has where `apple` selects the family: 12 on Apple/BSD, and
/// on Linux/Android the platform's own (31 on most, 12 on mips, which numbers its
/// signals the BSD way).
fn sigsys_number(apple: bool) -> i32 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if !apple {
        return libc::SIGSYS;
    }
    if apple {
        12
    } else {
        31
    }
}

/// [`signal_name`] with the numbering family explicit: `bsd` selects the
/// Apple/BSD numbering (`SIGBUS` is `10`), otherwise the Linux/Windows one
/// (`SIGBUS` is `7`).
pub fn signal_name_for(number: i32, bsd: bool) -> &'static str {
    match number {
        // `SIGQUIT` and `SIGPIPE` have one number everywhere; `SIGSYS` is 12 on
        // Apple/BSD (where 31 is `SIGUSR2`) and 31 on Linux (where 12 is `SIGUSR2`).
        3 => "SIGQUIT",
        4 => "SIGILL",
        5 => "SIGTRAP",
        6 => "SIGABRT",
        7 if !bsd => "SIGBUS",
        8 => "SIGFPE",
        10 if bsd => "SIGBUS",
        11 => "SIGSEGV",
        12 if bsd => "SIGSYS",
        13 => "SIGPIPE",
        31 if !bsd => "SIGSYS",
        _ => "UNKNOWN",
    }
}

/// The symbolic name of a Windows exception code (`EXCEPTION_*` / `STATUS_*`),
/// for every code [`windows_exception_signal`] maps.
///
/// A code outside the table has no name (`None`): the report says nothing rather
/// than guessing. No allocation, no locking.
pub fn windows_exception_name(code: u32) -> Option<&'static str> {
    Some(match code {
        0xC000_0005 => "EXCEPTION_ACCESS_VIOLATION",
        0xC000_00FD => "EXCEPTION_STACK_OVERFLOW",
        0xC000_001D => "EXCEPTION_ILLEGAL_INSTRUCTION",
        0xC000_0096 => "EXCEPTION_PRIV_INSTRUCTION",
        0x8000_0002 => "EXCEPTION_DATATYPE_MISALIGNMENT",
        0xC000_008C => "EXCEPTION_ARRAY_BOUNDS_EXCEEDED",
        0xC000_0094 => "EXCEPTION_INT_DIVIDE_BY_ZERO",
        0xC000_0095 => "EXCEPTION_INT_OVERFLOW",
        0xC000_008E => "EXCEPTION_FLT_DIVIDE_BY_ZERO",
        0x8000_0003 => "EXCEPTION_BREAKPOINT",
        0xC000_0374 => "STATUS_HEAP_CORRUPTION",
        0x4000_0015 => "STATUS_FATAL_APP_EXIT",
        0xC000_000D => "STATUS_INVALID_PARAMETER",
        0xC000_0025 => "EXCEPTION_NONCONTINUABLE_EXCEPTION",
        0xC000_0409 => "STATUS_STACK_BUFFER_OVERRUN",
        0xC000_0602 => "STATUS_FAIL_FAST_EXCEPTION",
        0xC000_0420 => "STATUS_ASSERTION_FAILURE",
        0xC000_0006 => "EXCEPTION_IN_PAGE_ERROR",
        0xC000_0090 => "EXCEPTION_FLT_INVALID_OPERATION",
        0xC000_0091 => "EXCEPTION_FLT_OVERFLOW",
        0xC000_0093 => "EXCEPTION_FLT_UNDERFLOW",
        0xC000_008F => "EXCEPTION_FLT_INEXACT_RESULT",
        0xC000_0092 => "EXCEPTION_FLT_STACK_CHECK",
        0xC000_02B4 => "STATUS_FLOAT_MULTIPLE_FAULTS",
        0xC000_02B5 => "STATUS_FLOAT_MULTIPLE_TRAPS",
        0xC000_008D => "EXCEPTION_FLT_DENORMAL_OPERAND",
        _ => return None,
    })
}

/// The symbolic `si_code` of a fault signal (`SEGV_MAPERR`, `BUS_ADRALN`,
/// `ILL_ILLOPC`, ...), in the build host's numbering. See
/// [`signal_code_name_for`].
pub fn signal_code_name(number: i32, code: i32) -> Option<&'static str> {
    signal_code_name_for(number, code, cfg!(target_vendor = "apple"))
}

/// The symbolic `si_code` for `number` (the real signal number of the host that
/// raised it: Linux/Android numbering when `apple` is `false`, Darwin's when
/// `true`, where `SIGBUS` is `10`).
///
/// The codes of `SIGSEGV` and `SIGBUS` agree between the families; the `SIGILL`
/// and `SIGFPE` codes do not, which is why the family is explicit. `None` for a
/// code with no symbolic name. The "sent by" codes (`SI_USER`, `SI_TKILL`, ...)
/// are named for every signal.
pub fn signal_code_name_for(number: i32, code: i32, apple: bool) -> Option<&'static str> {
    // The sender codes first: they do not depend on the signal.
    if apple {
        match code {
            // Darwin has these codes but does not use them for `kill`, `raise` or
            // `pthread_kill`: those arrive with code 0 (`SIGABRT`, `SIGTRAP`, `SIGFPE`) or
            // a fault-like code (`SIGSEGV`, `SIGBUS`, `SIGILL`), and `abort()` and a
            // hardware trap with code 0 too. So on Apple `si_code` never says who sent a
            // signal: arm64 can prove it from the exception state instead (the marker's
            // `sent=`, see [`FaultFacts::sent`]), x86_64 cannot tell at all.
            0x1_0001 => return Some("SI_USER"),
            0x1_0002 => return Some("SI_QUEUE"),
            0x1_0003 => return Some("SI_TIMER"),
            0x1_0004 => return Some("SI_ASYNCIO"),
            0x1_0005 => return Some("SI_MESGQ"),
            _ => {}
        }
    } else {
        match code {
            0 => return Some("SI_USER"),
            -1 => return Some("SI_QUEUE"),
            -2 => return Some("SI_TIMER"),
            -3 => return Some("SI_MESGQ"),
            -4 => return Some("SI_ASYNCIO"),
            -5 => return Some("SI_SIGIO"),
            -6 => return Some("SI_TKILL"),
            0x80 => return Some("SI_KERNEL"),
            _ => {}
        }
    }
    let bus = if apple { 10 } else { 7 };
    if number == bus {
        return match code {
            1 => Some("BUS_ADRALN"),
            2 => Some("BUS_ADRERR"),
            3 => Some("BUS_OBJERR"),
            4 if !apple => Some("BUS_MCEERR_AR"),
            5 if !apple => Some("BUS_MCEERR_AO"),
            _ => None,
        };
    }
    match number {
        11 => match code {
            1 => Some("SEGV_MAPERR"),
            2 => Some("SEGV_ACCERR"),
            3 if !apple => Some("SEGV_BNDERR"),
            4 if !apple => Some("SEGV_PKUERR"),
            8 if !apple => Some("SEGV_MTEAERR"),
            9 if !apple => Some("SEGV_MTESERR"),
            _ => None,
        },
        4 if apple => match code {
            1 => Some("ILL_ILLOPC"),
            2 => Some("ILL_ILLTRP"),
            3 => Some("ILL_PRVOPC"),
            4 => Some("ILL_ILLOPN"),
            5 => Some("ILL_ILLADR"),
            6 => Some("ILL_PRVREG"),
            7 => Some("ILL_COPROC"),
            8 => Some("ILL_BADSTK"),
            _ => None,
        },
        4 => match code {
            1 => Some("ILL_ILLOPC"),
            2 => Some("ILL_ILLOPN"),
            3 => Some("ILL_ILLADR"),
            4 => Some("ILL_ILLTRP"),
            5 => Some("ILL_PRVOPC"),
            6 => Some("ILL_PRVREG"),
            7 => Some("ILL_COPROC"),
            8 => Some("ILL_BADSTK"),
            _ => None,
        },
        8 if apple => match code {
            1 => Some("FPE_FLTDIV"),
            2 => Some("FPE_FLTOVF"),
            3 => Some("FPE_FLTUND"),
            4 => Some("FPE_FLTRES"),
            5 => Some("FPE_FLTINV"),
            6 => Some("FPE_FLTSUB"),
            7 => Some("FPE_INTDIV"),
            8 => Some("FPE_INTOVF"),
            _ => None,
        },
        8 => match code {
            1 => Some("FPE_INTDIV"),
            2 => Some("FPE_INTOVF"),
            3 => Some("FPE_FLTDIV"),
            4 => Some("FPE_FLTOVF"),
            5 => Some("FPE_FLTUND"),
            6 => Some("FPE_FLTRES"),
            7 => Some("FPE_FLTINV"),
            8 => Some("FPE_FLTSUB"),
            _ => None,
        },
        // `SIGSYS` (12 on Apple/BSD, 31 on Linux/Android, where 12 is `SIGUSR2`).
        n if n == sigsys_number(apple) => match code {
            1 if !apple => Some("SYS_SECCOMP"),
            2 if !apple => Some("SYS_USER_DISPATCH"),
            _ => None,
        },
        5 => match code {
            1 => Some("TRAP_BRKPT"),
            2 => Some("TRAP_TRACE"),
            3 if !apple => Some("TRAP_BRANCH"),
            4 if !apple => Some("TRAP_HWBKPT"),
            _ => None,
        },
        _ => None,
    }
}

/// What the recovered fault looked like, for [`crash_cause`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FaultFacts {
    /// The recorded signal number (the Linux numbering on Windows).
    pub number: i32,
    /// `si_code`; `0` on Windows.
    pub code: i32,
    /// The real signal number when the marker recorded it as another one (Apple
    /// reports some faults as `SIGBUS` and the marker says `SIGSEGV`); `0` when
    /// it is `number`.
    pub native_signal: i32,
    /// The fault address (the address accessed, not the instruction).
    pub addr: usize,
    /// The record names no fault address (`addr` is then only a placeholder): a
    /// Windows access violation or page-in error raised with too few
    /// parameters.
    pub addr_unknown: bool,
    /// The stack pointer at the fault; `0` when unknown.
    pub sp: usize,
    /// The Windows exception code; `0` for a signal.
    pub exception: u32,
    /// The instruction pointer at the fault; `0` when unknown.
    pub pc: usize,
    /// The handler proved the signal was taken on the way out of a system call, so
    /// no fault raised it: the marker's `sent=`. For the fault signals that means
    /// sent (`kill`, `raise`, `abort()`); a signal the kernel itself delivers from
    /// a system call (`SIGPIPE`, `SIGSYS`) carries the same proof and says nothing
    /// about a sender. Only Apple arm64 writes it (from the exception state);
    /// Linux and Android read the sender from `si_code`, and Apple x86_64 cannot
    /// know it. `false` means "not proven", not "a fault".
    pub sent: bool,
}

/// Nothing below this address is ever mapped by default (Linux's
/// `mmap_min_addr`, the Windows reserved range), so a fault there is a null
/// pointer with a field offset.
const NULL_PAGE_END: usize = 0x1_0000;
/// How far below the stack pointer a faulting access still reads as a stack
/// overflow (a large frame is probed a page at a time), and how far above.
const STACK_BELOW: usize = 64 * 1024;
const STACK_ABOVE: usize = 4 * 1024;

/// A short human cause for a recovered fault, or `None` when nothing honest can
/// be said ("null pointer dereference", "stack overflow", "illegal
/// instruction").
///
/// Computed at recovery from what the marker recorded, so the crash handler pays
/// nothing for it. A signal that was merely sent says nothing about a fault.
pub fn crash_cause(f: &FaultFacts) -> Option<&'static str> {
    if f.exception != 0 {
        return windows_cause(f);
    }
    let apple = cfg!(target_vendor = "apple");
    let number = if f.native_signal != 0 {
        f.native_signal
    } else {
        f.number
    };
    let code = f.code;
    let sent = if apple {
        // Darwin gives a trap (`brk`), `abort()` and an external `kill` the code 0, and
        // a sent `SIGSEGV`, `SIGBUS` or `SIGILL` a fault-like code, so the code says
        // nothing about who sent it: only an `SI_*` value would (none seen in practice)
        // or the handler's own proof (`f.sent`, arm64 only).
        code >= 0x1_0001 || f.sent
    } else {
        // x86 raises `int3`, a bad opcode or a divide as `SI_KERNEL` too: for the
        // fault signals that is the kernel faulting, not a process sending.
        code <= 0 || (code == 0x80 && !matches!(number, 4 | 5 | 8))
    };
    let bus = if apple { 10 } else { 7 };
    if apple && f.sent {
        // The handler saw the signal leave a system call, so it was sent. Which call
        // sent it is not known: only `SIGABRT` is also what `abort()` raises. Never a
        // fault description, whatever the code looks like. The signals the kernel
        // itself delivers on the way out of a system call (`SIGPIPE`, `SIGSYS`, and
        // `SIGQUIT` whoever sends it) carry the same proof but say nothing about a
        // sender, so they fall through to their own causes below.
        let sent_by_syscall = match number {
            6 => Some("SIGABRT sent by syscall (abort, raise or kill)"),
            11 => Some("SIGSEGV sent by syscall (raise or kill)"),
            10 => Some("SIGBUS sent by syscall (raise or kill)"),
            4 => Some("SIGILL sent by syscall (raise or kill)"),
            8 => Some("SIGFPE sent by syscall (raise or kill)"),
            5 => Some("SIGTRAP sent by syscall (raise or kill)"),
            _ => None,
        };
        if sent_by_syscall.is_some() {
            return sent_by_syscall;
        }
    }
    if number == 6 {
        // Only the deliveries that are an abort say so: `abort()` and `raise` signal
        // their own thread (`SI_TKILL` on Linux; bionic's own `abort()` raises through
        // `rt_tgsigqueueinfo`, so on Android `SI_QUEUE` is how an abort looks).
        // `kill` from another process is `SI_USER` on Linux. Darwin gives `abort()`,
        // `raise` and an external `kill` the same code 0, so there an unproven
        // `SIGABRT` is named by what it could be, not by one of them (arm64 usually
        // proves it was sent: handled above). A timer, a queue or a message queue that
        // selected `SIGABRT` ran none of them: no cause.
        let aborted = !apple && (code == -6 || (code == -1 && cfg!(target_os = "android")));
        let by_kill = if apple { code == 0x1_0001 } else { code == 0 };
        return if apple && code == 0 {
            Some("SIGABRT (abort, raise or kill)")
        } else if aborted {
            Some("abort() or raise(SIGABRT) called")
        } else if by_kill {
            Some("SIGABRT sent to the process")
        } else {
            None
        };
    }
    // x86 raises a general-protection fault (a non-canonical pointer) as `SIGSEGV`
    // with `SI_KERNEL` and no address: a real fault, not a sent signal.
    if !apple && code == 0x80 && (number == 11 || number == bus) {
        return Some("invalid memory access");
    }
    // `SIGQUIT` means the same whoever sent it. `SIGPIPE` is a closed pipe unless its
    // code says the process sent it: the kernel itself delivers it for a write to a
    // closed pipe or socket (as `SI_USER` on Linux), so only a code that says
    // "sent" tells otherwise.
    if number == 13 {
        // A write to a closed pipe is delivered by the kernel, which Linux and
        // Darwin both give code 0. A signal that says it was sent (`raise` is
        // `SI_TKILL` on Linux, an `SI_QUEUE`, or a Darwin `kill`'s `SI_USER`) was
        // not that. A plain `kill` on Linux is `SI_USER` (0) as well: only the
        // sender's pid could tell it apart, so it reads as the pipe.
        let by_sender = if apple { code >= 0x1_0001 } else { code < 0 };
        return Some(if by_sender {
            "SIGPIPE sent to the process"
        } else {
            "write to a closed pipe or socket"
        });
    }
    if number == 3 {
        return Some("quit signal received");
    }
    let sys = sigsys_number(apple);
    if number == sys {
        // A `seccomp` filter's trap says so by its code. Elsewhere a `SIGSYS` that
        // was not sent is a system call the kernel rejected (Darwin gives a missing
        // one code 0, the same as `raise`, so a sent one cannot be told apart there).
        return match (apple, code) {
            (false, 1) => Some("system call blocked by a seccomp filter"),
            (false, 2) => Some("system call intercepted by user dispatch"),
            (false, _) if sent => None,
            (true, c) if c >= 0x1_0001 => None,
            _ => Some("bad system call"),
        };
    }
    if sent {
        return None;
    }
    // An asynchronous tag-check failure (arm64 MTE) carries no fault address.
    if !apple && number == 11 && (code == 8 || code == 9) {
        return Some("memory tag check failure");
    }
    // Darwin gives every `SIGBUS` the code `BUS_ADRALN` whatever went wrong (a
    // stack overflow, a write to read-only memory, a read past the end of a mapped
    // file), so there the code says nothing.
    let bus_code = if apple { 0 } else { code };
    if number == 11 || number == bus {
        // Checked before the code: Apple reports a stack overflow as a bus error
        // whose code reads as a misaligned access.
        // A jump to a non-executable stack buffer faults at the stack too, but the
        // address is the instruction itself.
        if f.sp >= NULL_PAGE_END
            && !(f.pc != 0 && f.addr == f.pc)
            && !(number == bus && bus_code == 1)
            && f.addr.saturating_add(STACK_BELOW) >= f.sp
            && f.addr <= f.sp.saturating_add(STACK_ABOVE)
        {
            return Some("stack overflow");
        }
        // A misaligned access is its own cause wherever it points.
        if f.addr < NULL_PAGE_END && !(number == bus && bus_code == 1) {
            return Some("null pointer dereference");
        }
    }
    if number == 11 {
        return Some(match code {
            1 => "access to unmapped memory",
            2 => "memory protection violation",
            _ => "invalid memory access",
        });
    }
    if number == bus {
        return Some(match bus_code {
            1 => "misaligned memory access",
            2 => "access to a non-existent address",
            4 | 5 => "hardware memory error",
            _ => "invalid memory access",
        });
    }
    match number {
        4 => {
            let privileged = matches!(signal_code_name_for(4, code, apple), Some("ILL_PRVOPC"));
            Some(if privileged {
                "privileged instruction"
            } else {
                "illegal instruction"
            })
        }
        8 => Some(match signal_code_name_for(8, code, apple) {
            Some("FPE_INTDIV") => "integer divide by zero",
            Some("FPE_INTOVF") => "integer overflow",
            Some("FPE_FLTDIV") => "floating-point divide by zero",
            _ => "floating-point exception",
        }),
        5 => Some("breakpoint or trap instruction"),
        _ => None,
    }
}

fn windows_cause(f: &FaultFacts) -> Option<&'static str> {
    Some(match f.exception {
        // Without an address the cause is the generic one, not a null pointer.
        0xC000_0005 => {
            if !f.addr_unknown && f.addr < NULL_PAGE_END {
                "null pointer dereference"
            } else {
                "invalid memory access"
            }
        }
        0xC000_00FD => "stack overflow",
        0xC000_0374 => "heap corruption",
        0xC000_001D => "illegal instruction",
        0xC000_0096 => "privileged instruction",
        0x8000_0002 => "misaligned memory access",
        0xC000_008C => "array bounds exceeded",
        0xC000_0094 => "integer divide by zero",
        0xC000_0095 => "integer overflow",
        0xC000_008E => "floating-point divide by zero",
        0xC000_0090 | 0xC000_0091 | 0xC000_0093 | 0xC000_008F | 0xC000_0092 | 0xC000_02B4
        | 0xC000_02B5 | 0xC000_008D => "floating-point exception",
        0x8000_0003 => "breakpoint",
        0x4000_0015 => "abort() called",
        0xC000_000D => "invalid parameter passed to a CRT function",
        // The CRT's pure-virtual-call hook reports through this code.
        0xC000_0025 => "noncontinuable exception",
        0xC000_0409 | 0xC000_0602 => "fast-fail termination",
        0xC000_0420 => "assertion failure",
        0xC000_0006 => "failed read of a mapped file",
        _ => return None,
    })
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

    #[test]
    fn every_mapped_exception_is_named() {
        for &(code, _) in WINDOWS_EXCEPTION_SIGNALS {
            assert!(windows_exception_name(code).is_some(), "code {code:#x}");
            assert!(
                crash_cause(&FaultFacts {
                    exception: code,
                    addr: 0x10_0000,
                    ..FaultFacts::default()
                })
                .is_some(),
                "code {code:#x}"
            );
        }
        assert_eq!(windows_exception_name(0xDEAD_BEEF), None);
    }

    #[test]
    fn linux_code_names() {
        assert_eq!(signal_code_name_for(11, 1, false), Some("SEGV_MAPERR"));
        assert_eq!(signal_code_name_for(11, 2, false), Some("SEGV_ACCERR"));
        assert_eq!(signal_code_name_for(7, 2, false), Some("BUS_ADRERR"));
        assert_eq!(signal_code_name_for(7, 1, false), Some("BUS_ADRALN"));
        assert_eq!(signal_code_name_for(4, 1, false), Some("ILL_ILLOPC"));
        assert_eq!(signal_code_name_for(4, 2, false), Some("ILL_ILLOPN"));
        assert_eq!(signal_code_name_for(8, 1, false), Some("FPE_INTDIV"));
        assert_eq!(signal_code_name_for(6, -6, false), Some("SI_TKILL"));
        assert_eq!(signal_code_name_for(6, 0, false), Some("SI_USER"));
        // No code at all is not a sender on Darwin.
        assert_eq!(signal_code_name_for(6, 0, true), None);
        assert_eq!(signal_code_name_for(6, 0x1_0001, true), Some("SI_USER"));
        assert_eq!(signal_code_name_for(11, 99, false), None);
    }

    #[test]
    fn apple_code_names_use_the_darwin_numbering() {
        // Darwin numbers these differently from Linux.
        assert_eq!(signal_code_name_for(4, 2, true), Some("ILL_ILLTRP"));
        assert_eq!(signal_code_name_for(8, 7, true), Some("FPE_INTDIV"));
        assert_eq!(signal_code_name_for(10, 2, true), Some("BUS_ADRERR"));
        assert_eq!(signal_code_name_for(11, 2, true), Some("SEGV_ACCERR"));
        // 7 is not SIGBUS on Apple.
        assert_eq!(signal_code_name_for(7, 2, true), None);
    }

    #[test]
    fn causes() {
        let f = |number, code, addr, sp| FaultFacts {
            number,
            code,
            addr,
            sp,
            ..FaultFacts::default()
        };
        let cause = crash_cause;
        assert_eq!(cause(&f(11, 1, 0, 0)), Some("null pointer dereference"));
        assert_eq!(cause(&f(11, 1, 0x40, 0)), Some("null pointer dereference"));
        assert_eq!(
            cause(&f(11, 1, 0x7ffe_0000_0000, 0x7ffe_0000_0010)),
            Some("stack overflow")
        );
        // An address far from the stack pointer is an ordinary bad pointer.
        assert_eq!(
            cause(&f(11, 1, 0xdead_0000, 0x7ffe_0000_0010)),
            Some("access to unmapped memory")
        );
        assert_eq!(
            cause(&f(11, 2, 0xdead_0000, 0)),
            Some("memory protection violation")
        );
        assert_eq!(cause(&f(4, 1, 0x1000, 0)), Some("illegal instruction"));
        assert_eq!(
            cause(&f(
                6,
                if cfg!(target_vendor = "apple") { 0 } else { -6 },
                0,
                0
            )),
            Some(if cfg!(target_vendor = "apple") {
                "SIGABRT (abort, raise or kill)"
            } else {
                "abort() or raise(SIGABRT) called"
            })
        );
        // A sent SEGV says nothing about a fault (Darwin never delivers one with
        // code 0).
        if !cfg!(target_vendor = "apple") {
            assert_eq!(cause(&f(11, 0, 0, 0)), None);
        }
        assert_eq!(cause(&f(0, 0, 0, 0)), None);
    }

    /// The cause of an Apple signal the handler proved was sent (`sent=1`).
    fn sent_cause(number: i32, code: i32) -> Option<&'static str> {
        crash_cause(&FaultFacts {
            number,
            code,
            sent: true,
            ..FaultFacts::default()
        })
    }

    #[test]
    fn an_apple_signal_proven_sent_says_so_for_each_signal() {
        if !cfg!(target_vendor = "apple") {
            return;
        }
        // Only `SIGABRT` is also what `abort()` raises, so only it names `abort`.
        assert_eq!(
            sent_cause(6, 0),
            Some("SIGABRT sent by syscall (abort, raise or kill)")
        );
        assert_eq!(
            sent_cause(11, 2),
            Some("SIGSEGV sent by syscall (raise or kill)")
        );
        // Darwin's own `SIGBUS` is 10, which the marker may record as `SIGSEGV`.
        assert_eq!(
            sent_cause(10, 1),
            Some("SIGBUS sent by syscall (raise or kill)")
        );
        assert_eq!(
            crash_cause(&FaultFacts {
                number: 11,
                native_signal: 10,
                code: 1,
                sent: true,
                ..FaultFacts::default()
            }),
            Some("SIGBUS sent by syscall (raise or kill)")
        );
        assert_eq!(
            sent_cause(4, 0),
            Some("SIGILL sent by syscall (raise or kill)")
        );
        assert_eq!(
            sent_cause(8, 0),
            Some("SIGFPE sent by syscall (raise or kill)")
        );
        assert_eq!(
            sent_cause(5, 0),
            Some("SIGTRAP sent by syscall (raise or kill)")
        );
        // A signal the SDK has no wording for says nothing rather than guess.
        assert_eq!(sent_cause(15, 0), None);
    }

    #[test]
    fn the_kernels_own_signals_keep_their_cause_when_proven_to_leave_a_syscall() {
        // The kernel delivers these on the way out of a system call too, so the
        // proof holds for a real closed pipe, a real quit and a real bad syscall.
        for (number, want) in [
            (13, "write to a closed pipe or socket"),
            (3, "quit signal received"),
            (12, "bad system call"),
        ] {
            let with = |sent| FaultFacts {
                number,
                code: 0,
                sent,
                ..FaultFacts::default()
            };
            if cfg!(target_vendor = "apple") {
                assert_eq!(crash_cause(&with(true)), Some(want), "signal {number}");
                assert_eq!(crash_cause(&with(false)), Some(want), "signal {number}");
            }
        }
    }

    #[test]
    fn an_apple_fault_is_described_as_a_fault_and_never_hedged() {
        if !cfg!(target_vendor = "apple") {
            return;
        }
        let fault = |number, code, addr| FaultFacts {
            number,
            code,
            addr,
            ..FaultFacts::default()
        };
        for cause in [
            crash_cause(&fault(11, 1, 0xdead_0000)),
            crash_cause(&fault(11, 2, 0)),
            crash_cause(&fault(4, 2, 0x1000)),
            crash_cause(&fault(8, 7, 0)),
        ] {
            let cause = cause.expect("a fault has a cause");
            assert!(
                !cause.contains("abort, raise or kill") && !cause.contains("sent"),
                "{cause}"
            );
        }
        assert_eq!(
            crash_cause(&fault(11, 1, 0xdead_0000)),
            Some("access to unmapped memory")
        );
        assert_eq!(
            crash_cause(&fault(11, 2, 0x10)),
            Some("null pointer dereference")
        );
    }

    #[test]
    fn an_unproven_apple_sigabrt_is_named_by_what_it_could_be() {
        if !cfg!(target_vendor = "apple") {
            return;
        }
        // Apple x86_64, or an arm64 whose exception state proves nothing: `abort()`,
        // `raise` and an external `kill` all arrive with code 0. Never "Abort trap: 6"
        // or a bare "#0".
        let cause = sent_cause_unproven(6, 0).unwrap();
        assert_eq!(cause, "SIGABRT (abort, raise or kill)");
        assert!(!cause.contains("Abort trap") && !cause.contains('#'));
    }

    fn sent_cause_unproven(number: i32, code: i32) -> Option<&'static str> {
        crash_cause(&FaultFacts {
            number,
            code,
            ..FaultFacts::default()
        })
    }

    #[test]
    fn the_optional_signals_are_named_in_both_numbering_families() {
        // The number the host calls SIGSYS where it is not Apple, and one that is not.
        let sys = expected_linux_sigsys();
        let not_sys = if sys == 31 { 12 } else { 31 };
        for bsd in [false, true] {
            assert_eq!(signal_name_for(3, bsd), "SIGQUIT");
            assert_eq!(signal_name_for(13, bsd), "SIGPIPE");
        }
        // 12 and 31 swap meaning between the families: never confuse them.
        assert_eq!(signal_name_for(31, false), "SIGSYS"); // the name table is by family
        assert_eq!(signal_name_for(12, true), "SIGSYS");
        assert_eq!(signal_name_for(12, false), "UNKNOWN");
        assert_eq!(signal_name_for(31, true), "UNKNOWN");
        assert_eq!(signal_code_name_for(sys, 1, false), Some("SYS_SECCOMP"));
        assert_eq!(
            signal_code_name_for(sys, 2, false),
            Some("SYS_USER_DISPATCH")
        );
        assert_eq!(signal_code_name_for(sys, 0, false), Some("SI_USER"));
        assert_eq!(signal_code_name_for(12, 0, true), None);
        assert_eq!(signal_code_name_for(not_sys, 1, false), None);
    }

    /// What the platform calls `SIGSYS` where it is not Apple: the OS's own number on
    /// Linux and Android (12 on mips), 31 elsewhere.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn expected_linux_sigsys() -> i32 {
        libc::SIGSYS
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn expected_linux_sigsys() -> i32 {
        31
    }

    #[test]
    fn optional_signal_causes() {
        let sys = expected_linux_sigsys();
        let f = |number, code| FaultFacts {
            number,
            code,
            ..FaultFacts::default()
        };
        // The kernel delivers SIGPIPE as `SI_USER` on Linux: still a broken pipe.
        assert_eq!(
            crash_cause(&f(13, 0)),
            Some("write to a closed pipe or socket")
        );
        // One the process sent itself (`raise`, a queued one, a Darwin `kill`) is
        // described as sent, never as a failed write.
        let sent = if cfg!(target_vendor = "apple") {
            0x1_0001
        } else {
            -6
        };
        assert_eq!(
            crash_cause(&f(13, sent)),
            Some("SIGPIPE sent to the process")
        );
        if !cfg!(target_vendor = "apple") {
            assert_eq!(crash_cause(&f(13, -1)), Some("SIGPIPE sent to the process"));
        }
        assert_eq!(crash_cause(&f(3, 0)), Some("quit signal received"));
        if cfg!(target_vendor = "apple") {
            assert_eq!(sigsys_number(true), 12);
        } else {
            assert_eq!(sigsys_number(false), expected_linux_sigsys());
        }
        if cfg!(target_vendor = "apple") {
            assert_eq!(crash_cause(&f(12, 0)), Some("bad system call"));
            assert_eq!(crash_cause(&f(12, 0x1_0001)), None);
        } else {
            assert_eq!(
                crash_cause(&f(sys, 1)),
                Some("system call blocked by a seccomp filter")
            );
            assert_eq!(
                crash_cause(&f(sys, 2)),
                Some("system call intercepted by user dispatch")
            );
            // Sent with `kill` or `tkill`: nothing to say about a syscall.
            assert_eq!(crash_cause(&f(sys, 0)), None);
            assert_eq!(crash_cause(&f(sys, -6)), None);
        }
    }

    #[test]
    fn a_stack_overflow_is_recognised_before_the_code() {
        // Apple reports it as a bus error whose code reads as a misaligned access.
        let overflow = FaultFacts {
            number: 11,
            code: 1,
            native_signal: 10,
            addr: 0x1_6cfa_7f08,
            addr_unknown: false,
            sp: 0x1_6cfa_7ef0,
            exception: 0,
            pc: 0,
            sent: false,
        };
        if cfg!(target_vendor = "apple") {
            assert_eq!(crash_cause(&overflow), Some("stack overflow"));
        }
        // A misaligned access near null is still a misaligned access, on Linux; on
        // Darwin the bus code says nothing, so it is a null access.
        let bus = if cfg!(target_vendor = "apple") { 10 } else { 7 };
        let misaligned = FaultFacts {
            number: bus,
            code: 1,
            addr: 0x1001,
            ..FaultFacts::default()
        };
        assert_eq!(
            crash_cause(&misaligned),
            Some(if cfg!(target_vendor = "apple") {
                "null pointer dereference"
            } else {
                "misaligned memory access"
            })
        );
        // A bus error elsewhere: Linux names it from the code, Darwin cannot.
        let elsewhere = FaultFacts {
            addr: 0xdead_0000,
            ..misaligned
        };
        assert_eq!(
            crash_cause(&elsewhere),
            Some(if cfg!(target_vendor = "apple") {
                "invalid memory access"
            } else {
                "misaligned memory access"
            })
        );
        // A zeroed or tiny stack pointer is not a stack to overflow.
        let null = FaultFacts {
            number: 11,
            code: 1,
            addr: 0,
            sp: 0x10,
            ..FaultFacts::default()
        };
        assert_eq!(crash_cause(&null), Some("null pointer dereference"));
    }

    #[test]
    fn a_windows_access_violation_without_an_address_is_not_a_null_dereference() {
        let av = FaultFacts {
            exception: 0xC000_0005,
            ..FaultFacts::default()
        };
        assert_eq!(crash_cause(&av), Some("null pointer dereference"));
        let unknown = FaultFacts {
            addr_unknown: true,
            ..av
        };
        assert_eq!(crash_cause(&unknown), Some("invalid memory access"));
        // A page-in error names the same cause with or without an address.
        let page = FaultFacts {
            exception: 0xC000_0006,
            ..unknown
        };
        assert_eq!(crash_cause(&page), Some("failed read of a mapped file"));
    }

    #[test]
    fn a_general_protection_fault_is_not_a_null_dereference() {
        if cfg!(target_vendor = "apple") {
            return;
        }
        let gp = FaultFacts {
            number: 11,
            code: 0x80,
            addr: 0,
            sp: 0x7ffe_0000_0000,
            ..FaultFacts::default()
        };
        assert_eq!(crash_cause(&gp), Some("invalid memory access"));
        assert_eq!(signal_code_name_for(11, 0x80, false), Some("SI_KERNEL"));
    }

    #[test]
    fn queued_abort_mte_and_instruction_fetch_are_not_misnamed() {
        if cfg!(target_vendor = "apple") {
            return;
        }
        let queued = FaultFacts {
            number: 6,
            code: -1,
            ..FaultFacts::default()
        };
        if cfg!(target_os = "android") {
            assert_eq!(
                crash_cause(&queued),
                Some("abort() or raise(SIGABRT) called")
            );
        } else {
            assert_eq!(crash_cause(&queued), None);
        }
        let mte = FaultFacts {
            number: 11,
            code: 8,
            sp: 0x7ffe_0000_0000,
            ..FaultFacts::default()
        };
        assert_eq!(crash_cause(&mte), Some("memory tag check failure"));
        // Jumping into a non-executable stack buffer: the address is the pc.
        let fetch = FaultFacts {
            number: 11,
            code: 2,
            addr: 0x7ffe_0000_1008,
            sp: 0x7ffe_0000_1000,
            pc: 0x7ffe_0000_1008,
            ..FaultFacts::default()
        };
        assert_eq!(crash_cause(&fetch), Some("memory protection violation"));
        let overflow = FaultFacts {
            pc: 0x4000,
            ..fetch
        };
        assert_eq!(crash_cause(&overflow), Some("stack overflow"));
    }

    #[test]
    fn a_codeless_apple_trap_is_a_fault() {
        if !cfg!(target_vendor = "apple") {
            return;
        }
        let trap = FaultFacts {
            number: 5,
            code: 0,
            ..FaultFacts::default()
        };
        assert_eq!(crash_cause(&trap), Some("breakpoint or trap instruction"));
    }

    #[test]
    fn a_kernel_raised_trap_is_a_fault() {
        if cfg!(target_vendor = "apple") {
            return;
        }
        for (number, cause) in [
            (5, "breakpoint or trap instruction"),
            (4, "illegal instruction"),
            (8, "floating-point exception"),
        ] {
            let f = FaultFacts {
                number,
                code: 0x80,
                ..FaultFacts::default()
            };
            assert_eq!(crash_cause(&f), Some(cause), "signal {number}");
        }
        // A signal sent by a process is still not a fault.
        let sent = FaultFacts {
            number: 5,
            code: 0,
            ..FaultFacts::default()
        };
        assert_eq!(crash_cause(&sent), None);
    }

    #[test]
    fn a_timer_abort_and_a_stack_misalignment_are_not_misnamed() {
        if cfg!(target_vendor = "apple") {
            return;
        }
        let timer = FaultFacts {
            number: 6,
            code: -2,
            ..FaultFacts::default()
        };
        assert_eq!(crash_cause(&timer), None);
        let misaligned = FaultFacts {
            number: 7,
            code: 1,
            addr: 0x7ffe_0000_1001,
            sp: 0x7ffe_0000_1000,
            pc: 0x4000,
            ..FaultFacts::default()
        };
        assert_eq!(crash_cause(&misaligned), Some("misaligned memory access"));
    }

    #[test]
    fn windows_causes() {
        let f = |exception, addr| FaultFacts {
            number: 11,
            exception,
            addr,
            ..FaultFacts::default()
        };
        assert_eq!(
            crash_cause(&f(0xC000_0005, 0)),
            Some("null pointer dereference")
        );
        assert_eq!(
            crash_cause(&f(0xC000_0005, 0x1234_0000)),
            Some("invalid memory access")
        );
        assert_eq!(crash_cause(&f(0xC000_00FD, 0)), Some("stack overflow"));
        assert_eq!(crash_cause(&f(0xDEAD_BEEF, 0)), None);
    }
}
