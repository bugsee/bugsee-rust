//
//  crash.rs
//  bugsee-desktop-sample
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Deliberate crash triggers. Every one of these ends the process (that is the
//! point), so the UI labels them as destructive and asks the user to arm them.
//!
//! The faults are real ones (a bad memory access, an illegal instruction) and not
//! `raise(sig)`: a signal the process sends itself is not what a genuine fault
//! looks like to the SDK's handler, notably on Apple platforms.

/// The inline-assembly faults (illegal instruction, breakpoint) are written for these
/// two architectures only.
const HAS_ASM_FAULTS: bool = cfg!(any(target_arch = "x86_64", target_arch = "aarch64"));
/// Only x86 raises a trap on integer division by zero (arm returns 0).
const HAS_DIVIDE_TRAP: bool = cfg!(target_arch = "x86_64");

/// One way to take the process down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashKind {
    /// Write through a null pointer: SIGSEGV on unix, an access violation on Windows.
    AccessViolation,
    /// Touch a mapped page past the end of its file: SIGBUS.
    #[cfg(unix)]
    BusError,
    /// Execute an illegal instruction: SIGILL.
    IllegalInstruction,
    /// Integer divide by zero: SIGFPE. Only x86 traps on it.
    DivideByZero,
    /// Execute a breakpoint instruction: SIGTRAP on unix, a breakpoint exception on
    /// Windows.
    Breakpoint,
    /// `abort()` from the C runtime: SIGABRT on unix, the CRT abort on Windows.
    Abort,
    /// Rust's `std::process::abort`.
    RustAbort,
    /// Unbounded recursion.
    StackOverflow,
    /// A C runtime invalid-parameter failure (`_close(-1)`).
    #[cfg(windows)]
    InvalidParameter,
    /// A pure virtual call.
    #[cfg(windows)]
    PureCall,
}

impl CrashKind {
    /// Every kind compiled for this target, in display order.
    pub const ALL: &'static [CrashKind] = &[
        CrashKind::AccessViolation,
        #[cfg(unix)]
        CrashKind::BusError,
        CrashKind::IllegalInstruction,
        CrashKind::DivideByZero,
        CrashKind::Breakpoint,
        CrashKind::Abort,
        CrashKind::RustAbort,
        CrashKind::StackOverflow,
        #[cfg(windows)]
        CrashKind::InvalidParameter,
        #[cfg(windows)]
        CrashKind::PureCall,
    ];

    /// A stable identifier, used in widget ids and console lines.
    pub fn id(self) -> &'static str {
        match self {
            CrashKind::AccessViolation => "access_violation",
            #[cfg(unix)]
            CrashKind::BusError => "bus_error",
            CrashKind::IllegalInstruction => "illegal_instruction",
            CrashKind::DivideByZero => "divide_by_zero",
            CrashKind::Breakpoint => "breakpoint",
            CrashKind::Abort => "abort",
            CrashKind::RustAbort => "rust_abort",
            CrashKind::StackOverflow => "stack_overflow",
            #[cfg(windows)]
            CrashKind::InvalidParameter => "invalid_parameter",
            #[cfg(windows)]
            CrashKind::PureCall => "pure_call",
        }
    }

    /// The button label: the user-facing name with the OS-level equivalent.
    pub fn label(self) -> &'static str {
        match self {
            #[cfg(unix)]
            CrashKind::AccessViolation => "SIGSEGV (null write)",
            #[cfg(windows)]
            CrashKind::AccessViolation => "Access violation (null write)",
            #[cfg(unix)]
            CrashKind::BusError => "SIGBUS (mapped file overrun)",
            #[cfg(unix)]
            CrashKind::IllegalInstruction => "SIGILL (illegal instruction)",
            #[cfg(windows)]
            CrashKind::IllegalInstruction => "Illegal instruction",
            #[cfg(unix)]
            CrashKind::DivideByZero => "SIGFPE (divide by zero)",
            #[cfg(windows)]
            CrashKind::DivideByZero => "Integer divide by zero",
            #[cfg(unix)]
            CrashKind::Breakpoint => "SIGTRAP (breakpoint)",
            #[cfg(windows)]
            CrashKind::Breakpoint => "Breakpoint (int3 / brk)",
            #[cfg(unix)]
            CrashKind::Abort => "SIGABRT (C abort)",
            #[cfg(windows)]
            CrashKind::Abort => "CRT abort()",
            #[cfg(unix)]
            CrashKind::RustAbort => "SIGABRT (Rust process::abort)",
            #[cfg(windows)]
            CrashKind::RustAbort => "Rust process::abort (fast-fail)",
            CrashKind::StackOverflow => "Stack overflow",
            #[cfg(windows)]
            CrashKind::InvalidParameter => "CRT invalid parameter",
            #[cfg(windows)]
            CrashKind::PureCall => "Pure virtual call",
        }
    }

    /// A caveat shown under the label, if the kind behaves differently on some
    /// CPUs or is not a fault any in-process handler can see.
    pub fn note(self) -> Option<&'static str> {
        match self {
            CrashKind::DivideByZero if !HAS_DIVIDE_TRAP => {
                Some("Only x86 traps on integer division by zero; here it does nothing.")
            }
            CrashKind::IllegalInstruction if !HAS_ASM_FAULTS => {
                Some("Not implemented for this CPU architecture.")
            }
            CrashKind::Breakpoint if !HAS_ASM_FAULTS => {
                Some("Not implemented for this CPU architecture.")
            }
            #[cfg(windows)]
            CrashKind::RustAbort => {
                Some("A fast-fail: no in-process handler sees it, so no native report.")
            }
            _ => None,
        }
    }

    /// Whether the fault really happens on this CPU. `false` kinds are still
    /// listed, but their button is disabled.
    pub fn is_effective(self) -> bool {
        match self {
            CrashKind::DivideByZero => HAS_DIVIDE_TRAP,
            CrashKind::IllegalInstruction => HAS_ASM_FAULTS,
            CrashKind::Breakpoint => HAS_ASM_FAULTS,
            _ => true,
        }
    }

    /// Cause the crash. Returns only if the process survived it (a host handler
    /// swallowed it, or the kind does not fault on this CPU).
    pub fn trigger(self) {
        match self {
            CrashKind::AccessViolation => fault_null(),
            #[cfg(unix)]
            CrashKind::BusError => fault_bus(),
            CrashKind::IllegalInstruction => fault_illegal_instruction(),
            CrashKind::DivideByZero => fault_divide_by_zero(),
            CrashKind::Breakpoint => fault_breakpoint(),
            CrashKind::Abort => c_abort(),
            CrashKind::RustAbort => std::process::abort(),
            CrashKind::StackOverflow => {
                recurse(0);
            }
            #[cfg(windows)]
            CrashKind::InvalidParameter => {
                // SAFETY: a deliberately invalid descriptor; the CRT's
                // invalid-parameter handler takes the process down.
                unsafe { _close(-1) };
            }
            #[cfg(windows)]
            CrashKind::PureCall => {
                // SAFETY: a deliberate pure virtual call.
                unsafe { _purecall() };
            }
        }
    }
}

/// How a panic should be raised by the panic triggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanicKind {
    /// Unwinds on the calling thread (the UI thread when clicked).
    CallingThread,
    /// Unwinds on a spawned worker thread; the app lives on.
    WorkerThread,
    /// Unwinds into a `bugsee::guard` boundary, which reports it as handled.
    Guarded,
    /// Unwinds into a plain `catch_unwind` that swallows it.
    Caught,
}

impl PanicKind {
    pub const ALL: &'static [PanicKind] = &[
        PanicKind::WorkerThread,
        PanicKind::Guarded,
        PanicKind::Caught,
        PanicKind::CallingThread,
    ];

    pub fn id(self) -> &'static str {
        match self {
            PanicKind::CallingThread => "panic_calling",
            PanicKind::WorkerThread => "panic_worker",
            PanicKind::Guarded => "panic_guarded",
            PanicKind::Caught => "panic_caught",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            PanicKind::CallingThread => "Panic on the UI thread",
            PanicKind::WorkerThread => "Panic on a worker thread",
            PanicKind::Guarded => "Panic inside bugsee::guard",
            PanicKind::Caught => "Panic caught by catch_unwind",
        }
    }

    pub fn note(self) -> &'static str {
        match self {
            PanicKind::CallingThread => {
                "Unwinds through the UI toolkit's callbacks, which end the process."
            }
            PanicKind::WorkerThread => "Reported, then the thread dies; the app keeps running.",
            PanicKind::Guarded => "Contained by the SDK's boundary guard and reported as handled.",
            PanicKind::Caught => {
                "Swallowed by plain catch_unwind. Reported only with \"report panics from hook\", and then as an unhandled panic."
            }
        }
    }

    /// Whether this kind ends the process.
    pub fn is_fatal(self) -> bool {
        matches!(self, PanicKind::CallingThread)
    }

    pub fn trigger(self) {
        const MESSAGE: &str = "deliberate panic from the Bugsee desktop sample";
        match self {
            PanicKind::CallingThread => panic!("{MESSAGE}"),
            PanicKind::WorkerThread => {
                let _ = std::thread::Builder::new()
                    .name("sample-panic-worker".into())
                    .spawn(|| panic!("{MESSAGE} (worker thread)"));
            }
            PanicKind::Guarded => {
                let _ = bugsee::guard(|| panic!("{MESSAGE} (guarded)"));
            }
            PanicKind::Caught => {
                let _ = std::panic::catch_unwind(|| panic!("{MESSAGE} (caught)"));
            }
        }
    }
}

#[inline(never)]
fn fault_null() {
    // SAFETY: deliberately faulting.
    unsafe { std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1) }
}

#[inline(never)]
fn fault_illegal_instruction() {
    // SAFETY: deliberately faulting.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        std::arch::asm!("ud2");
        #[cfg(target_arch = "aarch64")]
        std::arch::asm!("udf #0");
    }
}

#[inline(never)]
fn fault_divide_by_zero() {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: deliberately faulting.
    unsafe {
        std::arch::asm!(
            "xor edx, edx",
            "xor ecx, ecx",
            "mov eax, 1",
            "div ecx",
            out("eax") _, out("ecx") _, out("edx") _,
        );
    }
}

#[inline(never)]
fn fault_breakpoint() {
    // SAFETY: deliberately trapping.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        std::arch::asm!("int3");
        #[cfg(target_arch = "aarch64")]
        std::arch::asm!("brk #0");
    }
}

/// A real bus error: touch a mapped page that lies beyond the end of its backing
/// file.
#[cfg(unix)]
#[inline(never)]
fn fault_bus() {
    let path = std::env::temp_dir().join(format!("bugsee-sample-bus-{}", std::process::id()));
    let Ok(path_c) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) else {
        return;
    };
    // A leftover from an earlier run with the same pid would make the exclusive
    // create below fail.
    let _ = std::fs::remove_file(&path);
    // SAFETY: plain libc calls; the final write is the deliberate fault.
    unsafe {
        let fd = libc::open(
            path_c.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        );
        if fd < 0 {
            return;
        }
        // Unlinked now, so nothing is left behind even though the process is about
        // to die; the open descriptor keeps the (empty) file alive for the mapping.
        libc::unlink(path_c.as_ptr());
        let page = libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        );
        if page == libc::MAP_FAILED {
            return;
        }
        std::ptr::write_volatile(page as *mut u8, 1);
    }
}

fn c_abort() {
    unsafe extern "C" {
        fn abort() -> !;
    }
    // SAFETY: deliberately aborting.
    unsafe { abort() }
}

#[cfg(windows)]
unsafe extern "C" {
    fn _close(fd: i32) -> i32;
    fn _purecall() -> i32;
}

#[inline(never)]
#[allow(unconditional_recursion)]
fn recurse(n: u64) -> u64 {
    let pad = [n as u8; 256];
    std::hint::black_box(&pad);
    recurse(n + 1) + pad[0] as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn ids_and_labels_are_unique_and_non_empty() {
        let ids: HashSet<_> = CrashKind::ALL.iter().map(|k| k.id()).collect();
        let labels: HashSet<_> = CrashKind::ALL.iter().map(|k| k.label()).collect();
        assert_eq!(ids.len(), CrashKind::ALL.len());
        assert_eq!(labels.len(), CrashKind::ALL.len());
        assert!(CrashKind::ALL.iter().all(|k| !k.label().is_empty()));
    }

    #[cfg(unix)]
    #[test]
    fn unix_offers_every_supported_signal() {
        for (kind, text) in [
            (CrashKind::AccessViolation, "SIGSEGV"),
            (CrashKind::BusError, "SIGBUS"),
            (CrashKind::IllegalInstruction, "SIGILL"),
            (CrashKind::DivideByZero, "SIGFPE"),
            (CrashKind::Breakpoint, "SIGTRAP"),
            (CrashKind::Abort, "SIGABRT"),
        ] {
            assert!(CrashKind::ALL.contains(&kind));
            assert!(kind.label().contains(text), "{kind:?}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_offers_every_supported_exception() {
        for kind in [
            CrashKind::AccessViolation,
            CrashKind::StackOverflow,
            CrashKind::Breakpoint,
            CrashKind::Abort,
            CrashKind::InvalidParameter,
            CrashKind::PureCall,
        ] {
            assert!(CrashKind::ALL.contains(&kind));
        }
    }

    #[test]
    fn asm_faults_are_only_offered_where_they_are_implemented() {
        let supported = cfg!(any(target_arch = "x86_64", target_arch = "aarch64"));
        assert_eq!(CrashKind::IllegalInstruction.is_effective(), supported);
    }

    #[test]
    fn divide_by_zero_is_only_effective_on_x86() {
        assert_eq!(
            CrashKind::DivideByZero.is_effective(),
            cfg!(target_arch = "x86_64")
        );
        assert_eq!(
            CrashKind::DivideByZero.note().is_some(),
            !cfg!(target_arch = "x86_64")
        );
        assert!(CrashKind::AccessViolation.is_effective());
    }

    const CHILD_ENV: &str = "BUGSEE_SAMPLE_CRASH_KIND";

    /// Not a test of its own: the re-executed child below runs it to die on purpose.
    /// Without the environment variable it does nothing.
    #[test]
    fn crash_child() {
        let Ok(id) = std::env::var(CHILD_ENV) else {
            return;
        };
        let kind = CrashKind::ALL
            .iter()
            .find(|k| k.id() == id)
            .expect("known crash kind");
        kind.trigger();
        // Only reached if the kind did not take the process down.
        std::process::exit(0);
    }

    /// Run `kind` in a child copy of the test binary and return how it ended.
    fn crash_in_child(kind: CrashKind) -> std::process::ExitStatus {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "crash::tests::crash_child",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, kind.id())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("spawn child")
    }

    #[cfg(unix)]
    #[test]
    fn every_effective_kind_really_kills_the_process_with_its_signal() {
        use std::os::unix::process::ExitStatusExt;
        for kind in CrashKind::ALL.iter().copied().filter(|k| k.is_effective()) {
            let signal = crash_in_child(kind)
                .signal()
                .unwrap_or_else(|| panic!("{kind:?} did not end with a signal"));
            let expected: &[i32] = match kind {
                // A null write is reported as either, depending on the OS.
                CrashKind::AccessViolation => &[libc::SIGSEGV, libc::SIGBUS],
                CrashKind::BusError => &[libc::SIGBUS],
                CrashKind::IllegalInstruction => &[libc::SIGILL],
                CrashKind::DivideByZero => &[libc::SIGFPE],
                CrashKind::Breakpoint => &[libc::SIGTRAP],
                CrashKind::Abort | CrashKind::RustAbort => &[libc::SIGABRT],
                // Rust's own overflow handler aborts; others fault.
                CrashKind::StackOverflow => &[libc::SIGABRT, libc::SIGSEGV, libc::SIGBUS],
            };
            assert!(
                expected.contains(&signal),
                "{kind:?} ended with signal {signal}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn every_kind_really_kills_the_process() {
        for kind in CrashKind::ALL.iter().copied().filter(|k| k.is_effective()) {
            let status = crash_in_child(kind);
            assert!(!status.success(), "{kind:?} did not end the process");
        }
    }

    #[test]
    fn panic_kinds_say_which_ones_end_the_process() {
        let fatal: Vec<_> = PanicKind::ALL.iter().filter(|k| k.is_fatal()).collect();
        assert_eq!(fatal, [&PanicKind::CallingThread]);
    }

    #[test]
    fn contained_panics_do_not_end_the_test_process() {
        // Silence the default hook's stderr noise for the deliberate panics. The
        // SDK is not launched here, so the guard just contains the panic.
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        PanicKind::Caught.trigger();
        PanicKind::Guarded.trigger();
        std::panic::set_hook(previous);
    }
}
