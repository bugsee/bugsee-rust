//
//  crash_signals.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The crash-kind set (`CrashSignals`): which fatal kinds the in-process backend
//! intercepts. Each case runs in a child process.
//!
//! For every kind, with the kind selected the crash is recorded and the process
//! dies of it; with the kind left out nothing is recorded and whatever owned it
//! before (the default action, or a host's handler) is what ends the process. On
//! Unix the SDK must also never call `sigaction` for a clear bit, which the
//! `dispositions` cases check directly; on Windows an unselected `ABRT` means the
//! CRT hooks are not installed at all.

#![cfg(any(unix, windows))]

use bugsee_native::{BackendConfig, CrashSignals};
use std::path::PathBuf;
use std::process::{Command, ExitStatus};

const MODE_ENV: &str = "BUGSEE_SIGNALS_MODE";
const KIND_ENV: &str = "BUGSEE_SIGNALS_KIND";
const SET_ENV: &str = "BUGSEE_SIGNALS_SET";
const HOST_ENV: &str = "BUGSEE_SIGNALS_HOST";
const PATH_ENV: &str = "BUGSEE_SIGNALS_MARKER";

/// Exit status of a child whose pre-installed "host" handler ended it.
#[cfg(unix)]
const HOST_EXIT: i32 = 42;

const KINDS: [(&str, CrashSignals); 6] = [
    ("abrt", CrashSignals::ABRT),
    ("segv", CrashSignals::SEGV),
    ("bus", CrashSignals::BUS),
    ("ill", CrashSignals::ILL),
    ("fpe", CrashSignals::FPE),
    ("trap", CrashSignals::TRAP),
];

fn kind_bit(kind: &str) -> CrashSignals {
    KINDS.iter().find(|(k, _)| *k == kind).expect("kind").1
}

// ---------------------------------------------------------------------------
// The faults.
// ---------------------------------------------------------------------------

#[inline(never)]
fn fault(kind: &str) {
    // SAFETY: every arm deliberately faults.
    unsafe {
        match kind {
            "segv" => std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1),
            "ill" => {
                #[cfg(target_arch = "x86_64")]
                std::arch::asm!("ud2");
                #[cfg(target_arch = "aarch64")]
                std::arch::asm!("udf #0");
                #[cfg(all(unix, not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
                libc::raise(libc::SIGILL);
            }
            "trap" => {
                #[cfg(target_arch = "x86_64")]
                std::arch::asm!("int3");
                #[cfg(target_arch = "aarch64")]
                std::arch::asm!("brk #0");
                #[cfg(all(unix, not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
                libc::raise(libc::SIGTRAP);
            }
            "abrt" => crt_abort(),
            "fpe" => fault_fpe(),
            "bus" => fault_bus(),
            other => panic!("unknown kind {other}"),
        }
    }
}

#[cfg(unix)]
unsafe fn crt_abort() {
    unsafe { libc::abort() }
}
#[cfg(windows)]
unsafe fn crt_abort() {
    unsafe extern "C" {
        fn abort() -> !;
    }
    unsafe { abort() }
}

/// A real divide fault where the CPU has one (x86); a sent `SIGFPE` elsewhere.
unsafe fn fault_fpe() {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        std::arch::asm!(
            "xor edx, edx",
            "xor ecx, ecx",
            "mov eax, 1",
            "div ecx",
            out("eax") _, out("ecx") _, out("edx") _,
        );
    }
    #[cfg(all(unix, not(target_arch = "x86_64")))]
    unsafe {
        libc::raise(libc::SIGFPE);
    }
    #[cfg(all(windows, not(target_arch = "x86_64")))]
    unsafe {
        raise_exception(0xC000_0094);
    }
}

/// A real `SIGBUS` on Unix: touch a mapped page whose file has been truncated away
/// (a sent one would be swallowed by Rust's own handler for the signal). On
/// Windows the datatype-misalignment exception is raised.
unsafe fn fault_bus() {
    #[cfg(unix)]
    unsafe {
        use std::os::fd::AsRawFd;
        let path = std::env::temp_dir().join(format!("bugsee-bus-{}", std::process::id()));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        let _ = std::fs::remove_file(&path);
        file.set_len(4096).unwrap();
        let page = libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        );
        assert_ne!(page, libc::MAP_FAILED);
        file.set_len(0).unwrap();
        std::ptr::write_volatile(page.cast::<u8>(), 1);
    }
    #[cfg(windows)]
    unsafe {
        raise_exception(0x8000_0002);
    }
}

#[cfg(windows)]
unsafe fn raise_exception(code: u32) {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn RaiseException(code: u32, flags: u32, nargs: u32, args: *const usize);
    }
    unsafe { RaiseException(code, 0, 0, std::ptr::null()) }
}

/// The signal number a marker records for `kind` on this platform.
fn recorded_signal(kind: &str) -> i32 {
    match kind {
        "ill" => 4,
        "trap" => 5,
        "abrt" => 6,
        "fpe" => 8,
        // Apple reports a bus error as the memory fault it is.
        "bus" if cfg!(target_vendor = "apple") => 11,
        "bus" if cfg!(windows) => 7,
        #[cfg(unix)]
        "bus" => libc::SIGBUS,
        "segv" => 11,
        other => panic!("unknown kind {other}"),
    }
}

#[cfg(unix)]
fn signal_of(kind: &str) -> libc::c_int {
    match kind {
        "abrt" => libc::SIGABRT,
        "segv" => libc::SIGSEGV,
        "bus" => libc::SIGBUS,
        "ill" => libc::SIGILL,
        "fpe" => libc::SIGFPE,
        "trap" => libc::SIGTRAP,
        other => panic!("unknown kind {other}"),
    }
}

// ---------------------------------------------------------------------------
// The child.
// ---------------------------------------------------------------------------

#[cfg(unix)]
extern "C" fn sentinel(_: libc::c_int) {
    // SAFETY: async-signal-safe.
    unsafe { libc::_exit(HOST_EXIT) }
}

#[cfg(unix)]
fn disposition(sig: libc::c_int) -> (usize, libc::c_int) {
    // SAFETY: reads the current disposition.
    unsafe {
        let mut cur: libc::sigaction = std::mem::zeroed();
        assert_eq!(libc::sigaction(sig, std::ptr::null(), &mut cur), 0);
        (cur.sa_sigaction, cur.sa_flags & libc::SA_SIGINFO)
    }
}

#[cfg(unix)]
fn all_dispositions() -> Vec<(usize, libc::c_int)> {
    KINDS
        .iter()
        .map(|(k, _)| disposition(signal_of(k)))
        .collect()
}

fn install(set: u16, marker: &str) -> bugsee_native::NativeHandler {
    bugsee_native::install_with(
        &*bugsee_native::default_backend(),
        BackendConfig::new(PathBuf::from(marker)).with_crash_signals(CrashSignals::from_bits(set)),
    )
    .expect("install handler")
}

fn run_as_child_if_requested() {
    let Ok(mode) = std::env::var(MODE_ENV) else {
        return;
    };
    let marker = std::env::var(PATH_ENV).expect("marker path");
    let set: u16 = std::env::var(SET_ENV).expect("set").parse().expect("set");
    match mode.as_str() {
        "crash" => {
            let kind = std::env::var(KIND_ENV).expect("kind");
            #[cfg(unix)]
            if std::env::var(HOST_ENV).is_ok() {
                // A previous owner for every kind, installed before the SDK.
                for (k, _) in KINDS {
                    // SAFETY: plain sigaction with a handler that only `_exit`s.
                    unsafe {
                        let mut sa: libc::sigaction = std::mem::zeroed();
                        sa.sa_sigaction = sentinel as *const () as usize;
                        libc::sigemptyset(&mut sa.sa_mask);
                        libc::sigaction(signal_of(k), &sa, std::ptr::null_mut());
                    }
                }
            }
            let _handler = install(set, &marker);
            fault(&kind);
            // A fault that did not end the process.
            std::process::exit(0);
        }
        #[cfg(unix)]
        "dispositions" => check_dispositions(set, &marker),
        #[cfg(unix)]
        "relaunch" => check_relaunch(&marker),
        #[cfg(unix)]
        "refill" => refill(&marker),
        #[cfg(unix)]
        "left_behind" => left_behind(&std::env::var(KIND_ENV).expect("stage"), &marker),
        #[cfg(windows)]
        "crt_hooks" => check_crt_hooks(set, &marker),
        other => panic!("unknown mode {other}"),
    }
    std::process::exit(0);
}

/// The SDK takes over exactly the selected signals and gives them back.
#[cfg(unix)]
fn check_dispositions(set: u16, marker: &str) {
    let resolved = CrashSignals::from_bits(set).resolve();
    let before = all_dispositions();
    let handler = install(set, marker);
    let during = all_dispositions();
    for (i, (kind, bit)) in KINDS.iter().enumerate() {
        let taken = resolved.contains(*bit);
        assert_eq!(
            during[i] != before[i],
            taken,
            "{kind}: taken={taken} before={:?} during={:?}",
            before[i],
            during[i]
        );
    }
    drop(handler);
    assert_eq!(all_dispositions(), before, "uninstall restores everything");
}

/// A second install while the first is live (what a relaunch does) makes its set
/// the active one, and nothing is left behind after both guards drop.
#[cfg(unix)]
fn check_relaunch(marker: &str) {
    let before = all_dispositions();
    let idx = |k: &str| KINDS.iter().position(|(n, _)| *n == k).unwrap();
    let first = install(CrashSignals::SEGV.bits(), marker);
    let second = install(CrashSignals::ABRT.bits(), marker);
    let now = all_dispositions();
    assert_eq!(now[idx("segv")], before[idx("segv")], "SEGV given back");
    assert_ne!(now[idx("abrt")], before[idx("abrt")], "ABRT armed");
    drop(first);
    let now = all_dispositions();
    assert_ne!(now[idx("abrt")], before[idx("abrt")], "still armed");
    drop(second);
    assert_eq!(all_dispositions(), before);

    // Taken, given back, taken again (a fresh snapshot each time), and the newer
    // guard dropped first: what the newest set selected stays until the last drop.
    let a = install(CrashSignals::ALL.bits(), marker);
    let b = install(CrashSignals::SEGV.bits(), marker);
    let c = install(CrashSignals::ALL.bits(), marker);
    assert_eq!(
        all_dispositions()
            .iter()
            .zip(&before)
            .filter(|(n, b)| n != b)
            .count(),
        6
    );
    drop(c);
    drop(b);
    drop(a);
    assert_eq!(all_dispositions(), before);
}

#[cfg(unix)]
static HOST_PREVIOUS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A host that installed its handler on top of the SDK's and chains to it.
#[cfg(unix)]
extern "C" fn chaining_host(sig: libc::c_int, info: *mut libc::siginfo_t, uc: *mut libc::c_void) {
    // SAFETY: calls the handler the SDK left behind with the arguments it was given.
    unsafe {
        let prev = HOST_PREVIOUS.load(std::sync::atomic::Ordering::SeqCst);
        let f: unsafe extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void) =
            std::mem::transmute(prev);
        f(sig, info, uc);
    }
}

/// A signal taken, given back and taken again re-saves whatever owns it by then:
/// the SDK must chain to the NEW owner, not the one it saw the first time.
#[cfg(unix)]
fn refill(marker: &str) {
    drop(install(CrashSignals::SEGV.bits(), marker));
    // SAFETY: plain sigaction with a handler that only `_exit`s.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = sentinel as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGSEGV, &sa, std::ptr::null_mut());
    }
    let _again = install(CrashSignals::SEGV.bits(), marker);
    fault("segv");
    std::process::exit(0);
}

/// A relaunch deselects `SEGV` while a host's handler sits on top of the SDK's, so
/// it cannot be handed back. `deselected`: a fault reaching the SDK through the
/// host is passed on and not recorded (here: the default action). `reselected`: a
/// later relaunch selects it again, and the fault is recorded once, not looped.
#[cfg(unix)]
fn left_behind(stage: &str, marker: &str) {
    let _first = install(CrashSignals::SEGV.bits(), marker);
    // SAFETY: plain sigaction.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = chaining_host as *const () as usize;
        sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
        libc::sigemptyset(&mut sa.sa_mask);
        let mut prev: libc::sigaction = std::mem::zeroed();
        assert_eq!(libc::sigaction(libc::SIGSEGV, &sa, &mut prev), 0);
        HOST_PREVIOUS.store(prev.sa_sigaction, std::sync::atomic::Ordering::SeqCst);
    }
    let _second = install(CrashSignals::ABRT.bits(), marker);
    let _third = (stage == "reselected").then(|| install(CrashSignals::SEGV.bits(), marker));
    fault("segv");
    std::process::exit(0);
}

/// Windows: with `ABRT` clear the CRT's abort signal, invalid-parameter and
/// purecall handlers are not touched.
#[cfg(windows)]
fn check_crt_hooks(set: u16, marker: &str) {
    type Iph = unsafe extern "C" fn(*const u16, *const u16, *const u16, u32, usize);
    type Purecall = unsafe extern "C" fn();
    unsafe extern "C" {
        fn signal(sig: i32, handler: usize) -> usize;
        fn _set_invalid_parameter_handler(new: Option<Iph>) -> Option<Iph>;
        fn _set_purecall_handler(new: Option<Purecall>) -> Option<Purecall>;
    }
    // Read a slot without changing it: set it, then put back what came out.
    fn probe() -> (usize, usize, usize) {
        // SAFETY: documented CRT calls, each restored immediately.
        unsafe {
            let a = signal(22, 0);
            signal(22, a);
            let i = _set_invalid_parameter_handler(None);
            _set_invalid_parameter_handler(i);
            let p = _set_purecall_handler(None);
            _set_purecall_handler(p);
            (a, i.map_or(0, |f| f as usize), p.map_or(0, |f| f as usize))
        }
    }
    let before = probe();
    let handler = install(set, marker);
    let during = probe();
    let abrt_selected = CrashSignals::from_bits(set)
        .resolve()
        .contains(CrashSignals::ABRT);
    if abrt_selected {
        assert_ne!(during.0, before.0, "abort signal hooked");
        assert_ne!(during.1, before.1, "invalid-parameter handler hooked");
        assert_ne!(during.2, before.2, "purecall handler hooked");
    } else {
        assert_eq!(during, before, "CRT hooks must not be installed");
    }
    drop(handler);
    assert_eq!(probe(), before, "uninstall restores the CRT handlers");
}

// ---------------------------------------------------------------------------
// The parent.
// ---------------------------------------------------------------------------

#[test]
fn child_entry() {
    run_as_child_if_requested();
}

struct Outcome {
    status: ExitStatus,
    marker: Option<String>,
    output: String,
}

fn run_child(mode: &str, kind: &str, set: u16, host: bool) -> Outcome {
    let dir = std::env::temp_dir().join(format!(
        "bugsee-signals-{}-{}-{}-{}{}",
        std::process::id(),
        mode,
        kind,
        set,
        if host { "-host" } else { "" }
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("crash_info.bgsfile");
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["child_entry", "--exact", "--nocapture"])
        .env(MODE_ENV, mode)
        .env(KIND_ENV, kind)
        .env(SET_ENV, set.to_string())
        .env(PATH_ENV, &marker);
    if host {
        cmd.env(HOST_ENV, "1");
    }
    let out = cmd.output().expect("spawn child");
    let outcome = Outcome {
        status: out.status,
        marker: std::fs::read_to_string(&marker).ok(),
        output: format!(
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    };
    let _ = std::fs::remove_dir_all(&dir);
    outcome
}

/// The process ended of this kind's fault: a signal on Unix, an exception status
/// (or the CRT's abort status) on Windows, where only "not a clean exit" is
/// asserted for kinds whose status varies.
fn died_of_kind(o: &Outcome, kind: &str) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        // A sent SIGBUS/SIGSEGV may be reported as the other on some platforms.
        o.status.signal() == Some(signal_of(kind))
            || (matches!(kind, "segv" | "bus")
                && matches!(o.status.signal(), Some(libc::SIGSEGV | libc::SIGBUS)))
    }
    #[cfg(windows)]
    {
        // The unhandled exception ends the process with its own status; a CRT
        // `abort()` ends it with the CRT's abort status, which varies.
        match kind {
            "segv" => o.status.code() == Some(0xC000_0005_u32 as i32),
            "ill" => o.status.code() == Some(0xC000_001D_u32 as i32),
            "fpe" => o.status.code() == Some(0xC000_0094_u32 as i32),
            "bus" => o.status.code() == Some(0x8000_0002_u32 as i32),
            "trap" => o.status.code() == Some(0x8000_0003_u32 as i32),
            _ => o.status.code() != Some(0),
        }
    }
}

fn assert_recorded(o: &Outcome, kind: &str, why: &str) {
    let marker = o
        .marker
        .as_ref()
        .unwrap_or_else(|| panic!("{why}: {kind} must be recorded; {}", o.output));
    let want = format!("signal={}", recorded_signal(kind));
    assert!(
        marker.lines().any(|l| l.trim() == want),
        "{why}: {kind}: expected {want} in {marker:?}"
    );
    assert!(
        died_of_kind(o, kind),
        "{why}: {kind} must kill the process: {:?}; {}",
        o.status,
        o.output
    );
}

fn assert_not_recorded(o: &Outcome, kind: &str, why: &str) {
    assert!(
        o.marker.is_none(),
        "{why}: {kind} must not be recorded: {:?}; {}",
        o.marker,
        o.output
    );
}

/// Selected: recorded, and the process dies of it.
#[test]
fn selected_kind_is_recorded_and_fatal() {
    for (kind, bit) in KINDS {
        for set in [
            bit.bits(),
            CrashSignals::ALL.bits(),
            CrashSignals::DEFAULT.bits(),
        ] {
            let o = run_child("crash", kind, set, false);
            assert_recorded(&o, kind, &format!("set {set:#x}"));
        }
    }
}

/// Not selected: nothing recorded, and the default action ends the process.
#[test]
fn unselected_kind_is_not_recorded() {
    for (kind, bit) in KINDS {
        // Every other kind selected.
        let set = CrashSignals::ALL.bits() & !bit.bits();
        let o = run_child("crash", kind, set, false);
        assert_not_recorded(&o, kind, &format!("set {set:#x}"));
        assert!(
            died_of_kind(&o, kind),
            "{kind}: default action must still end the process: {:?}; {}",
            o.status,
            o.output
        );
    }
}

/// `NONE` installs nothing.
#[test]
fn none_records_nothing() {
    for kind in ["segv", "abrt"] {
        let o = run_child("crash", kind, 0, false);
        assert_not_recorded(&o, kind, "NONE");
        assert!(died_of_kind(&o, kind), "{:?}; {}", o.status, o.output);
    }
}

/// The resolution rules, end to end: `DEFAULT` beside other bits is ignored,
/// unknown bits are dropped, and a non-zero value with no supported bit means every supported kind.
#[test]
fn resolution_applies_at_install() {
    // DEFAULT | FPE is FPE only: a segv is not recorded, an fpe is.
    let fpe_only = CrashSignals::DEFAULT.bits() | CrashSignals::FPE.bits();
    assert_not_recorded(
        &run_child("crash", "segv", fpe_only, false),
        "segv",
        "DEFAULT|FPE",
    );
    assert_recorded(
        &run_child("crash", "fpe", fpe_only, false),
        "fpe",
        "DEFAULT|FPE",
    );
    // An unknown bit is dropped.
    let segv_unknown = CrashSignals::SEGV.bits() | 0x0100;
    assert_recorded(
        &run_child("crash", "segv", segv_unknown, false),
        "segv",
        "SEGV|unknown",
    );
    assert_not_recorded(
        &run_child("crash", "abrt", segv_unknown, false),
        "abrt",
        "SEGV|unknown",
    );
    // A typo is every supported kind, never NONE (128 is the mobile SDKs' numeric default).
    for typo in [0x40u16, 128, 0x0100, 0xFFC0] {
        assert_recorded(
            &run_child("crash", "segv", typo, false),
            "segv",
            &format!("typo {typo:#x}"),
        );
    }
}

/// An unselected signal's previous owner keeps it: its handler, not ours, runs.
#[cfg(unix)]
#[test]
fn unselected_kind_goes_to_the_previous_owner() {
    use std::os::unix::process::ExitStatusExt;
    for (kind, bit) in KINDS {
        let others = CrashSignals::ALL.bits() & !bit.bits();
        let o = run_child("crash", kind, others, true);
        assert_not_recorded(&o, kind, "host owns it");
        assert_eq!(
            o.status.code(),
            Some(HOST_EXIT),
            "{kind}: the previous handler must run: {:?} {:?}; {}",
            o.status,
            o.status.signal(),
            o.output
        );
    }
}

/// See `refill`.
#[cfg(unix)]
#[test]
fn a_retaken_signal_chains_to_its_new_owner() {
    let o = run_child("refill", "", 0, false);
    assert_eq!(
        o.status.code(),
        Some(HOST_EXIT),
        "{:?}; {}",
        o.status,
        o.output
    );
}

/// See `left_behind`.
#[cfg(unix)]
#[test]
fn a_signal_left_under_a_host_is_passed_on_then_recorded_again() {
    let o = run_child("left_behind", "deselected", 0, false);
    assert_not_recorded(&o, "segv", "deselected under a host");
    assert!(died_of_kind(&o, "segv"), "{:?}; {}", o.status, o.output);
    let o = run_child("left_behind", "reselected", 0, false);
    assert_recorded(&o, "segv", "reselected");
}

/// No `sigaction` for a clear bit (dispositions unchanged), restored on drop.
#[cfg(unix)]
#[test]
fn clear_bits_leave_dispositions_untouched() {
    let mut sets = vec![
        0u16,
        CrashSignals::ALL.bits(),
        CrashSignals::DEFAULT.bits(),
        0x40,
        (CrashSignals::SEGV | CrashSignals::BUS).bits(),
        (CrashSignals::ABRT | CrashSignals::ILL | CrashSignals::TRAP).bits(),
    ];
    sets.extend(KINDS.iter().map(|(_, b)| b.bits()));
    for set in sets {
        let o = run_child("dispositions", "", set, false);
        assert!(
            o.status.success(),
            "set {set:#x}: {:?}; {}",
            o.status,
            o.output
        );
    }
}

/// A relaunch with a different set swaps what is armed.
#[cfg(unix)]
#[test]
fn relaunch_replaces_the_set() {
    let o = run_child("relaunch", "", 0, false);
    assert!(o.status.success(), "{:?}; {}", o.status, o.output);
}

/// Windows: the CRT hooks exist only when `ABRT` is selected.
#[cfg(windows)]
#[test]
fn crt_hooks_follow_abrt() {
    for set in [
        CrashSignals::ALL.bits(),
        CrashSignals::ABRT.bits(),
        CrashSignals::ALL.bits() & !CrashSignals::ABRT.bits(),
        CrashSignals::SEGV.bits(),
    ] {
        let o = run_child("crt_hooks", "", set, false);
        assert!(
            o.status.success(),
            "set {set:#x}: {:?}; {}",
            o.status,
            o.output
        );
    }
}

#[test]
fn kind_table_matches_the_type() {
    let mut all = CrashSignals::NONE;
    for (k, bit) in KINDS {
        assert_eq!(kind_bit(k), bit);
        all |= bit;
    }
    assert_eq!(all.bits(), 0x3F, "the six kinds supported today");
    assert_eq!(all, CrashSignals::ALL.resolve());
}
