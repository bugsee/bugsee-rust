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
//!
//! The optional signals (`SYS`, in the default set, and the opt-in `QUIT` and
//! `PIPE`) are Unix only and follow extra rules, tested below: never installed
//! over `SIG_IGN`, `SIGSYS` never installed over another handler (but chained to the
//! platform's own crash dumper on Android), the other two
//! chained to one.

#![cfg(any(unix, windows))]

use bugsee_native::{BackendConfig, CrashSignals};
use std::path::PathBuf;
use std::process::{Command, ExitStatus};

const MODE_ENV: &str = "BUGSEE_SIGNALS_MODE";
const KIND_ENV: &str = "BUGSEE_SIGNALS_KIND";
const SET_ENV: &str = "BUGSEE_SIGNALS_SET";
const HOST_ENV: &str = "BUGSEE_SIGNALS_HOST";
const PATH_ENV: &str = "BUGSEE_SIGNALS_MARKER";
/// What a child does to the optional signals before it installs the SDK
/// (`ign:pipe`, `dfl:pipe`, `host:sys`, `survive:quit`, comma separated).
const PRE_ENV: &str = "BUGSEE_SIGNALS_PRE";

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

/// The optional signals (Unix only): `SIGSYS` is in the default set, the other
/// two are opt-in.
#[cfg(unix)]
const OPTIONAL: [(&str, CrashSignals); 3] = [
    ("sys", CrashSignals::SYS),
    ("quit", CrashSignals::QUIT),
    ("pipe", CrashSignals::PIPE),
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
            #[cfg(unix)]
            "sys_raise" => {
                libc::raise(libc::SIGSYS);
            }
            #[cfg(unix)]
            "sys_call" => fault_bad_syscall(),
            #[cfg(unix)]
            "quit" => {
                libc::raise(libc::SIGQUIT);
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            "quit_kernel" => fault_kernel_quit(),
            #[cfg(unix)]
            "pipe" => fault_broken_pipe(),
            other => panic!("unknown kind {other}"),
        }
    }
}

/// A system call the kernel refuses with `SIGSYS`. Apple raises it for a call
/// that does not exist. Linux answers that with `ENOSYS`, so a `seccomp` filter
/// is installed that traps one call (`getppid`) instead, which is the way a real
/// process meets `SIGSYS` there.
#[cfg(unix)]
unsafe fn fault_bad_syscall() {
    #[cfg(target_vendor = "apple")]
    unsafe {
        libc::syscall(9999);
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        const BPF_LD_W_ABS: u16 = 0x20;
        const BPF_JEQ_K: u16 = 0x15;
        const BPF_RET_K: u16 = 0x06;
        const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
        const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
        const SECCOMP_MODE_FILTER: libc::c_ulong = 2;
        let mut filter = [
            // `seccomp_data.nr` is the first word.
            libc::sock_filter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: 0,
            },
            libc::sock_filter {
                code: BPF_JEQ_K,
                jt: 0,
                jf: 1,
                k: libc::SYS_getppid as u32,
            },
            libc::sock_filter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_TRAP,
            },
            libc::sock_filter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            },
        ];
        let prog = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
        assert_eq!(
            libc::prctl(
                libc::PR_SET_SECCOMP,
                SECCOMP_MODE_FILTER,
                &prog as *const libc::sock_fprog
            ),
            0,
            "seccomp filter"
        );
        libc::syscall(libc::SYS_getppid);
    }
}

/// `SIGQUIT` the way a terminal's Ctrl-\\ delivers it: with a kernel `si_code`
/// (`SI_KERNEL`, positive) that no `kill` could carry. Sent to this thread so the
/// same thread takes every one, four times from one call site: a handler that
/// mistook it for a repeating fault would end the process at the third.
#[cfg(any(target_os = "linux", target_os = "android"))]
unsafe fn fault_kernel_quit() {
    unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        info.si_signo = libc::SIGQUIT;
        info.si_code = 0x80;
        for _ in 0..4 {
            let r = libc::syscall(
                libc::SYS_rt_tgsigqueueinfo,
                libc::getpid(),
                libc::syscall(libc::SYS_gettid),
                libc::SIGQUIT,
                &info as *const libc::siginfo_t,
            );
            assert_eq!(r, 0, "rt_tgsigqueueinfo");
        }
    }
}

/// A write to a pipe with no reader: the kernel sends `SIGPIPE`.
#[cfg(unix)]
unsafe fn fault_broken_pipe() {
    unsafe {
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
        libc::close(fds[0]);
        let n = libc::write(fds[1], b"x".as_ptr().cast(), 1);
        // Survived (`SIGPIPE` ignored or handled): the write fails with `EPIPE`.
        assert_eq!(n, -1);
        // Darwin posts the signal to the process, not the writing thread, so it can
        // reach whichever thread takes it a moment later (the test harness's own
        // main thread): give it time to arrive before the caller judges the outcome.
        // Nothing arrives while it is ignored; otherwise a handler that returns sets
        // the flag, and one that ends the process does so, within the wait.
        if disposition(libc::SIGPIPE).0 != libc::SIG_IGN {
            for _ in 0..500 {
                if SURVIVOR_RAN.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            // The flag is set by the host handler, which the SDK calls BEFORE it
            // retracts the marker it wrote for the signal: wait for that too, or
            // the child can exit with the marker still in place.
            if SURVIVOR_RAN.load(std::sync::atomic::Ordering::SeqCst) {
                if let Ok(marker) = std::env::var(PATH_ENV) {
                    for _ in 0..500 {
                        if !std::path::Path::new(&marker).exists() {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                }
            }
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
        #[cfg(unix)]
        "sys_raise" | "sys_call" => libc::SIGSYS,
        #[cfg(unix)]
        "quit" => libc::SIGQUIT,
        #[cfg(unix)]
        "pipe" => libc::SIGPIPE,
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
        "sys" | "sys_raise" | "sys_call" => libc::SIGSYS,
        "quit" | "quit_kernel" => libc::SIGQUIT,
        "pipe" => libc::SIGPIPE,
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

/// The six faults, then the optional signals: the order of [`unix_kinds`].
#[cfg(unix)]
fn all_dispositions() -> Vec<(usize, libc::c_int)> {
    unix_kinds()
        .iter()
        .map(|(k, _)| disposition(signal_of(k)))
        .collect()
}

#[cfg(unix)]
fn unix_kinds() -> Vec<(&'static str, CrashSignals)> {
    KINDS.iter().chain(OPTIONAL.iter()).copied().collect()
}

/// Set by [`survivor`]: the host handler ran and returned.
#[cfg(unix)]
static SURVIVOR_RAN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A host handler that returns, so the process lives (a runtime's thread-dump or
/// broken-pipe handler).
#[cfg(unix)]
extern "C" fn survivor(_: libc::c_int) {
    SURVIVOR_RAN.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// How many times [`nodefer_host`] has been entered.
#[cfg(unix)]
static NESTED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// Set by [`usr1_host`].
#[cfg(unix)]
static USR1_RAN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Exit status of a host handler whose `SA_NODEFER` re-raise was not delivered
/// inside it, and of one whose `sa_mask` was not applied.
#[cfg(unix)]
const NODEFER_BROKEN: i32 = 46;
#[cfg(unix)]
const MASK_BROKEN: i32 = 47;

/// A host handler that asked for `SA_NODEFER` and raises its own signal again from
/// inside: the nested delivery must reach it (here) before it returns.
#[cfg(unix)]
extern "C" fn nodefer_host(sig: libc::c_int) {
    use std::sync::atomic::Ordering::SeqCst;
    if NESTED.fetch_add(1, SeqCst) == 0 {
        // SAFETY: raise is async-signal-safe.
        unsafe { libc::raise(sig) };
        if NESTED.load(SeqCst) != 2 {
            // SAFETY: async-signal-safe.
            unsafe { libc::_exit(NODEFER_BROKEN) };
        }
    }
    SURVIVOR_RAN.store(true, SeqCst);
}

#[cfg(unix)]
extern "C" fn usr1_host(_: libc::c_int) {
    USR1_RAN.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// A host handler whose `sa_mask` holds `SIGUSR1`: one raised from inside must stay
/// pending until the handler has returned.
#[cfg(unix)]
extern "C" fn masked_host(_: libc::c_int) {
    use std::sync::atomic::Ordering::SeqCst;
    // SAFETY: async-signal-safe calls on locals.
    unsafe {
        libc::raise(libc::SIGUSR1);
        let mut pending: libc::sigset_t = std::mem::zeroed();
        libc::sigpending(&mut pending);
        if USR1_RAN.load(SeqCst) || libc::sigismember(&pending, libc::SIGUSR1) != 1 {
            libc::_exit(MASK_BROKEN);
        }
    }
    SURVIVOR_RAN.store(true, SeqCst);
}

/// A host that gives up on a fault the way Python's fault handler does: it asked
/// for `SA_NODEFER`, puts the default back and raises the signal again.
#[cfg(unix)]
extern "C" fn dfl_raise_host(sig: libc::c_int) {
    // SAFETY: async-signal-safe calls.
    unsafe {
        let mut dfl: libc::sigaction = std::mem::zeroed();
        dfl.sa_sigaction = libc::SIG_DFL;
        libc::sigemptyset(&mut dfl.sa_mask);
        libc::sigaction(sig, &dfl, std::ptr::null_mut());
        libc::raise(sig);
    }
}

/// A host that aborts from inside its handler on a fault it does not recover.
#[cfg(unix)]
extern "C" fn aborting_host(_: libc::c_int) {
    // SAFETY: abort never returns.
    unsafe { libc::abort() }
}

/// Put the optional signals into the state a child's `PRE_ENV` asks for.
#[cfg(unix)]
fn apply_pre(pre: &str) {
    for step in pre.split(',').filter(|s| !s.is_empty()) {
        let (what, kind) = step.split_once(':').expect("pre step");
        let sig = signal_of(kind);
        // SAFETY: plain sigaction.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            libc::sigemptyset(&mut sa.sa_mask);
            if what == "nodefer" || what == "dflraise" || what == "nodeferabort" {
                sa.sa_flags = libc::SA_NODEFER;
            }
            if what == "masked" {
                libc::sigaddset(&mut sa.sa_mask, libc::SIGUSR1);
                let mut usr1: libc::sigaction = std::mem::zeroed();
                libc::sigemptyset(&mut usr1.sa_mask);
                usr1.sa_sigaction = usr1_host as *const () as usize;
                assert_eq!(
                    libc::sigaction(libc::SIGUSR1, &usr1, std::ptr::null_mut()),
                    0
                );
            }
            sa.sa_sigaction = match what {
                "nodefer" => nodefer_host as *const () as usize,
                "dflraise" => dfl_raise_host as *const () as usize,
                "nodeferabort" => aborting_host as *const () as usize,
                "masked" => masked_host as *const () as usize,
                "ign" => libc::SIG_IGN,
                "dfl" => libc::SIG_DFL,
                "host" => sentinel as *const () as usize,
                "survive" => survivor as *const () as usize,
                other => panic!("unknown pre step {other}"),
            };
            assert_eq!(libc::sigaction(sig, &sa, std::ptr::null_mut()), 0);
        }
    }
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
            if let Ok(pre) = std::env::var(PRE_ENV) {
                apply_pre(&pre);
            }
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
            #[cfg(unix)]
            let before = all_dispositions();
            let _handler = install(set, &marker);
            fault(&kind);
            // A fault that did not end the process: a host handler ran, or the
            // signal was ignored. The SDK must not have recorded it, and an
            // optional signal it skipped must still be as it was.
            #[cfg(unix)]
            if std::env::var(PRE_ENV).is_ok() {
                if let Some(code) = survivor_verdict(&kind, &before) {
                    std::process::exit(code);
                }
            }
            std::process::exit(0);
        }
        #[cfg(unix)]
        "dispositions" => check_dispositions(set, &marker),
        #[cfg(unix)]
        "relaunch" => check_relaunch(&marker),
        #[cfg(unix)]
        "restart" => check_restart(&marker),
        #[cfg(unix)]
        "default_set" => check_default_set(&marker),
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

/// Exit code 0 when a child that survived its signal left the optional signals
/// as the host had them; 44 when it did not.
#[cfg(unix)]
fn survivor_verdict(kind: &str, before: &[(usize, libc::c_int)]) -> Option<i32> {
    let i = unix_kinds()
        .iter()
        .position(|(k, _)| signal_of(k) == signal_of(kind))?;
    let ignored = before[i].0 == libc::SIG_IGN;
    let ran = SURVIVOR_RAN.load(std::sync::atomic::Ordering::SeqCst);
    // An ignored signal must still be ignored; a host handler that was chained to
    // must have run.
    if ignored && disposition(signal_of(kind)) != before[i] {
        return Some(44);
    }
    if before[i].0 == survivor as *const () as usize && !ran {
        return Some(45);
    }
    let host = before[i].0;
    if host == nodefer_host as *const () as usize
        && (!ran || NESTED.load(std::sync::atomic::Ordering::SeqCst) != 2)
    {
        return Some(NODEFER_BROKEN);
    }
    if host == masked_host as *const () as usize {
        // Delivered once the host's own mask was put back, and our mask restored.
        // SAFETY: plain libc calls on locals.
        let blocked = unsafe {
            let mut cur: libc::sigset_t = std::mem::zeroed();
            libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut cur);
            libc::sigismember(&cur, libc::SIGUSR1) == 1
                || libc::sigismember(&cur, signal_of(kind)) == 1
        };
        if !ran || blocked || !USR1_RAN.load(std::sync::atomic::Ordering::SeqCst) {
            return Some(MASK_BROKEN);
        }
    }
    Some(0)
}

/// The SDK takes over exactly the selected signals and gives them back (an
/// optional signal that was ignored when it installed is left alone).
#[cfg(unix)]
fn check_dispositions(set: u16, marker: &str) {
    let resolved = CrashSignals::from_bits(set).resolve();
    let before = all_dispositions();
    let handler = install(set, marker);
    let during = all_dispositions();
    for (i, (kind, bit)) in unix_kinds().iter().enumerate() {
        // Rust's runtime ignores `SIGPIPE` before `main`: the SDK keeps out of it.
        let skipped = i >= KINDS.len() && before[i].0 == libc::SIG_IGN;
        // `QUIT` means nothing on Android, where the runtime owns it.
        let android_quit = cfg!(target_os = "android") && *kind == "quit";
        let taken = resolved.contains(*bit) && !skipped && !android_quit;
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

/// `DEFAULT` takes over `SIGSYS` (and not `SIGQUIT`; `SIGPIPE` is `SIG_IGN` under
/// Rust, so it is untouched either way) and gives it back.
#[cfg(unix)]
fn check_default_set(marker: &str) {
    let sys = disposition(libc::SIGSYS);
    let quit = disposition(libc::SIGQUIT);
    let pipe = disposition(libc::SIGPIPE);
    let handler = install(CrashSignals::DEFAULT.bits(), marker);
    assert_ne!(disposition(libc::SIGSYS), sys, "DEFAULT must arm SIGSYS");
    assert_eq!(disposition(libc::SIGQUIT), quit, "QUIT is opt-in");
    assert_eq!(disposition(libc::SIGPIPE), pipe, "PIPE is opt-in");
    drop(handler);
    assert_eq!(disposition(libc::SIGSYS), sys, "given back");
}

/// A chained host's `SA_RESTART` survives our handler sitting in front of it, for
/// the signals that interrupt blocking calls; without the flag, it is not added.
#[cfg(unix)]
fn check_restart(marker: &str) {
    let flags = |sig| disposition_flags(sig) & libc::SA_RESTART;
    for (sig, restart) in [(libc::SIGQUIT, true), (libc::SIGPIPE, false)] {
        // SAFETY: plain sigaction.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = sentinel as *const () as usize;
            sa.sa_flags = if restart { libc::SA_RESTART } else { 0 };
            libc::sigemptyset(&mut sa.sa_mask);
            assert_eq!(libc::sigaction(sig, &sa, std::ptr::null_mut()), 0);
        }
    }
    let handler = install(
        CrashSignals::QUIT.bits() | CrashSignals::PIPE.bits(),
        marker,
    );
    assert_eq!(flags(libc::SIGQUIT), libc::SA_RESTART, "QUIT keeps it");
    assert_eq!(flags(libc::SIGPIPE), 0, "PIPE had none");
    drop(handler);
    assert_eq!(
        flags(libc::SIGQUIT),
        libc::SA_RESTART,
        "handed back as it was"
    );
}

#[cfg(unix)]
fn disposition_flags(sig: libc::c_int) -> libc::c_int {
    // SAFETY: reads the current disposition.
    unsafe {
        let mut cur: libc::sigaction = std::mem::zeroed();
        assert_eq!(libc::sigaction(sig, std::ptr::null(), &mut cur), 0);
        cur.sa_flags
    }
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
        // The six faults and `SYS`; `QUIT` and `PIPE` are opt-in.
        7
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
    run_child_pre(mode, kind, set, host, "")
}

fn run_child_pre(mode: &str, kind: &str, set: u16, host: bool, pre: &str) -> Outcome {
    let dir = std::env::temp_dir().join(format!(
        "bugsee-signals-{}-{}-{}-{}{}{}",
        std::process::id(),
        mode,
        kind,
        set,
        if host { "-host" } else { "" },
        pre.replace([':', ','], "_")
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
    if !pre.is_empty() {
        cmd.env(PRE_ENV, pre);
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
    let segv_unknown = CrashSignals::SEGV.bits() | 0x0400;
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
    for typo in [128u16, 0x0400, 0xFC80] {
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

/// The default set arms `SIGSYS` on Unix.
#[cfg(unix)]
#[test]
fn the_default_set_arms_sigsys() {
    let o = run_child("default_set", "", 0, false);
    assert!(o.status.success(), "{:?}; {}", o.status, o.output);
}

/// A chained host keeps `SA_RESTART`.
#[cfg(unix)]
#[test]
fn a_chained_host_keeps_sa_restart() {
    let o = run_child("restart", "", 0, false);
    assert!(o.status.success(), "{:?}; {}", o.status, o.output);
}

/// A terminal's Ctrl-\\ (a kernel `si_code`) is not a fault that repeats: a host
/// handler that returns every time keeps the process alive however often it comes.
#[cfg(target_os = "linux")]
#[test]
fn a_kernel_quit_is_never_mistaken_for_a_repeating_fault() {
    let o = run_child_pre(
        "crash",
        "quit_kernel",
        CrashSignals::QUIT.bits(),
        false,
        "survive:quit",
    );
    assert_eq!(o.status.code(), Some(0), "{:?}; {}", o.status, o.output);
    assert_not_recorded(&o, "quit", "the host handled it");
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
        CrashSignals::SYS.bits(),
        CrashSignals::QUIT.bits(),
        CrashSignals::PIPE.bits(),
        CrashSignals::ALL.bits() | CrashSignals::QUIT.bits() | CrashSignals::PIPE.bits(),
        (CrashSignals::SEGV | CrashSignals::BUS).bits(),
        (CrashSignals::ABRT | CrashSignals::ILL | CrashSignals::TRAP).bits(),
    ];
    sets.extend(unix_kinds().iter().map(|(_, b)| b.bits()));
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

#[cfg(unix)]
const SYS_KINDS: [&str; 2] = ["sys_raise", "sys_call"];

/// What recovery will say about a recorded optional signal: its name, and for
/// `SIGSYS` the code name and cause that tell a blocked call from a sent signal.
#[cfg(unix)]
fn assert_named(o: &Outcome, kind: &str) {
    use bugsee_evidence::signal::{crash_cause, signal_code_name, signal_name, FaultFacts};
    let info = bugsee_evidence::parse::parse_crash_info(o.marker.as_deref().unwrap());
    let name = match kind {
        "sys_raise" | "sys_call" => "SIGSYS",
        "quit" => "SIGQUIT",
        "pipe" => "SIGPIPE",
        other => panic!("{other}"),
    };
    assert_eq!(signal_name(info.number), name, "{kind}");
    let cause = crash_cause(&FaultFacts {
        number: info.number,
        code: info.code,
        ..FaultFacts::default()
    });
    match kind {
        "quit" => assert_eq!(cause, Some("quit signal received")),
        "pipe" => assert_eq!(cause, Some("write to a closed pipe or socket")),
        // A real bad call on Linux is a `seccomp` trap with its own code.
        "sys_call" if cfg!(any(target_os = "linux", target_os = "android")) => {
            assert_eq!(
                signal_code_name(info.number, info.code),
                Some("SYS_SECCOMP")
            );
            assert_eq!(cause, Some("system call blocked by a seccomp filter"));
        }
        // Darwin cannot tell a missing call from `raise`: both are a bad call.
        _ if cfg!(target_vendor = "apple") => assert_eq!(cause, Some("bad system call")),
        // `raise` on Linux is a sent signal: no claim about a system call.
        _ => assert_eq!(cause, None, "{kind}"),
    }
}

/// `SIGSYS` is in the default set: selected on its own, by `DEFAULT` or by `ALL`,
/// a sent one and a real bad system call are both recorded, and the process dies
/// of it. (An unselected one is the default action, with nothing recorded.)
#[cfg(unix)]
#[test]
fn sigsys_is_in_the_default_set() {
    for kind in SYS_KINDS {
        for set in [
            CrashSignals::SYS.bits(),
            CrashSignals::DEFAULT.bits(),
            CrashSignals::ALL.bits(),
        ] {
            let o = run_child("crash", kind, set, false);
            assert_recorded(&o, kind, &format!("set {set:#x}"));
            assert_named(&o, kind);
        }
        let others = CrashSignals::ALL.bits() & !CrashSignals::SYS.bits();
        let o = run_child("crash", kind, others, false);
        assert_not_recorded(&o, kind, "SYS deselected");
        assert!(died_of_kind(&o, kind), "{:?}; {}", o.status, o.output);
    }
}

/// `QUIT` and `PIPE` are opt-in: not taken by `DEFAULT` or `ALL`, taken when
/// named (`PIPE` only where the host left its disposition at the default, which
/// Rust's runtime does not).
#[cfg(all(unix, not(target_os = "android")))]
#[test]
fn quit_and_pipe_are_opt_in() {
    for (kind, bit) in [("quit", CrashSignals::QUIT), ("pipe", CrashSignals::PIPE)] {
        let pre = "dfl:pipe,dfl:quit";
        for set in [CrashSignals::DEFAULT.bits(), CrashSignals::ALL.bits()] {
            let o = run_child_pre("crash", kind, set, false, pre);
            assert_not_recorded(&o, kind, &format!("opt-in {kind}, set {set:#x}"));
            assert!(
                died_of_kind(&o, kind),
                "{kind}: {:?}; {}",
                o.status,
                o.output
            );
        }
        let o = run_child_pre("crash", kind, bit.bits(), false, pre);
        assert_recorded(&o, kind, &format!("{kind} named"));
        assert_named(&o, kind);
        let named = CrashSignals::ALL.bits() | bit.bits();
        let o = run_child_pre("crash", kind, named, false, pre);
        assert_recorded(&o, kind, &format!("ALL | {kind}"));
    }
}

/// Selected but `SIG_IGN` when the SDK installs: left alone, the process
/// survives the signal, and the disposition is still `SIG_IGN`.
#[cfg(all(unix, not(target_os = "android")))]
#[test]
fn an_ignored_optional_signal_is_not_taken() {
    for kind in ["sys_raise", "quit", "pipe"] {
        let name = kind.split('_').next().unwrap();
        let set = CrashSignals::ALL.bits() | CrashSignals::QUIT.bits() | CrashSignals::PIPE.bits();
        let o = run_child_pre("crash", kind, set, false, &format!("ign:{name}"));
        assert_not_recorded(&o, kind, "ignored");
        assert_eq!(
            o.status.code(),
            Some(0),
            "{kind}: an ignored signal must be survived and left ignored: {:?}; {}",
            o.status,
            o.output
        );
    }
}

/// Rust's runtime ignores `SIGPIPE` before `main`: with no help from the test,
/// naming `PIPE` installs nothing and a broken pipe is just `EPIPE`.
#[cfg(unix)]
#[test]
fn rust_ignored_sigpipe_stays_ignored() {
    let o = run_child("crash", "pipe", CrashSignals::PIPE.bits(), false);
    assert_not_recorded(&o, "pipe", "std ignores SIGPIPE");
    assert_eq!(o.status.code(), Some(0), "{:?}; {}", o.status, o.output);
}

/// `SIGSYS` owned by another handler (a sandbox) is not taken, not chained:
/// the owner runs alone and nothing is recorded. (Android's own crash dumper is
/// the one handler that is chained to; an app's handler there is left alone too.)
#[cfg(unix)]
#[test]
fn sigsys_with_an_existing_handler_is_left_to_it() {
    for kind in SYS_KINDS {
        let o = run_child_pre(
            "crash",
            kind,
            CrashSignals::DEFAULT.bits(),
            false,
            "host:sys",
        );
        assert_not_recorded(&o, kind, "a sandbox owns SIGSYS");
        assert_eq!(
            o.status.code(),
            Some(HOST_EXIT),
            "{kind}: the existing handler must run: {:?}; {}",
            o.status,
            o.output
        );
    }
}

/// `QUIT` and `PIPE` over an existing handler are chained to: it runs, the
/// process lives, and the SDK's record of the signal is discarded.
#[cfg(all(unix, not(target_os = "android")))]
#[test]
fn quit_and_pipe_chain_to_an_existing_handler() {
    for kind in ["quit", "pipe"] {
        let set = CrashSignals::QUIT.bits() | CrashSignals::PIPE.bits();
        let o = run_child_pre("crash", kind, set, false, &format!("survive:{kind}"));
        assert_eq!(
            o.status.code(),
            Some(0),
            "{kind}: the handler ran and the process lived: {:?}; {}",
            o.status,
            o.output
        );
        assert_not_recorded(&o, kind, "the host handled it");
        // A handler that ends the process itself still runs, after the SDK.
        let o = run_child_pre("crash", kind, set, false, &format!("host:{kind}"));
        assert_eq!(o.status.code(), Some(HOST_EXIT), "{kind}: {}", o.output);
    }
}

/// A host that asked for `SA_NODEFER` and raises the signal again from its own
/// handler gets the nested delivery inside it, as without the SDK: the nested entry
/// goes straight to the host and is neither recorded twice nor waited on.
#[cfg(all(unix, not(target_os = "android")))]
#[test]
fn a_host_sa_nodefer_re_raise_is_delivered_inside_it() {
    for kind in ["quit", "pipe"] {
        let set = CrashSignals::QUIT.bits() | CrashSignals::PIPE.bits();
        let o = run_child_pre("crash", kind, set, false, &format!("nodefer:{kind}"));
        assert_eq!(
            o.status.code(),
            Some(0),
            "{kind}: {:?}; {}",
            o.status,
            o.output
        );
        assert_not_recorded(&o, kind, "the host handled it, nested or not");
    }
}

/// A host that asked for `SA_NODEFER` and ends a fault it does not recover by
/// putting the default back and raising it again kills the process INSIDE its own
/// handler (the signal is unblocked for it): the report has to be finished before
/// that, frames included.
#[cfg(all(unix, not(target_os = "android")))]
#[test]
fn a_host_that_re_raises_the_default_inside_its_handler_leaves_a_full_report() {
    for kind in ["segv", "abrt"] {
        let o = run_child_pre(
            "crash",
            kind,
            CrashSignals::ALL.bits(),
            false,
            &format!("dflraise:{kind}"),
        );
        assert_recorded(&o, kind, "host re-raised the default");
        let marker = o.marker.as_deref().unwrap_or_default();
        // The interrupted PC alone is one `frame=` line: an unwound stack has more.
        let frames = marker.lines().filter(|l| l.starts_with("frame=")).count();
        assert!(
            frames >= 2,
            "{kind}: header only, {frames} frame: {marker:?}"
        );
    }
}

/// The same host aborting from its handler instead: one report, for the fault.
#[cfg(all(unix, not(target_os = "android")))]
#[test]
fn a_nodefer_host_that_aborts_inside_its_handler_leaves_one_report_for_the_fault() {
    let o = run_child_pre(
        "crash",
        "segv",
        CrashSignals::ALL.bits(),
        false,
        "nodeferabort:segv",
    );
    let marker = o.marker.as_deref().unwrap_or_default();
    assert!(marker.contains("signal=11\n"), "{marker:?}; {}", o.output);
    assert_eq!(marker.matches("signal=").count(), 1, "{marker:?}");
    let frames = marker.lines().filter(|l| l.starts_with("frame=")).count();
    assert!(frames >= 2, "{frames} frame: {marker:?}");
}

/// The host's `sa_mask` is blocked while its handler runs, and the mask is as it
/// was afterwards.
#[cfg(all(unix, not(target_os = "android")))]
#[test]
fn a_host_sa_mask_is_applied_while_its_handler_runs() {
    for kind in ["quit", "pipe"] {
        let set = CrashSignals::QUIT.bits() | CrashSignals::PIPE.bits();
        let o = run_child_pre("crash", kind, set, false, &format!("masked:{kind}"));
        assert_eq!(
            o.status.code(),
            Some(0),
            "{kind}: {:?}; {}",
            o.status,
            o.output
        );
        assert_not_recorded(&o, kind, "the host handled it");
    }
}

#[test]
fn kind_table_matches_the_type() {
    let mut all = CrashSignals::NONE;
    for (k, bit) in KINDS {
        assert_eq!(kind_bit(k), bit);
        all |= bit;
    }
    assert_eq!(all.bits(), 0x3F, "the six fault kinds");
    // The default set adds `SIGSYS` on Unix (and a bit that is a no-op on Windows).
    assert_eq!(all | CrashSignals::SYS, CrashSignals::ALL.resolve());
    assert_eq!(all | CrashSignals::SYS, CrashSignals::DEFAULT.resolve());
}
