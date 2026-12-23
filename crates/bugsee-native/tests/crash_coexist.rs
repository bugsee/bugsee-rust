//
//  crash_coexist.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Coexistence with hosts that fault on purpose (a managed runtime's null checks,
//! a JIT's guard pages) and recover. A fault the host handled must leave NO crash
//! marker and must not uninstall the SDK; a real fatal fault afterwards must
//! still be reported.

#![cfg(unix)]

use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::Command;

const KIND_ENV: &str = "BUGSEE_COEXIST_KIND";
const PATH_ENV: &str = "BUGSEE_COEXIST_MARKER";

static PAGE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The "runtime": makes the faulting page accessible and lets the instruction retry.
extern "C" fn recovering_host(_: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    // SAFETY: async-signal-safe calls on a page this process mapped.
    unsafe {
        let addr = (*info).si_addr() as usize & !4095;
        if addr == PAGE.load(std::sync::atomic::Ordering::SeqCst) {
            libc::mprotect(addr as *mut _, 4096, libc::PROT_READ | libc::PROT_WRITE);
        } else {
            // Not ours: behave like a runtime that does not own the fault.
            let mut dfl: libc::sigaction = std::mem::zeroed();
            dfl.sa_sigaction = libc::SIG_DFL;
            libc::sigaction(libc::SIGSEGV, &dfl, std::ptr::null_mut());
            libc::sigaction(libc::SIGBUS, &dfl, std::ptr::null_mut());
        }
    }
}

static SWALLOWED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A runtime that swallows ONE signal (the one the test sends) and returns, and
/// declines everything after (returning from a real fault without fixing it would
/// loop forever). It cannot use `si_code` to tell the two apart: macOS delivers a
/// sent `SIGSEGV` with a fault-like code.
extern "C" fn swallowing_host(_: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
    if !SWALLOWED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    // SAFETY: async-signal-safe calls only.
    unsafe {
        let mut dfl: libc::sigaction = std::mem::zeroed();
        dfl.sa_sigaction = libc::SIG_DFL;
        libc::sigaction(libc::SIGSEGV, &dfl, std::ptr::null_mut());
        libc::sigaction(libc::SIGBUS, &dfl, std::ptr::null_mut());
    }
}

/// A runtime that answers a signal it did not expect by putting the default
/// action back and returning: for a signal that was only SENT, that swallows it.
extern "C" fn resetting_host(sig: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
    // SAFETY: async-signal-safe calls only.
    unsafe {
        let mut dfl: libc::sigaction = std::mem::zeroed();
        dfl.sa_sigaction = libc::SIG_DFL;
        libc::sigaction(libc::SIGSEGV, &dfl, std::ptr::null_mut());
        libc::sigaction(libc::SIGBUS, &dfl, std::ptr::null_mut());
        if RERAISE.load(std::sync::atomic::Ordering::SeqCst) {
            // Sent again under the default action: ends the process when we return.
            libc::raise(sig);
        }
    }
}

static RERAISE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A one-shot (`SA_RESETHAND`) crash logger: notes the fault and returns without
/// fixing anything. Run by the kernel, it is gone after the first fault and the
/// retriggered fault then kills the process; run by someone who forgets that, it
/// loops forever.
extern "C" fn log_and_return(_: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
    const MSG: &[u8] = b"HOST_LOGGED\n";
    // SAFETY: async-signal-safe.
    unsafe { libc::write(1, MSG.as_ptr().cast(), MSG.len()) };
}

/// Write a progress note straight to stdout (async-signal-safe, usable from a
/// signal handler), so a hung child shows how far it got.
fn note(msg: &[u8]) {
    // SAFETY: write(2) of a static buffer.
    unsafe { libc::write(1, msg.as_ptr().cast(), msg.len()) };
}

fn sleep_ms(ms: i64) {
    let ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: ms * 1_000_000,
    };
    // SAFETY: nanosleep is async-signal-safe.
    unsafe { libc::nanosleep(&ts, std::ptr::null_mut()) };
}

fn decline() {
    // SAFETY: async-signal-safe calls only.
    unsafe {
        let mut dfl: libc::sigaction = std::mem::zeroed();
        dfl.sa_sigaction = libc::SIG_DFL;
        libc::sigaction(libc::SIGSEGV, &dfl, std::ptr::null_mut());
        libc::sigaction(libc::SIGBUS, &dfl, std::ptr::null_mut());
    }
}

/// A runtime that is slow to decide: it takes a while to recover its own page's
/// fault, and a long while to give up on anyone else's.
extern "C" fn slow_host(_: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    // SAFETY: async-signal-safe calls on a page this process mapped.
    unsafe {
        let addr = (*info).si_addr() as usize & !4095;
        if addr == PAGE.load(std::sync::atomic::Ordering::SeqCst) {
            note(b"HOST recovering-fault enter\n");
            sleep_ms(150);
            libc::mprotect(addr as *mut _, 4096, libc::PROT_READ | libc::PROT_WRITE);
            note(b"HOST recovering-fault done\n");
        } else {
            note(b"HOST fatal-fault enter\n");
            sleep_ms(600);
            decline();
            note(b"HOST fatal-fault declined\n");
        }
    }
}

/// A host that gives up on faults it does not own after a moment (so the default
/// action is back for EVERY thread) but takes a while to leave its handler, while
/// its own page's recovery, already in flight, finishes in between.
extern "C" fn lingering_host(_: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    // SAFETY: async-signal-safe calls on a page this process mapped.
    unsafe {
        let addr = (*info).si_addr() as usize & !4095;
        if addr == PAGE.load(std::sync::atomic::Ordering::SeqCst) {
            sleep_ms(50);
            libc::mprotect(addr as *mut _, 4096, libc::PROT_READ | libc::PROT_WRITE);
        } else {
            sleep_ms(30);
            decline();
            sleep_ms(100);
        }
    }
}

/// A host like Rust's own stack-overflow handler: recovers nothing it does not
/// own and ends the process with `abort()`.
extern "C" fn aborting_host(_: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    // SAFETY: async-signal-safe calls on a page this process mapped.
    unsafe {
        let addr = (*info).si_addr() as usize & !4095;
        if addr == PAGE.load(std::sync::atomic::Ordering::SeqCst) {
            sleep_ms(400);
            libc::mprotect(addr as *mut _, 4096, libc::PROT_READ | libc::PROT_WRITE);
        } else {
            libc::abort();
        }
    }
}

/// A host that, while recovering its guard-page fault, is sent a SIGABRT the way
/// `kill` delivers one (`si_code == SI_USER`). The kernel only lets a thread forge
/// that for ITSELF, hence a handler that signals its own thread: the same thing a
/// `kill` from a supervisor does when it happens to be taken by a thread that is
/// inside a host handler.
#[cfg(any(target_os = "linux", target_os = "android"))]
extern "C" fn kill_sending_host(_: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    // SAFETY: async-signal-safe syscalls on a page this process mapped.
    unsafe {
        let addr = (*info).si_addr() as usize & !4095;
        if addr == PAGE.load(std::sync::atomic::Ordering::SeqCst) {
            let mut si: libc::siginfo_t = std::mem::zeroed();
            si.si_signo = libc::SIGABRT;
            si.si_code = libc::SI_USER;
            libc::syscall(
                libc::SYS_rt_tgsigqueueinfo,
                libc::getpid() as libc::c_long,
                libc::syscall(libc::SYS_gettid) as libc::c_long,
                libc::SIGABRT as libc::c_long,
                &si as *const libc::siginfo_t,
            );
            // Reached only if the process lives: the host then recovers.
            libc::mprotect(addr as *mut _, 4096, libc::PROT_READ | libc::PROT_WRITE);
        } else {
            libc::abort();
        }
    }
}

/// What a host installed AFTER the SDK saw as the previous handler (the SDK's).
static CHAIN_PREV: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A well-behaved host installed on top of the SDK: recovers its own faults and
/// passes everything else down the chain.
extern "C" fn chaining_host(sig: libc::c_int, info: *mut libc::siginfo_t, uc: *mut libc::c_void) {
    // SAFETY: async-signal-safe calls; `CHAIN_PREV` holds the SA_SIGINFO handler
    // that was installed before this one.
    unsafe {
        let addr = (*info).si_addr() as usize & !4095;
        if addr == PAGE.load(std::sync::atomic::Ordering::SeqCst) {
            libc::mprotect(addr as *mut _, 4096, libc::PROT_READ | libc::PROT_WRITE);
        } else {
            let prev = CHAIN_PREV.load(std::sync::atomic::Ordering::SeqCst);
            let f: extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void) =
                std::mem::transmute(prev);
            f(sig, info, uc);
        }
    }
}

fn install_host_with(
    handler: extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void),
    extra_flags: libc::c_int,
) {
    // SAFETY: zeroed + filled sigaction.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handler as *const () as usize;
        sa.sa_flags = libc::SA_ONSTACK | libc::SA_SIGINFO | extra_flags;
        libc::sigemptyset(&mut sa.sa_mask);
        let mut old: libc::sigaction = std::mem::zeroed();
        libc::sigaction(libc::SIGSEGV, &sa, &mut old);
        CHAIN_PREV.store(old.sa_sigaction, std::sync::atomic::Ordering::SeqCst);
        // A protection fault is SIGBUS on some platforms (macOS).
        libc::sigaction(libc::SIGBUS, &sa, std::ptr::null_mut());
    }
}

fn install_host(sig: libc::c_int, siginfo: bool) {
    // SAFETY: zeroed + filled sigaction.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = if siginfo {
            recovering_host as *const () as usize
        } else {
            swallowing_host as *const () as usize
        };
        sa.sa_flags = libc::SA_ONSTACK | libc::SA_SIGINFO;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(sig, &sa, std::ptr::null_mut());
        // A protection fault is SIGBUS on some platforms (macOS).
        libc::sigaction(libc::SIGBUS, &sa, std::ptr::null_mut());
    }
}

fn guarded_page() -> *mut u8 {
    page_with(libc::PROT_NONE)
}

/// A mapped, readable page the host makes writable (a write barrier).
fn read_only_page() -> *mut u8 {
    page_with(libc::PROT_READ)
}

fn page_with(prot: libc::c_int) -> *mut u8 {
    // SAFETY: anonymous mapping.
    unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            4096,
            prot,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(p, libc::MAP_FAILED);
        PAGE.store(p as usize, std::sync::atomic::Ordering::SeqCst);
        p as *mut u8
    }
}

fn say(msg: &str) {
    println!("{msg}");
}

/// How many bytes the kernel's signal frame takes on THIS machine, measured by
/// delivering a signal on a known alternate stack and seeing how far down the
/// handler's locals sit. `AT_MINSIGSTKSZ` is no use for this: it is an upper bound
/// that includes state the thread may not be using (about 12 KiB with AMX on a
/// machine whose real frame is under 4 KiB), so a stack sized from it leaves far
/// more than intended.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn kernel_frame_bytes() -> usize {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static AT: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn probe(_: libc::c_int) {
        let here = 0u8;
        AT.store(std::ptr::addr_of!(here) as usize, Ordering::SeqCst);
    }
    std::thread::spawn(|| {
        // SAFETY: mmap/sigaltstack/sigaction with filled structs, on a thread of
        // its own so the caller's alternate stack is untouched.
        unsafe {
            let size = 128 * 1024;
            let p = libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(p, libc::MAP_FAILED);
            let st = libc::stack_t {
                ss_sp: p,
                ss_flags: 0,
                ss_size: size,
            };
            assert_eq!(libc::sigaltstack(&st, std::ptr::null_mut()), 0);
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = probe as *const () as usize;
            sa.sa_flags = libc::SA_ONSTACK;
            libc::sigemptyset(&mut sa.sa_mask);
            let mut old: libc::sigaction = std::mem::zeroed();
            libc::sigaction(libc::SIGUSR2, &sa, &mut old);
            libc::raise(libc::SIGUSR2);
            libc::sigaction(libc::SIGUSR2, &old, std::ptr::null_mut());
            let top = p as usize + size;
            AT.store(top - AT.load(Ordering::SeqCst), Ordering::SeqCst);
            libc::munmap(p, size);
        }
    })
    .join()
    .unwrap();
    AT.load(Ordering::SeqCst)
}

/// Run `f` on a spawned thread whose alternate signal stack holds `frames` kernel
/// signal frames (as measured on this machine, see [`kernel_frame_bytes`]) and
/// `extra` bytes more. What the handler has left after the FIRST frame is then
/// `extra` (plus `frames - 1` frames) on any CPU, not a figure that only holds on
/// one.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn on_alt_stack_of(frames: usize, extra: usize, f: impl FnOnce() + Send + 'static) {
    let frame = kernel_frame_bytes();
    std::thread::spawn(move || {
        // SAFETY: mmap/sigaltstack with filled structs; the mapping lives for the
        // rest of the (short-lived, child) process.
        unsafe {
            let size = frame * frames + extra;
            let p = libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(p, libc::MAP_FAILED);
            let st = libc::stack_t {
                ss_sp: p,
                ss_flags: 0,
                ss_size: size,
            };
            assert_eq!(libc::sigaltstack(&st, std::ptr::null_mut()), 0);
        }
        f();
    })
    .join()
    .unwrap();
}

fn child() {
    let Ok(kind) = std::env::var(KIND_ENV) else {
        return;
    };
    let marker = PathBuf::from(std::env::var(PATH_ENV).unwrap());
    match kind.as_str() {
        // Host handler installed BEFORE the SDK; faults repeatedly, then crashes for real.
        "recovered_then_fatal" => {
            install_host(libc::SIGSEGV, true);
            let _h = bugsee_native::install(marker.clone()).unwrap();
            for round in 1..=3 {
                let p = guarded_page();
                // SAFETY: deliberate fault the host recovers from.
                unsafe { std::ptr::write_volatile(p, 7) };
                say(&format!(
                    "RECOVERED {round} marker_present={}",
                    marker.exists()
                ));
            }
            // Not the host's page: the host declines, so this one is real.
            // SAFETY: deliberate null write.
            unsafe {
                std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1)
            };
        }
        // A signal that was only SENT, swallowed by the host's handler.
        "sent_and_swallowed" => {
            install_host(libc::SIGSEGV, false);
            let _h = bugsee_native::install(marker.clone()).unwrap();
            // SAFETY: raises a signal at ourselves.
            unsafe { libc::raise(libc::SIGSEGV) };
            say(&format!("SURVIVED marker_present={}", marker.exists()));
            // On a failure, which invocation left it (its `code=` tells).
            if let Ok(left) = std::fs::read_to_string(&marker) {
                say(&format!("LEFTOVER_MARKER {}", left.replace('\n', " | ")));
            }
            // And the SDK is still armed afterwards.
            // SAFETY: deliberate null write.
            unsafe {
                std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1)
            };
        }
        // A signal that was only SENT, swallowed by the host putting the default
        // action back (not by returning: that is "sent_and_swallowed").
        "sent_and_reset" | "sent_and_reset_reraised" => {
            RERAISE.store(
                kind == "sent_and_reset_reraised",
                std::sync::atomic::Ordering::SeqCst,
            );
            // SAFETY: zeroed + filled sigaction.
            unsafe {
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = resetting_host as *const () as usize;
                sa.sa_flags = libc::SA_ONSTACK | libc::SA_SIGINFO;
                libc::sigemptyset(&mut sa.sa_mask);
                libc::sigaction(libc::SIGSEGV, &sa, std::ptr::null_mut());
                libc::sigaction(libc::SIGBUS, &sa, std::ptr::null_mut());
            }
            let _h = bugsee_native::install(marker.clone()).unwrap();
            // SAFETY: raises a signal at ourselves.
            unsafe { libc::raise(libc::SIGSEGV) };
            say(&format!("SURVIVED marker_present={}", marker.exists()));
        }
        // The thread already has a SMALL alternate stack (Rust gives its threads
        // one sized for its own tiny handler). Unwinding in our handler must not
        // overflow it, or the crash arrives without frames.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        "small_altstack" => {
            // SAFETY: leaks an 8 KiB buffer as this thread's alternate stack.
            unsafe {
                let kb: usize = 8;
                let buf = Box::leak(vec![0u8; kb * 1024].into_boxed_slice());
                let st = libc::stack_t {
                    ss_sp: buf.as_mut_ptr().cast(),
                    ss_flags: 0,
                    ss_size: buf.len(),
                };
                assert_eq!(libc::sigaltstack(&st, std::ptr::null_mut()), 0);
            }
            let _h = bugsee_native::install(marker.clone()).unwrap();
            // SAFETY: deliberate null write.
            unsafe {
                std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1)
            };
        }
        // Two threads fault at once: one the host recovers from slowly, one it
        // never will. The recovery must not delete the other thread's marker.
        "racing_threads" => {
            install_host_with(slow_host, 0);
            let _h = bugsee_native::install(marker.clone()).unwrap();
            let p = guarded_page() as usize;
            let recovered = std::thread::spawn(move || {
                note(b"THREAD about to fault\n");
                // SAFETY: deliberate fault the host recovers from.
                unsafe { std::ptr::write_volatile(p as *mut u8, 7) };
                note(b"THREAD resumed\n");
            });
            std::thread::sleep(std::time::Duration::from_millis(50));
            note(b"MAIN about to write null\n");
            // SAFETY: deliberate null write; nobody recovers it.
            unsafe {
                std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1)
            };
            let _ = recovered.join();
        }
        // The same race the other way round: the fatal fault comes FIRST and the
        // one the host recovers from arrives while it is still being handled.
        "racing_fatal_first" => {
            install_host_with(slow_host, 0);
            let _h = bugsee_native::install(marker.clone()).unwrap();
            let p = guarded_page() as usize;
            let recovered = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(100));
                // SAFETY: deliberate fault the host recovers from.
                unsafe { std::ptr::write_volatile(p as *mut u8, 7) };
            });
            // SAFETY: deliberate null write; nobody recovers it.
            unsafe {
                std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1)
            };
            let _ = recovered.join();
        }
        // The fatal fault gets the default action back for EVERY thread while a
        // slower recovery on another thread is still finishing: that recovery must
        // not be taken for a second fatal fault and replace the report.
        "fatal_then_slow_recovery" => {
            install_host_with(lingering_host, 0);
            let _h = bugsee_native::install(marker.clone()).unwrap();
            let p = guarded_page() as usize;
            let recovered = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(10));
                // SAFETY: deliberate fault the host recovers from.
                unsafe { std::ptr::write_volatile(p as *mut u8, 7) };
            });
            // SAFETY: deliberate null write; nobody recovers it.
            unsafe {
                std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1)
            };
            let _ = recovered.join();
        }
        // The same race, but the recovered fault is a write barrier: a mapped
        // read-only page the host makes writable (readable before and after).
        "fatal_then_slow_write_barrier" => {
            install_host_with(lingering_host, 0);
            let _h = bugsee_native::install(marker.clone()).unwrap();
            let p = read_only_page() as usize;
            let recovered = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(10));
                // SAFETY: deliberate fault the host recovers from.
                unsafe { std::ptr::write_volatile(p as *mut u8, 7) };
            });
            // SAFETY: deliberate null write; nobody recovers it.
            unsafe {
                std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1)
            };
            let _ = recovered.join();
        }
        // The inverse: the write barrier is FIRST in flight (it owns the header)
        // and a fatal fault elsewhere puts the default back before it returns.
        "write_barrier_then_fatal" => {
            install_host_with(lingering_host, 0);
            let _h = bugsee_native::install(marker.clone()).unwrap();
            let p = read_only_page() as usize;
            let barrier = std::thread::spawn(move || {
                // SAFETY: deliberate fault the host recovers from.
                unsafe { std::ptr::write_volatile(p as *mut u8, 7) };
            });
            std::thread::sleep(std::time::Duration::from_millis(20));
            // SAFETY: deliberate null write; nobody recovers it.
            unsafe {
                std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1)
            };
            let _ = barrier.join();
        }
        // The fault the host aborts on is NOT the first one in flight (another
        // thread's recovery is still going): its report must still be completed.
        "second_in_flight_abort" => {
            install_host_with(aborting_host, 0);
            let _h = bugsee_native::install(marker.clone()).unwrap();
            let p = guarded_page() as usize;
            let recovered = std::thread::spawn(move || {
                // SAFETY: deliberate fault the host recovers from, slowly.
                unsafe { std::ptr::write_volatile(p as *mut u8, 7) };
            });
            std::thread::sleep(std::time::Duration::from_millis(60));
            // SAFETY: deliberate null write; the host aborts on it.
            unsafe {
                std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1)
            };
            let _ = recovered.join();
        }
        // The host aborts from inside its handler on a SPAWNED thread, which keeps the
        // small alternate stack Rust gave it: the nested SIGABRT frame must still fit.
        "spawned_thread_abort" => {
            install_host_with(aborting_host, 0);
            let _h = bugsee_native::install(marker.clone()).unwrap();
            // Sets the page the host recovers; the null write is not it, so it aborts.
            guarded_page();
            // A small alternate stack of KNOWN size, like Rust's on a spawned thread
            // but not CPU-dependent: room for the nested SIGABRT's kernel frame and
            // an unoptimised handler, not for much more. (Rust's own 8 KiB cannot
            // hold two kernel frames on an AVX-512 machine at all.)
            let abort_here = || {
                // SAFETY: deliberate null write; the host aborts on it.
                unsafe {
                    std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1)
                };
            };
            #[cfg(any(target_os = "linux", target_os = "android"))]
            on_alt_stack_of(2, 12 * 1024, abort_here);
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            std::thread::spawn(abort_here).join().unwrap();
        }
        // A thread whose alternate stack is too small for the unwinder (what an
        // AVX-512 kernel frame leaves on Rust's 8 KiB one): a fault the host
        // RECOVERS from must still be recovered, not turned into a crash by an early
        // unwind that overflows.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        "tiny_altstack_recovered" => {
            install_host_with(recovering_host, 0);
            let _h = bugsee_native::install(marker.clone()).unwrap();
            let p = guarded_page() as usize;
            on_alt_stack_of(1, 7 * 1024, move || {
                // SAFETY: deliberate fault the host recovers from.
                unsafe { std::ptr::write_volatile(p as *mut u8, 7) };
            });
            say(&format!("SURVIVED marker_present={}", marker.exists()));
        }
        // No host at all, on a stack too small to unwind on: the report must still
        // carry frames (the unwind runs on the SDK's own stack), and the process
        // dies of the fault's own signal.
        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        "tiny_altstack_fatal" => {
            #[inline(never)]
            fn level_c() {
                // SAFETY: deliberate null write nobody recovers.
                unsafe {
                    std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1)
                };
            }
            // Each level is padded after its call, so the levels are far apart and a
            // return address falls inside exactly one of them.
            #[inline(never)]
            fn level_b() {
                level_c();
                // SAFETY: only nops.
                unsafe { core::arch::asm!(".rept 1024", "nop", ".endr") };
            }
            #[inline(never)]
            fn level_a() {
                level_b();
                // SAFETY: only nops.
                unsafe { core::arch::asm!(".rept 1024", "nop", ".endr") };
            }
            let _h = bugsee_native::install(marker.clone()).unwrap();
            // Where each level lives, so the test can tell frames in the interrupted
            // code's callers from frames that are the SDK's own.
            say(&format!(
                "ADDR b={:#x} a={:#x}",
                level_b as *const () as usize, level_a as *const () as usize
            ));
            on_alt_stack_of(1, 7 * 1024, level_a);
        }
        // A SIGABRT with `si_code == SI_USER` (what `kill` delivers) reaching a thread
        // that is inside a host handler is a crash of its own, not that host's abort.
        // The host forges it at its own thread, so delivery is deterministic: no other
        // thread is involved and no signal mask is set up.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        "sent_abort_during_recovery" => {
            install_host_with(kill_sending_host, 0);
            let _h = bugsee_native::install(marker.clone()).unwrap();
            let p = guarded_page();
            // SAFETY: deliberate fault; the host handler is sent a SIGABRT (as `kill`
            // would deliver it) while it is recovering.
            unsafe { std::ptr::write_volatile(p, 7) };
            say("SURVIVED");
        }
        // A SIGABRT sent to the faulting thread with `pthread_kill` while its host
        // handler is recovering looks exactly like the host's own `abort()`. The
        // process must still end of SIGABRT, not carry on once the host recovers.
        "pthread_killed_abort_during_recovery" => {
            install_host_with(aborting_host, 0);
            let _h = bugsee_native::install(marker.clone()).unwrap();
            let p = guarded_page();
            // SAFETY: the id of this (the installing) thread, which the helper
            // signals while it is inside the host handler below.
            let me = unsafe { libc::pthread_self() } as usize;
            let helper = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(60));
                // SAFETY: signals the thread that is inside the host handler.
                unsafe { libc::pthread_kill(me as libc::pthread_t, libc::SIGABRT) };
            });
            // SAFETY: deliberate fault the host recovers from, slowly.
            unsafe { std::ptr::write_volatile(p, 7) };
            let _ = helper.join();
            say("SURVIVED");
        }
        // A host whose handler is one-shot (`SA_RESETHAND`): the kernel would reset
        // it before running it, and so must the SDK when it calls it.
        "one_shot_host" => {
            install_host_with(log_and_return, libc::SA_RESETHAND);
            let _h = bugsee_native::install(marker.clone()).unwrap();
            // SAFETY: deliberate null write; the host only logs it.
            unsafe {
                std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1)
            };
        }
        // The same one-shot logger, but the fault is a WRITE to a mapped read-only
        // page: the address stays readable, so "unreadable" cannot be what tells
        // that the host did nothing.
        "one_shot_readonly" => {
            install_host_with(log_and_return, libc::SA_RESETHAND);
            let _h = bugsee_native::install(marker.clone()).unwrap();
            // SAFETY: an anonymous read-only page, written on purpose.
            unsafe {
                let p = libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                );
                assert_ne!(p, libc::MAP_FAILED);
                std::ptr::write_volatile(p as *mut u8, 1);
            }
        }
        // The host installs itself AFTER the SDK, recovers its own faults, and
        // passes every other fault down the chain.
        "host_after_sdk" => {
            let _h = bugsee_native::install(marker.clone()).unwrap();
            install_host_with(chaining_host, 0);
            for round in 1..=3 {
                let p = guarded_page();
                // SAFETY: deliberate fault the host recovers from.
                unsafe { std::ptr::write_volatile(p, 7) };
                say(&format!(
                    "RECOVERED {round} marker_present={}",
                    marker.exists()
                ));
            }
            // SAFETY: deliberate null write.
            unsafe {
                std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1)
            };
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        "thread_altstack" => {
            let _h = bugsee_native::install(marker.clone()).unwrap();
            let kb: usize = 12;
            std::thread::spawn(move || {
                // SAFETY: leaks a buffer as this thread's alternate stack.
                unsafe {
                    let buf = Box::leak(vec![0u8; kb * 1024].into_boxed_slice());
                    let st = libc::stack_t {
                        ss_sp: buf.as_mut_ptr().cast(),
                        ss_flags: 0,
                        ss_size: buf.len(),
                    };
                    assert_eq!(libc::sigaltstack(&st, std::ptr::null_mut()), 0);
                    std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1);
                }
            })
            .join()
            .unwrap();
        }
        other => panic!("unknown kind {other}"),
    }
    std::process::exit(0);
}

fn run(kind: &str, test: &str) -> (std::process::Output, String) {
    let dir = std::env::temp_dir().join(format!("bugsee-coexist-{kind}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("crash_info.bgsfile");
    let child = Command::new(std::env::current_exe().unwrap())
        .args([test, "--exact", "--nocapture"])
        .env(KIND_ENV, kind)
        .env(PATH_ENV, &marker)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id() as libc::pid_t;
    // A hung child (a handler that retriggers into itself) must fail the test,
    // not hang the suite.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    let out = match rx.recv_timeout(std::time::Duration::from_secs(30)) {
        Ok(out) => out.unwrap(),
        Err(_) => {
            // SAFETY: kills the child we spawned.
            unsafe { libc::kill(pid, libc::SIGKILL) };
            // What it printed before it stopped says how far it got.
            let seen = rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .ok()
                .and_then(|o| o.ok())
                .map(|o| {
                    format!(
                        "stdout={:?} stderr={:?}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr)
                    )
                })
                .unwrap_or_default();
            let left = std::fs::read_to_string(&marker).unwrap_or_default();
            panic!("{kind}: the child hung; {seen}; crash_info.bgsfile={left:?}");
        }
    };
    let written = std::fs::read_to_string(&marker).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    (out, written)
}

#[test]
fn a_fault_the_host_recovers_leaves_no_marker_and_the_sdk_stays_armed() {
    child();
    let (out, marker) = run(
        "recovered_then_fatal",
        "a_fault_the_host_recovers_leaves_no_marker_and_the_sdk_stays_armed",
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    for round in 1..=3 {
        assert!(
            stdout.contains(&format!("RECOVERED {round} marker_present=false")),
            "round {round}: a recovered fault must leave no marker; stdout={stdout}"
        );
    }
    assert!(
        matches!(out.status.signal(), Some(libc::SIGSEGV | libc::SIGBUS)),
        "{:?}",
        out.status
    );
    assert!(
        marker.contains("signal=11"),
        "real crash recorded: {marker:?}"
    );
    assert!(
        marker.contains("address=0x0\n"),
        "the REAL fault (null), not a recovered one: {marker:?}"
    );
}

#[test]
fn a_sent_signal_swallowed_by_the_host_leaves_no_marker() {
    child();
    let (out, marker) = run(
        "sent_and_swallowed",
        "a_sent_signal_swallowed_by_the_host_leaves_no_marker",
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("SURVIVED marker_present=false"),
        "stdout={stdout}"
    );
    assert!(
        matches!(out.status.signal(), Some(libc::SIGSEGV | libc::SIGBUS)),
        "{:?}",
        out.status
    );
    assert!(marker.contains("address=0x0\n"), "{marker:?}");
}

// Not Apple x86_64: the saved exception state cannot prove a signal was sent there
// (see `is_sent`), so that swallowed signal keeps its marker.
#[cfg(not(all(target_vendor = "apple", target_arch = "x86_64")))]
#[test]
fn a_sent_signal_the_host_swallows_by_resetting_the_default_leaves_no_marker() {
    child();
    let (out, marker) = run(
        "sent_and_reset",
        "a_sent_signal_the_host_swallows_by_resetting_the_default_leaves_no_marker",
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("SURVIVED marker_present=false"),
        "stdout={stdout} marker={marker:?}"
    );
    assert!(out.status.success(), "{:?}", out.status);
}

// The same host also sends the signal again under the default action: that ends
// the process, so it is a crash and keeps its report.
#[cfg(not(all(target_vendor = "apple", target_arch = "x86_64")))]
#[test]
fn a_sent_signal_the_host_resets_and_sends_again_is_still_reported() {
    child();
    let (out, marker) = run(
        "sent_and_reset_reraised",
        "a_sent_signal_the_host_resets_and_sends_again_is_still_reported",
    );
    assert!(
        matches!(out.status.signal(), Some(libc::SIGSEGV | libc::SIGBUS)),
        "{:?}",
        out.status
    );
    assert!(marker.contains("signal=11"), "{marker:?}");
}

// Linux/Android only: macOS refuses an alternate stack under 32 KiB, and its
// handler walks frame pointers from the signal context in a few reads anyway.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_small_existing_alternate_stack_still_yields_frames() {
    child();
    let (out, marker) = run(
        "small_altstack",
        "a_small_existing_alternate_stack_still_yields_frames",
    );
    assert!(
        matches!(out.status.signal(), Some(libc::SIGSEGV | libc::SIGBUS)),
        "{:?}",
        out.status
    );
    assert!(marker.contains("signal=11"), "{marker:?}");
    assert!(
        marker.contains("frame=0x"),
        "the handler must not overflow a small alternate stack: {marker:?}"
    );
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_thread_with_a_tiny_alternate_stack_still_yields_frames() {
    child();
    // Rust gives every thread an alternate stack sized for its own small handler.
    let (out, marker) = run(
        "thread_altstack",
        "a_thread_with_a_tiny_alternate_stack_still_yields_frames",
    );
    assert!(
        matches!(out.status.signal(), Some(libc::SIGSEGV | libc::SIGBUS)),
        "{:?}",
        out.status
    );
    assert!(marker.contains("signal=11"), "{marker:?}");
    assert!(
        marker.contains("frame=0x"),
        "unwinding must fit a small thread alternate stack: {marker:?}"
    );
}

#[test]
fn recovering_one_threads_fault_does_not_delete_another_threads_marker() {
    child();
    let (out, marker) = run(
        "racing_threads",
        "recovering_one_threads_fault_does_not_delete_another_threads_marker",
    );
    assert!(
        matches!(out.status.signal(), Some(libc::SIGSEGV | libc::SIGBUS)),
        "{:?}",
        out.status
    );
    assert!(
        marker.contains("address=0x0\n"),
        "the real crash's marker must survive the other thread's recovery: {marker:?}"
    );
    assert!(marker.contains("frame=0x"), "{marker:?}");
    // The interrupted PC is in the header AND is the first unwound frame: it must
    // be listed once.
    let frames: Vec<&str> = marker.lines().filter(|l| l.starts_with("frame=")).collect();
    assert!(frames.len() >= 2, "{marker:?}");
    assert_ne!(
        frames[0], frames[1],
        "the first frame is duplicated: {marker:?}"
    );
}

#[test]
fn a_fatal_fault_survives_a_later_fault_the_host_recovers() {
    child();
    let (out, marker) = run(
        "racing_fatal_first",
        "a_fatal_fault_survives_a_later_fault_the_host_recovers",
    );
    assert!(
        matches!(out.status.signal(), Some(libc::SIGSEGV | libc::SIGBUS)),
        "{:?}",
        out.status
    );
    assert!(
        marker.contains("address=0x0\n"),
        "a later recovered fault must neither overwrite nor delete the fatal one's marker: {marker:?}"
    );
    assert!(marker.contains("frame=0x"), "{marker:?}");
}

#[test]
fn a_recovery_finishing_after_a_fatal_fault_does_not_replace_its_report() {
    child();
    let (out, marker) = run(
        "fatal_then_slow_recovery",
        "a_recovery_finishing_after_a_fatal_fault_does_not_replace_its_report",
    );
    assert!(
        matches!(out.status.signal(), Some(libc::SIGSEGV | libc::SIGBUS)),
        "{:?}",
        out.status
    );
    assert!(
        marker.contains("address=0x0\n"),
        "the fatal fault's report must be the one left: {marker:?}"
    );
    assert!(marker.contains("frame=0x"), "{marker:?}");
}

#[test]
fn a_write_barrier_recovery_finishing_after_a_fatal_fault_does_not_replace_its_report() {
    child();
    let (out, marker) = run(
        "fatal_then_slow_write_barrier",
        "a_write_barrier_recovery_finishing_after_a_fatal_fault_does_not_replace_its_report",
    );
    assert!(
        matches!(out.status.signal(), Some(libc::SIGSEGV | libc::SIGBUS)),
        "{:?}",
        out.status
    );
    assert!(
        marker.contains("address=0x0\n"),
        "the fatal fault's report must be the one left: {marker:?}"
    );
    assert!(marker.contains("frame=0x"), "{marker:?}");
}

#[test]
fn a_first_in_flight_write_barrier_is_not_reported_as_the_crash() {
    child();
    let (out, marker) = run(
        "write_barrier_then_fatal",
        "a_first_in_flight_write_barrier_is_not_reported_as_the_crash",
    );
    assert!(
        matches!(out.status.signal(), Some(libc::SIGSEGV | libc::SIGBUS)),
        "{:?}",
        out.status
    );
    assert!(
        marker.contains("address=0x0\n"),
        "the fatal fault's report must be the one left: {marker:?}"
    );
    assert!(marker.contains("frame=0x"), "{marker:?}");
}

#[test]
fn a_host_aborting_inside_its_handler_on_a_spawned_thread_keeps_the_report() {
    child();
    let (out, marker) = run(
        "spawned_thread_abort",
        "a_host_aborting_inside_its_handler_on_a_spawned_thread_keeps_the_report",
    );
    assert!(marker.contains("address=0x0\n"), "{marker:?}");
    assert!(marker.contains("frame=0x"), "{marker:?} {:?}", out.status);
    assert_eq!(
        out.status.signal(),
        Some(libc::SIGABRT),
        "{marker:?} {:?}",
        out.status
    );
}

// A handler that has too little alternate stack left to unwind must not try: a
// recoverable fault is recovered and the process carries on. (The alternate
// stack leaves the handler itself room: an unoptimised handler needs about
// 4.5 KiB, so this is the window between that and the 8 KiB unwind floor.)
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_fault_the_host_recovers_survives_on_a_tiny_alternate_stack() {
    child();
    let (out, _marker) = run(
        "tiny_altstack_recovered",
        "a_fault_the_host_recovers_survives_on_a_tiny_alternate_stack",
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("SURVIVED marker_present=false"),
        "{stdout} {:?}",
        out.status
    );
}

// ... and a fatal fault there still gets its frames, unwound on the SDK's own stack.
// Only where the pivot exists; elsewhere a too-small stack keeps the PC alone.
//
// The frames must continue into the interrupted code's CALLERS: that is what
// proves the switch's CFI hands the unwinder back to the original stack. A count
// would not (the fallback for a walk that never reaches the interrupted PC
// appends the unwinder's own frames and satisfies any count).
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn a_fatal_fault_on_a_tiny_alternate_stack_still_yields_frames() {
    child();
    let (out, marker) = run(
        "tiny_altstack_fatal",
        "a_fatal_fault_on_a_tiny_alternate_stack_still_yields_frames",
    );
    assert!(
        matches!(out.status.signal(), Some(libc::SIGSEGV | libc::SIGBUS)),
        "{marker:?} {:?}",
        out.status
    );
    assert!(marker.contains("address=0x0\n"), "{marker:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let addr_of = |key: &str| -> usize {
        let tail = stdout
            .split(&format!("{key}=0x"))
            .nth(1)
            .unwrap_or_else(|| panic!("no {key} in {stdout}"));
        let hex: String = tail.chars().take_while(char::is_ascii_hexdigit).collect();
        usize::from_str_radix(&hex, 16).unwrap()
    };
    let (b, a) = (addr_of("b"), addr_of("a"));
    let frames: Vec<usize> = marker
        .lines()
        .filter_map(|l| l.strip_prefix("frame=0x"))
        .map(|h| usize::from_str_radix(h, 16).unwrap())
        .collect();
    // A return address into a level lies just after its start (the padding keeps
    // the levels at least 1 KiB apart). The first frame is the interrupted PC (in `level_c`,
    // which may sit right after the others), so only the frames after it count, and
    // `level_b`'s return address must come before `level_a`'s.
    let within = |f: usize, start: usize| f > start && f < start + 256;
    let callers = &frames[1.min(frames.len())..];
    let pos_b = callers.iter().position(|&f| within(f, b));
    let pos_a = callers.iter().position(|&f| within(f, a));
    assert!(
        matches!((pos_b, pos_a), (Some(x), Some(y)) if x < y),
        "frames did not reach the interrupted code's callers: {marker:?} {stdout}"
    );
}

#[test]
fn an_abort_from_inside_a_host_completes_the_report_even_when_not_first_in_flight() {
    child();
    let (out, marker) = run(
        "second_in_flight_abort",
        "an_abort_from_inside_a_host_completes_the_report_even_when_not_first_in_flight",
    );
    assert_eq!(out.status.signal(), Some(libc::SIGABRT), "{:?}", out.status);
    assert!(
        marker.contains("address=0x0\n"),
        "the aborting fault, not the other thread's recovery, is what died: {marker:?}"
    );
    assert!(marker.contains("frame=0x"), "{marker:?}");
}

// Linux only: elsewhere a signal that was sent cannot be told from one that was raised.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_sent_abort_during_a_recovery_is_reported_as_the_abort() {
    child();
    let (out, marker) = run(
        "sent_abort_during_recovery",
        "a_sent_abort_during_a_recovery_is_reported_as_the_abort",
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("SURVIVED"),
        "the abort was swallowed: {stdout}"
    );
    assert_eq!(out.status.signal(), Some(libc::SIGABRT), "{:?}", out.status);
    assert!(marker.contains("signal=6\n"), "{marker:?}");
    // Header only: the first frame is the PC in the header. Unwinding from inside a
    // host handler (possibly on a small alternate stack) is what could re-fault and
    // end the process of SIGSEGV, so nothing is unwound here.
    assert_eq!(marker.matches("frame=0x").count(), 1, "{marker:?}");
}

#[test]
fn a_thread_directed_abort_during_a_recovery_still_ends_the_process() {
    child();
    let (out, _marker) = run(
        "pthread_killed_abort_during_recovery",
        "a_thread_directed_abort_during_a_recovery_still_ends_the_process",
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("SURVIVED"),
        "the abort was swallowed: {stdout}"
    );
    assert_eq!(out.status.signal(), Some(libc::SIGABRT), "{:?}", out.status);
}

#[test]
fn a_one_shot_logging_host_does_not_make_the_crash_loop() {
    child();
    let (out, marker) = run(
        "one_shot_host",
        "a_one_shot_logging_host_does_not_make_the_crash_loop",
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let calls = stdout.matches("HOST_LOGGED").count();
    // Linux reports SA_RESETHAND, so the handler is called once, as the kernel
    // would have it. macOS does not report it: the SDK cannot know the host is
    // one-shot, notices that the same fault keeps coming back unfixed, and ends
    // the process after a few calls instead of looping forever.
    #[cfg(not(target_vendor = "apple"))]
    assert_eq!(calls, 1, "a one-shot handler runs once: {stdout}");
    #[cfg(target_vendor = "apple")]
    assert!(
        (1..=3).contains(&calls),
        "the loop must end quickly: {stdout}"
    );
    assert!(
        matches!(out.status.signal(), Some(libc::SIGSEGV | libc::SIGBUS)),
        "{:?}",
        out.status
    );
    assert!(marker.contains("address=0x0\n"), "{marker:?}");
    assert!(marker.contains("frame=0x"), "{marker:?}");
}

#[test]
fn a_one_shot_logging_host_does_not_loop_on_a_read_only_page_either() {
    child();
    let (out, marker) = run(
        "one_shot_readonly",
        "a_one_shot_logging_host_does_not_loop_on_a_read_only_page_either",
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let calls = stdout.matches("HOST_LOGGED").count();
    #[cfg(not(target_vendor = "apple"))]
    assert_eq!(calls, 1, "a one-shot handler runs once: {stdout}");
    #[cfg(target_vendor = "apple")]
    assert!((1..=16).contains(&calls), "the loop must end: {stdout}");
    assert!(
        matches!(out.status.signal(), Some(libc::SIGSEGV | libc::SIGBUS)),
        "{:?}",
        out.status
    );
    assert!(marker.contains("signal=11"), "{marker:?}");
}

#[test]
fn a_host_installed_after_the_sdk_recovers_quietly_and_passes_the_rest_down() {
    child();
    let (out, marker) = run(
        "host_after_sdk",
        "a_host_installed_after_the_sdk_recovers_quietly_and_passes_the_rest_down",
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    for round in 1..=3 {
        assert!(
            stdout.contains(&format!("RECOVERED {round} marker_present=false")),
            "round {round}: stdout={stdout}"
        );
    }
    assert!(
        matches!(out.status.signal(), Some(libc::SIGSEGV | libc::SIGBUS)),
        "{:?}",
        out.status
    );
    assert!(marker.contains("address=0x0\n"), "{marker:?}");
    assert!(
        marker.contains("frame=0x"),
        "a fault the host declines still gets a full report: {marker:?}"
    );
}
