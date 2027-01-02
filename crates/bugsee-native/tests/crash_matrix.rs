//
//  crash_matrix.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The fatal-crash matrix: every way a process realistically dies from a fault,
//! each in its own child process, each asserting the marker a next launch would
//! recover from.
//!
//! `crash_subprocess.rs` covers the plain null dereference on all platforms.
//! This file widens it to the cases that distinguish a robust handler from one
//! that merely works on the happy path — stack overflow (the handler runs with
//! almost no stack), a crash off the main thread, and the rest of the fatal
//! signals — and pins that the recorded stack STARTS AT THE CRASH SITE rather
//! than inside the handler.

#![cfg(unix)]

use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::Command;

mod common;

const KIND_ENV: &str = "BUGSEE_CRASH_KIND";
const PATH_ENV: &str = "BUGSEE_CRASH_MARKER";
/// The name of the worker thread the `*_thread` cases fault on (short enough for
/// every platform's thread-name limit).
const WORKER_NAME: &str = "matrix-worker";

/// The function the deliberate fault happens in. Never inlined, so its address
/// bounds the crash site for the first-frame assertion.
#[inline(never)]
fn fault_null() {
    // SAFETY: deliberately faulting.
    unsafe { std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1) }
}

/// A real illegal-instruction fault. (Not `raise(SIGILL)`: that is a sent
/// signal, which the SDK does not report as an illegal-instruction fault where it
/// can tell, and which a host that swallows it survives. Apple x86_64 cannot tell
/// it from a fault.)
#[inline(never)]
fn fault_illegal_instruction() {
    // SAFETY: deliberately faulting.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        std::arch::asm!("ud2");
        #[cfg(target_arch = "aarch64")]
        std::arch::asm!("udf #0");
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        libc::raise(libc::SIGILL);
    }
}

/// A real integer divide-by-zero. Only x86 traps on it; aarch64 returns 0.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn fault_divide_by_zero() {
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
#[cfg(not(target_arch = "x86_64"))]
fn fault_divide_by_zero() {
    unreachable!("no trapping integer divide on this architecture");
}

/// Unbounded recursion with a frame big enough to exhaust the stack quickly.
#[inline(never)]
#[allow(unconditional_recursion)]
fn recurse(n: u64) -> u64 {
    let pad = [n as u8; 256];
    std::hint::black_box(&pad);
    recurse(n + 1) + pad[0] as u64
}

/// `(address of the crash function, size to allow for it)` printed by the child
/// so the parent can check the first recorded frame lies inside it.
fn crash_fn(kind: &str) -> Option<usize> {
    match kind {
        "segv"
        | "segv_thread"
        | "segv_small_altstack"
        | "segv_small_altstack_host"
        | "segv_small_altstack_two_threads" => Some(fault_null as fn() as usize),
        "stack_overflow"
        | "stack_overflow_thread"
        | "stack_overflow_foreign_thread"
        | "stack_overflow_small_altstack"
        | "stack_overflow_small_altstack_no_abrt" => Some(recurse as fn(u64) -> u64 as usize),
        _ => None,
    }
}

fn run_as_child_if_requested() {
    let Ok(kind) = std::env::var(KIND_ENV) else {
        return;
    };
    let marker = std::env::var(PATH_ENV).expect("marker path");
    if kind == "ro_write_barrier"
        || kind == "ro_fixed_leaves_default"
        || kind == "ro_fixed_leaves_default_again"
    {
        install_fixing_host(kind != "ro_write_barrier");
    }
    // A write barrier: the host fixes the page each time and keeps its handler.
    if kind == "barrier_paced" {
        install_fixing_host(false);
    }
    // A host that takes longer than the pause that breaks a run, and does nothing.
    if kind == "loop_slow_host" {
        install_idle_host(600);
    }
    if kind == "loop_ro" || kind == "loop_slow_handler_above" {
        install_idle_host(0);
    }
    match kind.as_str() {
        // A one-shot host that fixes the page, and one that gives the fault up.
        "ro_one_shot_fixes" | "ro_one_shot_second_fault" | "ro_one_shot_after_restart" => {
            install_host(true, 0, false, true)
        }
        "ro_one_shot_spent_in_flight" => install_host(true, 10_000, false, true),
        "ro_one_shot_gives_up" => install_host(false, 0, false, true),
        // A host that fixes the page and leaves the default action, as a slow one too.
        "ro_reinstall_stale_record" => install_host(true, 0, true, false),
        "ro_reinstall_in_flight" => install_host(true, 10_000, true, false),
        // A host that gives the fault up (default action left, page not fixed).
        "ro_default_put_back_meanwhile"
        | "ro_undo_of_another_thread"
        | "ro_undo_after_the_check" => install_host(false, 0, true, false),
        _ => {}
    }
    if kind == "ro_slow_host_called_once" {
        // A host that takes longer than the window (here 200 ms, well under its 300 ms,
        // and far enough over a loaded machine's scheduling) must not use it up.
        install_counting_giving_up_host(300, false);
    }
    if kind == "ro_host_raises" {
        install_counting_giving_up_host(0, true);
    }
    if kind == "ro_host_called_once" {
        install_counting_giving_up_host(0, false);
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if kind == "host_handler" {
        install_host_segv_handler(false, 0);
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if kind == "segv_small_altstack_host" {
        install_host_segv_handler(true, 0);
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if kind == "segv_small_altstack_exhausted" {
        install_host_segv_handler(true, RING_SLOTS_PLUS_TWO);
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if kind == "nested_sent_bus" || kind == "nested_sent_abort" {
        install_swallowing_hosts();
        send_on_begin(if kind == "nested_sent_bus" {
            libc::SIGBUS
        } else {
            libc::SIGABRT
        });
    }
    // The two-fault cases need the test seams of the writer, which iOS has none of.
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    {
        if kind == "survived_fault_then_late_ill" || kind == "survived_fault_then_ill_at_once" {
            fn fix_the_page() {
                let p = PAGE.load(std::sync::atomic::Ordering::Acquire);
                // SAFETY: async-signal-safe.
                unsafe {
                    libc::mprotect(
                        p as *mut libc::c_void,
                        1,
                        libc::PROT_READ | libc::PROT_WRITE,
                    )
                };
            }
            // A host that gives the fault up on a page nothing can read, which is
            // decided fatal; the page is then mapped (as another thread might) while
            // the report is finished, so that the retry succeeds and the process lives.
            install_host(false, 0, true, false);
            bugsee_native::tap_reinstalled_for_test(fix_the_page);
        }
        if kind.starts_with("survived_abort_then_") {
            extern "C" fn swallow(_: libc::c_int) {}
            // SAFETY: a plain handler that does nothing, installed before the SDK's.
            unsafe { libc::signal(libc::SIGABRT, swallow as *const () as usize) };
        }
        if kind == "barrier_paced" {
            bugsee_native::set_repeat_gap_for_test(50);
        }
        // (Wide, so that a loaded machine does not make a pause of its own between
        // the return and the retry.)
        if kind == "loop_slow_host" || kind == "loop_slow_handler_above" {
            bugsee_native::set_repeat_gap_for_test(500);
        }
        // A run that never ends stops the child with a status of its own.
        if kind.starts_with("loop_") {
            counting_begin_sink();
        }
        if kind == "ro_slow_host_called_once" {
            bugsee_native::set_given_up_window_for_test(200);
        }
        if kind == "ro_host_called_once" {
            // A retry on a loaded machine may come late: it is the host's count that
            // is tested, not the window.
            bugsee_native::set_given_up_window_for_test(5_000);
        }
        if kind == "ro_reinstall_stale_record"
            || kind == "ro_reinstall_in_flight"
            || kind == "ro_undo_of_another_thread"
            || kind == "ro_undo_after_the_check"
        {
            // A repeat on a loaded machine may be late: it is the installation that is
            // tested, not the window.
            bugsee_native::set_given_up_window_for_test(5_000);
        }
        if kind == "ro_default_put_back_meanwhile" {
            fn put_default_back() {
                // SAFETY: what another thread's host does, from the handler.
                unsafe {
                    libc::signal(libc::SIGSEGV, libc::SIG_DFL);
                    libc::signal(libc::SIGBUS, libc::SIG_DFL);
                }
            }
            bugsee_native::tap_given_up_noted_for_test(put_default_back);
        }
        if kind == "ro_undo_of_another_thread" || kind == "ro_undo_after_the_check" {
            bugsee_native::tap_given_up_noted_for_test(park_for_other_thread);
        }
        if kind == "ro_undo_after_the_check" {
            bugsee_native::tap_before_undo_for_test(wait_for_the_given_up_fault);
        }
        if kind == "ro_late_retry" {
            // No fault is taken for the retry of the one before: the bound is the run
            // of identical faults alone.
            bugsee_native::set_given_up_window_for_test(0);
            counting_begin_sink();
        }
        if kind == "second_fault_recovered_meanwhile" || kind == "second_fault_after_end" {
            // These two are about what a fault entering as the process dies finds once
            // the gate no longer holds it (a hold of a millisecond is none).
            bugsee_native::set_gate_wait_for_test(1);
        }
        if kind.starts_with("gate_") {
            install_giving_up_host(kind == "gate_host_reinstalls");
            setup_gate_case(&kind);
        }
        if kind == "second_fault_recovered_meanwhile" {
            install_recovering_hosts();
            tap_hold_first_flight_end();
        }
        if kind == "second_fault_after_end" {
            install_releasing_host();
            tap_second_fault_phases();
        }
        if kind == "second_fault_midwrite" || kind == "second_fault_replaces" {
            install_returning_host();
            if kind == "second_fault_midwrite" {
                bugsee_native::tap_header_written_for_test(kill_self);
            }
        }
    }
    if kind == "prepare_contract" {
        // Installs the handler itself, after the first case (see below).
        prepare_contract(PathBuf::from(marker));
        std::process::exit(0);
    }
    // With `SIGABRT` left out the host's own `abort()` is nobody's to report, so
    // the report must be complete before the host runs.
    let _handler = if kind.ends_with("_no_abrt") {
        bugsee_native::install_with(
            &*bugsee_native::default_backend(),
            bugsee_native::BackendConfig::new(PathBuf::from(marker.clone()))
                .with_crash_signals(bugsee_native::CrashSignals::SEGV),
        )
    } else {
        bugsee_native::install(PathBuf::from(marker.clone()))
    }
    .expect("install handler");
    if let Some(f) = crash_fn(&kind) {
        println!("CRASH_FN={f:#x}");
    }
    if kind == "loop_slow_handler_above" {
        install_slow_handler_above(600);
    }
    match kind.as_str() {
        "segv" => fault_null(),
        "segv_thread" => {
            std::thread::Builder::new()
                .name(WORKER_NAME.into())
                .spawn(fault_null)
                .unwrap()
                .join()
                .unwrap();
        }
        "stack_overflow" => {
            recurse(0);
        }
        "stack_overflow_thread" => {
            std::thread::Builder::new()
                .name(WORKER_NAME.into())
                .spawn(|| {
                    recurse(0);
                })
                .unwrap()
                .join()
                .unwrap();
        }
        "stack_overflow_foreign_thread" => {
            // A thread made by `pthread_create` directly, as C code or another
            // runtime would: it never goes through Rust's thread start, so it has
            // no alternate signal stack of its own until the SDK gives it one.
            extern "C" fn entry(_: *mut libc::c_void) -> *mut libc::c_void {
                assert!(bugsee_native::prepare_current_thread());
                recurse(0);
                std::ptr::null_mut()
            }
            // SAFETY: plain pthread_create/join with a valid out-pointer.
            unsafe {
                let mut t: libc::pthread_t = std::mem::zeroed();
                assert_eq!(
                    libc::pthread_create(&mut t, std::ptr::null(), entry, std::ptr::null_mut()),
                    0
                );
                libc::pthread_join(t, std::ptr::null_mut());
            }
        }
        "stack_overflow_unprepared_foreign_thread" => {
            extern "C" fn entry(_: *mut libc::c_void) -> *mut libc::c_void {
                recurse(0);
                std::ptr::null_mut()
            }
            // SAFETY: plain pthread_create/join with a valid out-pointer.
            unsafe {
                let mut t: libc::pthread_t = std::mem::zeroed();
                assert_eq!(
                    libc::pthread_create(&mut t, std::ptr::null(), entry, std::ptr::null_mut()),
                    0
                );
                libc::pthread_join(t, std::ptr::null_mut());
            }
        }
        // A spawned thread whose alternate signal stack is too small for the handler
        // to run on (what `std` gives every thread: 8 KiB, of which the kernel's own
        // signal frame takes several), however large the CPU's frame is.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        "segv_small_altstack" | "segv_small_altstack_host" => {
            on_small_altstack_thread(SPARE_FAULT, fault_null);
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        "stack_overflow_small_altstack" | "stack_overflow_small_altstack_no_abrt" => {
            on_small_altstack_thread(SPARE_OVERFLOW, || {
                recurse(0);
            });
        }
        // Several threads fault at the same moment, each on its own small stack.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        "segv_small_altstack_two_threads" => {
            let gate = std::sync::Arc::new(std::sync::Barrier::new(2));
            let hs: Vec<_> = (0..2)
                .map(|_| {
                    let gate = gate.clone();
                    std::thread::Builder::new()
                        .name(WORKER_NAME.into())
                        .spawn(move || {
                            small_altstack(SPARE_FAULT);
                            gate.wait();
                            fault_null();
                        })
                        .unwrap()
                })
                .collect();
            for h in hs {
                let _ = h.join();
            }
        }
        // More threads in the handler at once than the pivot ring has stacks, held
        // there by the host's handler: the extra ones fall back to the stack they
        // were entered on.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        "segv_small_altstack_exhausted" => {
            let spawn = || {
                std::thread::Builder::new()
                    .name(WORKER_NAME.into())
                    .spawn(|| {
                        small_altstack(SPARE_FAULT);
                        fault_null();
                    })
                    .unwrap()
            };
            // The ring's worth first, and the extra ones only once all of those are
            // inside the host's handler, so the first fault's header is on disk
            // before a thread that has no stack to pivot to can end the process.
            let mut hs: Vec<_> = (0..RING_SLOTS_PLUS_TWO - 2).map(|_| spawn()).collect();
            let mut full = false;
            for _ in 0..4000 {
                if HOST_ARRIVED.load(std::sync::atomic::Ordering::Acquire)
                    >= RING_SLOTS_PLUS_TWO - 2
                {
                    full = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            // Said only when the ring's worth really is inside the host's handler: the
            // test must not take an early `_exit(77)` of a handler that gave up
            // waiting for the rest for the case it is about.
            if full {
                println!("RING_FULL");
            }
            hs.extend((0..2).map(|_| spawn()));
            for h in hs {
                let _ = h.join();
            }
        }
        // A signal is SENT to a thread (as `pthread_kill` does) while its handler is on
        // a pivot stack for an earlier one, which is itself only sent. Both hosts
        // swallow theirs. The kernel must not build the second one's frame over the
        // first one's live ones.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        "nested_sent_bus" | "nested_sent_abort" => {
            // Room for a second kernel frame (and the handler's entry frames above
            // it) once the first is on the stack: the sent signal is let in again
            // while the host's handler is still running on this stack.
            on_small_altstack_thread(signal_frame_bytes() + 4096, || {
                // SAFETY: a sent signal at this thread.
                unsafe { libc::raise(libc::SIGSEGV) };
                println!("SURVIVED_RAISE");
            });
            println!(
                "HOST_SEGV={} HOST_NESTED={}",
                SWALLOWED_SEGV.load(std::sync::atomic::Ordering::Acquire),
                SWALLOWED_NESTED.load(std::sync::atomic::Ordering::Acquire)
            );
        }
        // A write to a page that is mapped and readable but not writable, on the main
        // thread, on a spawned one, and to a `static` in read-only data. Rust's own
        // handler is the host: it puts the default action back and returns, so the
        // retry ends the process, and the report has to be written before that.
        "ro_page" => fault_read_only(),
        "ro_page_thread" => {
            std::thread::Builder::new()
                .name(WORKER_NAME.into())
                .spawn(fault_read_only)
                .unwrap()
                .join()
                .unwrap();
        }
        "ro_static" => fault_read_only_static(),
        // Two threads fault at the same moment, each on its own: a write to a
        // read-only page, or a null write.
        "ro_two_threads" | "null_two_threads" => {
            let ro = kind == "ro_two_threads";
            let gate = std::sync::Arc::new(std::sync::Barrier::new(2));
            let hs: Vec<_> = (0..2)
                .map(|_| {
                    let gate = gate.clone();
                    std::thread::spawn(move || {
                        let p = if ro {
                            read_only_page()
                        } else {
                            std::ptr::null_mut()
                        };
                        gate.wait();
                        // SAFETY: deliberately faulting.
                        unsafe { std::ptr::write_volatile(std::hint::black_box(p), 1) };
                    })
                })
                .collect();
            for h in hs {
                let _ = h.join();
            }
        }
        // A write barrier: the host makes each page writable and keeps its own handler
        // in place, on two threads at once. Nothing crashes, so nothing is reported.
        "ro_write_barrier" => {
            let gate = std::sync::Arc::new(std::sync::Barrier::new(2));
            let hs: Vec<_> = (0..2)
                .map(|_| {
                    let gate = gate.clone();
                    std::thread::spawn(move || {
                        gate.wait();
                        for _ in 0..64 {
                            // SAFETY: a mapped page the host makes writable.
                            unsafe { std::ptr::write_volatile(read_only_page(), 1) };
                        }
                    })
                })
                .collect();
            for h in hs {
                h.join().unwrap();
            }
            report_after_survived();
        }
        // A one-shot host fixes the page: the process lives, nothing is reported.
        "ro_one_shot_fixes" => {
            fault_read_only();
            report_after_survived();
        }
        // A one-shot host that does nothing: the write is reported.
        "ro_one_shot_gives_up" => fault_read_only(),
        // The one-shot host has run: for the process it is gone, so a second fault
        // that nothing fixes ends it, and is reported.
        "ro_one_shot_second_fault" => {
            fault_read_only();
            println!("SURVIVED_FIRST");
            fault_read_only();
        }
        // The one-shot host has run and the SDK is stopped and started again: the
        // host is back, one-shot again, and is asked for the next fault.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        "ro_one_shot_after_restart" => {
            fault_read_only();
            drop(_handler);
            let _again = bugsee_native::install(PathBuf::from(marker.clone())).expect("install");
            fault_read_only();
            report_after_survived();
        }
        // The same while the first fault is still inside its (slow) one-shot host when
        // the SDK is stopped, another host takes the signal and the SDK starts again:
        // the one-shot host has not run for that installation, and the other host is
        // the one to be asked.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        "ro_one_shot_spent_in_flight" => {
            let a = std::thread::spawn(|| {
                fault_read_only();
                fault_read_only();
            });
            for _ in 0..5_000 {
                if HOST_RUNS.load(std::sync::atomic::Ordering::Acquire) != 0 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            assert_ne!(
                HOST_RUNS.load(std::sync::atomic::Ordering::Acquire),
                0,
                "the host was never entered"
            );
            drop(_handler);
            // (A one-shot one as well: the mark of a host is read from the saved
            // disposition, which the new installation has rewritten.)
            install_host(true, 0, false, true);
            let _again = bugsee_native::install(PathBuf::from(marker.clone())).expect("install");
            HOST_RELEASE.store(true, std::sync::atomic::Ordering::Release);
            a.join().unwrap();
            report_after_survived();
        }
        // A fixed fault whose record is still young when the SDK is stopped and
        // started again: the new installation asks the host for the same write.
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        "ro_reinstall_stale_record" => {
            let p = read_only_page();
            // SAFETY: a mapped page the host makes writable, then protects again.
            unsafe {
                write_the_page(p);
                drop(_handler);
                let _again = bugsee_native::install(PathBuf::from(&marker)).expect("install");
                libc::mprotect(
                    p.cast(),
                    libc::sysconf(libc::_SC_PAGESIZE) as usize,
                    libc::PROT_READ,
                );
                write_the_page(p);
            }
            report_after_survived();
        }
        // The same while the first fault's handler is still inside a slow host, so
        // that it records its fault after the stop and the start.
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        "ro_reinstall_in_flight" => {
            let p = read_only_page() as usize;
            let a = std::thread::spawn(move || {
                // SAFETY: a mapped page the host makes writable, then protects again.
                unsafe {
                    write_the_page(p as *mut u8);
                    libc::mprotect(
                        p as *mut libc::c_void,
                        libc::sysconf(libc::_SC_PAGESIZE) as usize,
                        libc::PROT_READ,
                    );
                    write_the_page(p as *mut u8);
                }
            });
            for _ in 0..5_000 {
                if HOST_RUNS.load(std::sync::atomic::Ordering::Acquire) != 0 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            assert_ne!(
                HOST_RUNS.load(std::sync::atomic::Ordering::Acquire),
                0,
                "the host was never entered"
            );
            drop(_handler);
            let _again = bugsee_native::install(PathBuf::from(&marker)).expect("install");
            HOST_RELEASE.store(true, std::sync::atomic::Ordering::Release);
            a.join().unwrap();
            report_after_survived();
        }
        // The default action is put back after the first pass of the fault its host
        // gave up has finished.
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        "ro_default_put_back_meanwhile" => fault_read_only(),
        // While the first pass waits for its retry, another thread has a fault of its
        // own recovered (a page made readable, the default action left): that must not
        // take our handler off from under the retry.
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        "ro_undo_of_another_thread" | "ro_undo_after_the_check" => {
            let other_first = kind == "ro_undo_after_the_check";
            // SAFETY: a page nothing can touch until the host maps it.
            let b = unsafe {
                let size = libc::sysconf(libc::_SC_PAGESIZE) as usize;
                let p = libc::mmap(
                    std::ptr::null_mut(),
                    size,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                );
                assert_ne!(p, libc::MAP_FAILED, "mmap");
                p as usize
            };
            FIX_ONLY_PAGE.store(b, std::sync::atomic::Ordering::Release);
            let other = std::thread::spawn(move || {
                use std::sync::atomic::Ordering;
                for _ in 0..5_000 {
                    if other_first || A_PARKED.load(Ordering::Acquire) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                // SAFETY: the host maps the page.
                unsafe { std::ptr::write_volatile(b as *mut u8, 1) };
                B_DONE.store(true, Ordering::Release);
            });
            if other_first {
                // This thread faults once the other is on its way to taking our
                // handler off.
                for _ in 0..5_000 {
                    if B_AT_TAP.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
            fault_read_only();
            let _ = other.join();
        }
        // The host gives the fault up and says so each time it is called.
        "ro_host_called_once" | "ro_slow_host_called_once" | "ro_host_raises" => fault_read_only(),
        // The retry comes later than the window in which a fault counts as the retry
        // of the one before (a debugger stopping on each fault, a machine that does not
        // schedule the thread; here the window is none), so the host is asked every
        // time: the run must still end, in a report.
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        "ro_late_retry" => fault_read_only(),
        // The same host, on a page that is protected again and written at the same
        // instruction and address, after the window in which a fault would count as
        // the retry of the one before: the host fixes it each time and nothing is
        // reported, the process lives.
        "ro_fixed_leaves_default_again" => {
            // SAFETY: a mapped page the host makes writable, then protects again.
            unsafe {
                let size = libc::sysconf(libc::_SC_PAGESIZE) as usize;
                let p = read_only_page();
                for _ in 0..4 {
                    write_the_page(p);
                    libc::mprotect(p.cast(), size, libc::PROT_READ);
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
            }
            report_after_survived();
        }
        // A write barrier that protects the page again and again: the same
        // instruction writes the same address, with a pause between that is longer
        // than the one that breaks a run, far more often than the bound of a run.
        "barrier_paced" => {
            // SAFETY: a mapped page the host makes writable, then protects again.
            unsafe {
                let size = libc::sysconf(libc::_SC_PAGESIZE) as usize;
                let p = read_only_page();
                for _ in 0..40 {
                    write_the_page(p);
                    libc::mprotect(p.cast(), size, libc::PROT_READ);
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
            report_after_survived();
        }
        // Real loops: the host does nothing and keeps the handler, so the same
        // instruction faults again as soon as the handler returns.
        "loop_ro" | "loop_slow_host" => fault_read_only(),
        "loop_slow_handler_above" => fault_null(),
        // A host that fixes the page and also leaves the default action in place.
        "ro_fixed_leaves_default" => {
            // SAFETY: a mapped page the host makes writable.
            unsafe { std::ptr::write_volatile(read_only_page(), 1) };
            report_after_survived();
        }
        "abort" => std::process::abort(),
        // The first thread's host gives its fault up (puts the default action back and
        // returns, as Rust's own handler does for a fault that is not a stack
        // overflow). While its report is being written the second thread faults: it
        // must wait for the first, not end the process under it.
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        "gate_second_thread"
        | "gate_second_thread_ro"
        | "gate_second_thread_small"
        | "gate_wait_is_bounded"
        | "gate_stop_while_waiting" => {
            let first = std::thread::Builder::new()
                .name("first-fault".into())
                .spawn(|| {
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    if std::env::var(KIND_ENV).is_ok_and(|k| k == "gate_second_thread_small") {
                        // Too small for the phases (they run on a pivot stack), big enough
                        // for a host's small handler.
                        small_altstack(6 * 1024);
                    }
                    fault_gate_thread();
                })
                .unwrap();
            let second = std::thread::Builder::new()
                .name("second-fault".into())
                .spawn(|| {
                    wait_for(&SECOND_GO);
                    fault_gate_thread();
                })
                .unwrap();
            // (An `if`, not `then`: the closure of that would take the handler, and
            // drop it, whether or not the condition holds.)
            let stopper = if kind == "gate_stop_while_waiting" {
                Some(std::thread::spawn(move || {
                    wait_for(&GATE_WAITING);
                    drop(_handler);
                }))
            } else {
                None
            };
            let _ = first.join();
            let _ = second.join();
            if let Some(s) = stopper {
                let _ = s.join();
            }
        }
        // The thread that holds the gate faults again, in its own handler.
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        "gate_not_for_itself" => {
            let _ = std::thread::Builder::new()
                .name("first-fault".into())
                .spawn(fault_null)
                .unwrap()
                .join();
        }
        // The host gives the fault up, and the page is then fixed by someone else.
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        "gate_host_recovers_later" | "gate_host_reinstalls" | "gate_handler_put_meanwhile" => {
            // SAFETY: a mapped page that cannot be written until the fault is fixed.
            unsafe {
                let size = libc::sysconf(libc::_SC_PAGESIZE) as usize;
                let p = libc::mmap(
                    std::ptr::null_mut(),
                    size,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                );
                PAGE.store(p as usize, std::sync::atomic::Ordering::Release);
                std::ptr::write_volatile(p as *mut u8, 1);
                println!("SURVIVED_FAULT");
                // The fault is a SIGSEGV, or a SIGBUS on Apple.
                let disposition = |sig| {
                    let mut cur: libc::sigaction = std::mem::zeroed();
                    libc::sigaction(sig, std::ptr::null(), &mut cur);
                    cur.sa_sigaction
                };
                let (a, b) = (disposition(libc::SIGSEGV), disposition(libc::SIGBUS));
                println!(
                    "DISPOSITION_DEFAULT={}",
                    (a == libc::SIG_DFL || b == libc::SIG_DFL) as u8
                );
                let other = other_host as *const () as usize;
                println!("OTHER_HANDLER={}", (a == other || b == other) as u8);
            }
            // Dies of something else, so that the parent has a report to read.
            std::thread::spawn(fault_illegal_instruction)
                .join()
                .unwrap();
        }
        // A forked child faults while its parent holds the gate.
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        "gate_fork_child" => {
            let first = std::thread::Builder::new()
                .name("first-fault".into())
                .spawn(fault_null)
                .unwrap();
            let forker = std::thread::spawn(|| {
                wait_for(&A_HELD);
                let t0 = std::time::Instant::now();
                // SAFETY: the child only faults.
                unsafe {
                    let pid = libc::fork();
                    if pid == 0 {
                        fault_null();
                        libc::_exit(0);
                    }
                    let mut st = 0;
                    libc::waitpid(pid, &mut st, 0);
                    let sig = if libc::WIFSIGNALED(st) {
                        libc::WTERMSIG(st)
                    } else {
                        -1
                    };
                    println!("FORK_SIGNAL={sig} FORK_MS={}", t0.elapsed().as_millis());
                }
                FORK_DONE.store(true, std::sync::atomic::Ordering::Release);
            });
            let _ = first.join();
            let _ = forker.join();
        }
        // The first thread's fault is decided fatal, its report complete, and the
        // process is dying of it (its flight is held at its end) while another thread
        // takes two faults that its host recovers from.
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        "second_fault_recovered_meanwhile" => {
            let first = std::thread::Builder::new()
                .name("first-fault".into())
                .spawn(fault_null)
                .unwrap();
            let recovering = std::thread::Builder::new()
                .name("recovering".into())
                .spawn(|| {
                    let mapping = emptied_mapping(2);
                    wait_for(&FIRST_ENDED);
                    touch_pages(mapping, 2);
                    RECOVERED.store(true, std::sync::atomic::Ordering::Release);
                })
                .unwrap();
            let _ = first.join();
            let _ = recovering.join();
        }
        // The first thread's fault is inside its host's handler (and, where the thread's
        // alternate stack is tiny, its report is already complete and provisional);
        // the second thread then faults, and its host puts the default action back and
        // returns, as Rust's own handler does. `second_fault_midwrite` ends the
        // process while the second report is half written.
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        "second_fault_replaces" | "second_fault_midwrite" | "second_fault_after_end" => {
            let first = std::thread::Builder::new()
                .name("first-fault".into())
                .spawn(|| {
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    small_altstack(SPARE_FAULT);
                    fault_null();
                })
                .unwrap();
            let second = std::thread::Builder::new()
                .name("second-fault".into())
                .spawn(|| {
                    // Only once the first fault is in its host's handler (the
                    // `after_end` case: once that host lets it go).
                    let flag =
                        if std::env::var(KIND_ENV).is_ok_and(|k| k == "second_fault_after_end") {
                            &SECOND_GO
                        } else {
                            &HOST_ENTERED
                        };
                    for _ in 0..30_000 {
                        if flag.load(std::sync::atomic::Ordering::Acquire) {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    fault_null();
                })
                .unwrap();
            let _ = first.join();
            let _ = second.join();
        }
        // A sent `SIGABRT` the host swallows is decided fatal (it cannot be told from
        // an `abort()`), yet the process lives: the real crash after it is reported.
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        "survived_abort_then_segv" => {
            // SAFETY: a sent signal at this thread.
            unsafe { libc::raise(libc::SIGABRT) };
            println!("SURVIVED_ABORT");
            fault_null();
        }
        // The same, on the same thread, at once.
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        "survived_fault_then_ill_at_once" => {
            // SAFETY: a mapped page nothing can read, written once the tap has mapped it.
            unsafe {
                let size = libc::sysconf(libc::_SC_PAGESIZE) as usize;
                let p = libc::mmap(
                    std::ptr::null_mut(),
                    size,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                );
                PAGE.store(p as usize, std::sync::atomic::Ordering::Release);
                std::ptr::write_volatile(p as *mut u8, 1);
            }
            println!("SURVIVED_SEGV");
            fault_illegal_instruction();
        }
        // The same, but the real crash is on another thread, at once: the report is
        // of the crash, not of the abort the process survived.
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        "survived_abort_then_other_thread_segv" => {
            // SAFETY: a sent signal at this thread.
            unsafe { libc::raise(libc::SIGABRT) };
            println!("SURVIVED_ABORT");
            std::thread::spawn(fault_null).join().unwrap();
        }
        // A host gives a fault up on a page nothing can read, and the page is mapped
        // before the retry: the process survives a fault that was decided fatal; much
        // later another thread dies of `SIGILL`.
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        "survived_fault_then_late_ill" => {
            // SAFETY: a mapped page nothing can read, written once the tap has mapped it.
            unsafe {
                let size = libc::sysconf(libc::_SC_PAGESIZE) as usize;
                let p = libc::mmap(
                    std::ptr::null_mut(),
                    size,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                );
                PAGE.store(p as usize, std::sync::atomic::Ordering::Release);
                std::ptr::write_volatile(p as *mut u8, 1);
            }
            println!("SURVIVED_SEGV");
            std::thread::sleep(std::time::Duration::from_millis(1500));
            std::thread::spawn(fault_illegal_instruction)
                .join()
                .unwrap();
        }
        // A sent `SIGSEGV` that the host swallows. Rust's own handler is the host here:
        // it resets the default action and returns, which for a sent signal does not
        // refault, so the process lives (the SDK drops the marker it wrote).
        "raise_segv" => unsafe {
            libc::raise(libc::SIGSEGV);
            println!("SURVIVED_RAISE");
        },
        // Another way a process ends itself of `SIGABRT` without `abort()`.
        "raise_abort" => unsafe {
            libc::raise(libc::SIGABRT);
        },
        // A failed C `assert`: glibc prints the text and keeps it for the handler.
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        "assert" => unsafe {
            extern "C" {
                fn __assert_fail(
                    assertion: *const libc::c_char,
                    file: *const libc::c_char,
                    line: libc::c_uint,
                    function: *const libc::c_char,
                ) -> !;
            }
            __assert_fail(
                c"matrix_value == 0".as_ptr(),
                c"matrix.c".as_ptr(),
                42,
                c"matrix_fn".as_ptr(),
            )
        },
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        "assert_long" => unsafe {
            // A deep source path, as a build system passes: the message is several
            // pieces long and the expression comes last.
            let long_path =
                std::ffi::CString::new(format!("{}matrix.c", "src/".repeat(80))).unwrap();
            extern "C" {
                fn __assert_fail(
                    assertion: *const libc::c_char,
                    file: *const libc::c_char,
                    line: libc::c_uint,
                    function: *const libc::c_char,
                ) -> !;
            }
            __assert_fail(
                c"matrix_value == 0".as_ptr(),
                long_path.as_ptr(),
                42,
                c"matrix_fn".as_ptr(),
            )
        },
        "fpe" => fault_divide_by_zero(),
        "ill" => fault_illegal_instruction(),
        "bus" => unsafe {
            // A REAL bus error: touch a mapped page that lies beyond the end of
            // its backing file. (A `raise(SIGBUS)` is not equivalent — the Rust
            // runtime's own SIGBUS handler consumes a signal that was sent
            // rather than faulted, and the process would simply carry on.)
            let path = std::ffi::CString::new(std::env::var(PATH_ENV).unwrap() + ".bus").unwrap();
            let fd = libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CREAT, 0o600);
            let p = libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            );
            assert_ne!(p, libc::MAP_FAILED, "mmap");
            std::ptr::write_volatile(p as *mut u8, 1);
        },
        // The marker path is a FIFO nobody reads, so the handler's `open` blocks
        // forever: the watchdog must kill the process instead of leaving it hung.
        "hung_handler" => fault_null(),
        // A host crash handler installed BEFORE ours must still run afterwards.
        "host_handler" => fault_null(),
        other => panic!("unknown crash kind {other}"),
    }
    // A handled-and-returned signal must still not let the process carry on.
    std::process::exit(0);
}

/// Bytes of alternate stack left after the kernel's frame in the small-stack cases:
/// well under what the handler's first phases need. The stack overflow gets more
/// because the host there is `std`'s overflow handler, which prints and aborts.
#[cfg(any(target_os = "linux", target_os = "android"))]
const SPARE_FAULT: usize = 2048;
#[cfg(any(target_os = "linux", target_os = "android"))]
const SPARE_OVERFLOW: usize = 3 * 1024;

/// How many threads have entered the stand-in host handler.
#[cfg(any(target_os = "linux", target_os = "android"))]
static HOST_ARRIVED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Ten: two more threads than the ring of pivot stacks has.
#[cfg(any(target_os = "linux", target_os = "android"))]
const RING_SLOTS_PLUS_TWO: usize = 10;

/// How many bytes the kernel's signal frame takes on this CPU (it grows with the
/// vector state), measured on a thread with a generous alternate stack.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn signal_frame_bytes() -> usize {
    // Measured once: the probe uses the process-wide `SIGUSR1`, so threads must not
    // run it at the same time.
    static FRAME: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *FRAME.get_or_init(measure_signal_frame)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn measure_signal_frame() -> usize {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static TOP: AtomicUsize = AtomicUsize::new(0);
    static USED: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn probe(_: libc::c_int) {
        let here = 0u8;
        USED.store(
            TOP.load(Ordering::Acquire) - std::ptr::addr_of!(here) as usize,
            Ordering::Release,
        );
    }
    std::thread::spawn(|| {
        // SAFETY: plain libc calls on this thread; the stack outlives the signal and
        // is taken off again before it is freed, the handler put back to the default.
        unsafe {
            let mut buf = vec![0u8; 256 * 1024].into_boxed_slice();
            let st = libc::stack_t {
                ss_sp: buf.as_mut_ptr().cast(),
                ss_flags: 0,
                ss_size: buf.len(),
            };
            assert_eq!(libc::sigaltstack(&st, std::ptr::null_mut()), 0);
            TOP.store(buf.as_ptr() as usize + buf.len(), Ordering::Release);
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = probe as *const () as usize;
            sa.sa_flags = libc::SA_ONSTACK;
            libc::sigemptyset(&mut sa.sa_mask);
            let mut old: libc::sigaction = std::mem::zeroed();
            libc::sigaction(libc::SIGUSR1, &sa, &mut old);
            libc::raise(libc::SIGUSR1);
            libc::sigaction(libc::SIGUSR1, &old, std::ptr::null_mut());
            let mut off: libc::stack_t = std::mem::zeroed();
            off.ss_flags = libc::SS_DISABLE;
            libc::sigaltstack(&off, std::ptr::null_mut());
        }
    })
    .join()
    .unwrap();
    USED.load(Ordering::Acquire)
}

/// Give the calling thread an alternate signal stack that holds the kernel's signal
/// frame for this CPU and `spare` bytes more: less than the handler's first phases
/// need, whatever the CPU (`std`'s 8 KiB stack on a CPU with wide vector state is
/// the same case), yet enough for a host's small handler.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn small_altstack(spare: usize) {
    let size = (signal_frame_bytes() + spare + 15) & !15;
    // SAFETY: plain libc calls. The stack is mapped like `std`'s own (a guard page
    // below it, so an overrun dies instead of corrupting the heap) and leaked: the
    // thread may still be on it.
    unsafe {
        let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
        let pages = size.div_ceil(page);
        let map = libc::mmap(
            std::ptr::null_mut(),
            (pages + 1) * page,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        );
        assert_ne!(map, libc::MAP_FAILED);
        // The stack starts right above the guard page, as `std`'s does: an overrun
        // dies at once instead of running into slack.
        let lo = map as usize + page;
        assert_eq!(
            libc::mprotect(
                lo as *mut libc::c_void,
                pages * page,
                libc::PROT_READ | libc::PROT_WRITE
            ),
            0
        );
        let st = libc::stack_t {
            ss_sp: lo as *mut libc::c_void,
            ss_flags: 0,
            ss_size: size,
        };
        assert_eq!(libc::sigaltstack(&st, std::ptr::null_mut()), 0);
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn on_small_altstack_thread(spare: usize, f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .name(WORKER_NAME.into())
        .spawn(move || {
            small_altstack(spare);
            f();
        })
        .unwrap()
        .join()
        .unwrap();
}

/// What `prepare_current_thread` promises, checked on threads made by
/// `pthread_create` directly (no alternate stack of their own).
fn prepare_contract(marker: PathBuf) {
    fn altstack() -> libc::stack_t {
        // SAFETY: query into a zeroed struct.
        unsafe {
            let mut cur: libc::stack_t = std::mem::zeroed();
            assert_eq!(libc::sigaltstack(std::ptr::null(), &mut cur), 0);
            cur
        }
    }
    fn on_foreign_thread(f: extern "C" fn(*mut libc::c_void) -> *mut libc::c_void) {
        // SAFETY: plain pthread_create/join with a valid out-pointer.
        unsafe {
            let mut t: libc::pthread_t = std::mem::zeroed();
            assert_eq!(
                libc::pthread_create(&mut t, std::ptr::null(), f, std::ptr::null_mut()),
                0
            );
            libc::pthread_join(t, std::ptr::null_mut());
        }
    }
    extern "C" fn gives_one(_: *mut libc::c_void) -> *mut libc::c_void {
        // (Android's C library gives every thread a small stack of its own.)
        #[cfg(not(target_os = "android"))]
        assert!(altstack().ss_flags & libc::SS_DISABLE != 0, "starts bare");
        assert!(bugsee_native::prepare_current_thread());
        let first = altstack();
        assert!(first.ss_flags & libc::SS_DISABLE == 0);
        #[cfg(not(target_os = "android"))]
        assert!(first.ss_size >= 64 * 1024);
        // Idempotent: a second call keeps the stack it made.
        assert!(bugsee_native::prepare_current_thread());
        assert_eq!(altstack().ss_sp, first.ss_sp);
        std::ptr::null_mut()
    }
    extern "C" fn keeps_the_hosts(_: *mut libc::c_void) -> *mut libc::c_void {
        let mut buf = vec![0u8; 64 * 1024].into_boxed_slice();
        let st = libc::stack_t {
            ss_sp: buf.as_mut_ptr().cast(),
            ss_flags: 0,
            ss_size: buf.len(),
        };
        // SAFETY: `buf` outlives the registration (disabled again below).
        unsafe {
            assert_eq!(libc::sigaltstack(&st, std::ptr::null_mut()), 0);
            assert!(bugsee_native::prepare_current_thread());
            assert_eq!(
                altstack().ss_sp,
                st.ss_sp,
                "a host's stack is never replaced"
            );
            let mut off: libc::stack_t = std::mem::zeroed();
            off.ss_flags = libc::SS_DISABLE;
            off.ss_size = st.ss_size; // macOS wants a valid size even to disable
            assert_eq!(libc::sigaltstack(&off, std::ptr::null_mut()), 0);
        }
        std::ptr::null_mut()
    }
    // Before the SDK is installed (a host thread may start first)...
    on_foreign_thread(gives_one);
    // ...and after.
    let _handler = bugsee_native::install(marker).expect("install handler");
    on_foreign_thread(gives_one);
    on_foreign_thread(keeps_the_hosts);
    // Thread exit gives the stacks back: many short-lived threads are fine.
    // Compared against threads that do nothing, so the runtime's own stack
    // caching (and an emulator's mapping bookkeeping) cancels out.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        extern "C" fn bare(_: *mut libc::c_void) -> *mut libc::c_void {
            std::ptr::null_mut()
        }
        let maps = || {
            std::fs::read_to_string("/proc/self/maps")
                .unwrap()
                .lines()
                .count()
        };
        let start = maps();
        for _ in 0..200 {
            on_foreign_thread(bare);
        }
        let baseline = maps().saturating_sub(start);
        let start = maps();
        for _ in 0..200 {
            on_foreign_thread(gives_one);
        }
        let grown = maps().saturating_sub(start);
        assert!(
            grown <= baseline + 20,
            "thread stacks leaked: {grown} new mappings against {baseline} for bare threads"
        );
    }
    println!("PREPARE_CONTRACT_OK");
}

/// Stand-in for a host application's (or another reporter's) own `SIGSEGV`
/// handler, installed before the SDK. It announces itself and exits 77. With
/// `report_stack` it also says whether it runs on the thread's alternate signal
/// stack (the kernel marks it `SS_ONSTACK` then), and with `wait_for` set it holds
/// each thread inside it (for up to 2 s) until that many have arrived.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn install_host_segv_handler(report_stack: bool, wait_for: usize) {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    static REPORT_STACK: AtomicBool = AtomicBool::new(false);
    static WAIT_FOR: AtomicUsize = AtomicUsize::new(0);
    REPORT_STACK.store(report_stack, Ordering::Release);
    WAIT_FOR.store(wait_for, Ordering::Release);
    extern "C" fn host(_: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
        const MSG: &[u8] = b"HOST_HANDLER_RAN\n";
        const ON: &[u8] = b"HOST_ON_ALTSTACK\n";
        const OFF: &[u8] = b"HOST_OFF_ALTSTACK\n";
        // SAFETY: async-signal-safe calls only.
        unsafe {
            HOST_ARRIVED.fetch_add(1, Ordering::AcqRel);
            for _ in 0..2000 {
                if HOST_ARRIVED.load(std::sync::atomic::Ordering::Acquire)
                    >= WAIT_FOR.load(Ordering::Acquire)
                {
                    break;
                }
                libc::usleep(1000);
            }
            if REPORT_STACK.load(Ordering::Acquire) {
                let mut cur: libc::stack_t = std::mem::zeroed();
                libc::sigaltstack(std::ptr::null(), &mut cur);
                let here = 0u8;
                let left = std::ptr::addr_of!(here) as isize - cur.ss_sp as isize;
                let mut digits = [0u8; 24];
                let mut n = left.unsigned_abs();
                let mut i = digits.len() - 1;
                digits[i] = b'\n';
                loop {
                    i -= 1;
                    digits[i] = b'0' + (n % 10) as u8;
                    n /= 10;
                    if n == 0 {
                        break;
                    }
                }
                if left < 0 {
                    i -= 1;
                    digits[i] = b'-';
                }
                libc::write(1, b"HOST_LEFT=".as_ptr().cast(), 10);
                libc::write(1, digits[i..].as_ptr().cast(), digits.len() - i);
                let m = if cur.ss_flags & libc::SS_ONSTACK != 0 {
                    ON
                } else {
                    OFF
                };
                libc::write(1, m.as_ptr().cast(), m.len());
            }
            libc::write(1, MSG.as_ptr().cast(), MSG.len());
            libc::_exit(77);
        }
    }
    // SAFETY: installing a handler with a zeroed, then filled-in, sigaction.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = host as *const () as usize;
        sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGSEGV, &sa, std::ptr::null_mut());
    }
}

/// A page that is mapped and readable but not writable (a fresh one on each call).
fn read_only_page() -> *mut u8 {
    // SAFETY: an anonymous private mapping.
    unsafe {
        let size = libc::sysconf(libc::_SC_PAGESIZE) as usize;
        let p = libc::mmap(
            std::ptr::null_mut(),
            size,
            libc::PROT_READ,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        );
        assert_ne!(p, libc::MAP_FAILED, "mmap");
        p.cast()
    }
}

/// A write to a page that cannot be written.
#[inline(never)]
fn fault_read_only() {
    // SAFETY: deliberately faulting.
    unsafe { std::ptr::write_volatile(std::hint::black_box(read_only_page()), 1) }
}

/// Read-only data: the linker puts it in a section that is mapped without write.
static READ_ONLY_DATA: [u8; 64] = [7; 64];

/// A write to a `static` in read-only data.
#[inline(never)]
fn fault_read_only_static() {
    // SAFETY: deliberately faulting.
    unsafe {
        let p = std::hint::black_box(READ_ONLY_DATA.as_ptr());
        std::ptr::write_volatile(p as *mut u8, 1)
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
/// The fault of the two-thread gate cases: a write to read-only memory in
/// `gate_second_thread_ro`, a null write in the others.
#[inline(never)]
fn fault_gate_thread() {
    if std::env::var(KIND_ENV).is_ok_and(|k| k == "gate_second_thread_ro") {
        fault_read_only();
    } else {
        fault_null();
    }
}

/// A host (installed before the SDK's) that fixes a write fault by making the page
/// writable. By default it keeps its own handler in place, as a write-barrier garbage
/// collector does; with `leave_default` it also puts the default action back.
fn install_fixing_host(leave_default: bool) {
    static LEAVE_DEFAULT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    LEAVE_DEFAULT.store(leave_default, std::sync::atomic::Ordering::Release);
    extern "C" fn host(_: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
        // SAFETY: async-signal-safe calls, the kernel's siginfo.
        unsafe {
            let size = libc::sysconf(libc::_SC_PAGESIZE) as usize;
            let page = ((*info).si_addr() as usize) & !(size - 1);
            libc::mprotect(
                page as *mut libc::c_void,
                size,
                libc::PROT_READ | libc::PROT_WRITE,
            );
            if LEAVE_DEFAULT.load(std::sync::atomic::Ordering::Acquire) {
                libc::signal(libc::SIGSEGV, libc::SIG_DFL);
                libc::signal(libc::SIGBUS, libc::SIG_DFL);
            }
        }
    }
    for sig in [libc::SIGSEGV, libc::SIGBUS] {
        // SAFETY: installing a handler with a zeroed, then filled-in, sigaction.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = host as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

/// How many times [`install_host`]'s handler has run.
static HOST_RUNS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// Set by a test once it is done with what a slow [`install_host`] host waits for.
static HOST_RELEASE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// A page the host of the two-thread undo case maps (an address of this page is
/// the only one it fixes when `FIX_ONLY_PAGE` is set); 0 when none.
static FIX_ONLY_PAGE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A host (installed before the SDK's) with the parts of the cases about one-shot and
/// slow hosts spelled out: it says `HOST_CALL` each time it runs, waits for `HOST_RELEASE` for up to `slow_ms`,
/// makes the page written writable when `fix` (or only `FIX_ONLY_PAGE` if that is
/// set), puts the default action back when `leave_default`, and is a one-shot
/// (`SA_RESETHAND`) host when `one_shot`.
fn install_host(fix: bool, slow_ms: u32, leave_default: bool, one_shot: bool) {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    static FIX: AtomicBool = AtomicBool::new(false);
    static LEAVE: AtomicBool = AtomicBool::new(false);
    static SLOW: AtomicU32 = AtomicU32::new(0);
    FIX.store(fix, Ordering::Release);
    LEAVE.store(leave_default, Ordering::Release);
    SLOW.store(slow_ms, Ordering::Release);
    extern "C" fn host(_: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
        // SAFETY: async-signal-safe calls, the kernel's siginfo.
        unsafe {
            libc::write(1, b"HOST_CALL\n".as_ptr().cast(), 10);
            HOST_RUNS.fetch_add(1, Ordering::AcqRel);
            // A slow host waits for `HOST_RELEASE` (bounded by `slow_ms` milliseconds).
            let ms = SLOW.load(Ordering::Acquire);
            for _ in 0..ms {
                if HOST_RELEASE.load(Ordering::Acquire) {
                    break;
                }
                let ts = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 1_000_000,
                };
                libc::nanosleep(&ts, std::ptr::null_mut());
            }
            if ms != 0 && !HOST_RELEASE.load(Ordering::Acquire) {
                // The test never released it: said, and asserted on by the test.
                libc::write(1, b"RENDEZVOUS_TIMEOUT\n".as_ptr().cast(), 19);
            }
            let size = libc::sysconf(libc::_SC_PAGESIZE) as usize;
            let page = ((*info).si_addr() as usize) & !(size - 1);
            let only = FIX_ONLY_PAGE.load(Ordering::Acquire);
            if (FIX.load(Ordering::Acquire) && only == 0) || (only != 0 && only == page) {
                libc::mprotect(
                    page as *mut libc::c_void,
                    size,
                    libc::PROT_READ | libc::PROT_WRITE,
                );
            }
            if LEAVE.load(Ordering::Acquire) {
                libc::signal(libc::SIGSEGV, libc::SIG_DFL);
                libc::signal(libc::SIGBUS, libc::SIG_DFL);
            }
        }
    }
    for sig in [libc::SIGSEGV, libc::SIGBUS] {
        // SAFETY: installing a handler with a zeroed, then filled-in, sigaction.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = host as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
            if one_shot {
                sa.sa_flags |= libc::SA_RESETHAND;
            }
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
static A_PARKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
static B_DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
static B_AT_TAP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Where the recovered fault of the other thread waits, just before it takes our
/// handler off, until the given-up fault has recorded itself.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn wait_for_the_given_up_fault() {
    use std::sync::atomic::Ordering;
    B_AT_TAP.store(true, Ordering::Release);
    for _ in 0..5_000 {
        if A_PARKED.load(Ordering::Acquire) {
            break;
        }
        let ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 1_000_000,
        };
        // SAFETY: async-signal-safe.
        unsafe { libc::nanosleep(&ts, std::ptr::null_mut()) };
    }
}

/// Where the first pass of the given-up fault waits, after it has recorded it, until
/// another thread has had a fault of its own recovered; then says whether the
/// default action is in place.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn park_for_other_thread() {
    use std::sync::atomic::Ordering;
    A_PARKED.store(true, Ordering::Release);
    for _ in 0..5_000 {
        if B_DONE.load(Ordering::Acquire) {
            break;
        }
        let ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 1_000_000,
        };
        // SAFETY: async-signal-safe.
        unsafe { libc::nanosleep(&ts, std::ptr::null_mut()) };
    }
    if default_action_in_place() {
        // SAFETY: async-signal-safe.
        unsafe { libc::write(1, b"DISP_DEFAULT\n".as_ptr().cast(), 13) };
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
/// Is the default action in place for the signal a write to protected memory raises
/// (`SIGBUS` on Apple)? (The host of these cases puts it back for both.)
fn default_action_in_place() -> bool {
    let sig = if cfg!(target_vendor = "apple") {
        libc::SIGBUS
    } else {
        libc::SIGSEGV
    };
    // SAFETY: reading the disposition.
    unsafe {
        let mut cur: libc::sigaction = std::mem::zeroed();
        libc::sigaction(sig, std::ptr::null(), &mut cur) == 0 && cur.sa_sigaction == libc::SIG_DFL
    }
}

/// A sink that ends the process with status 42 after a few dozen rounds of the
/// handler (what a loop would do for ever), so that a test sees the loop and not a
/// timeout.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn counting_begin_sink() {
    use bugsee_native_api::{CrashEvent, EvidenceSink, Ticket};
    struct Count(std::sync::atomic::AtomicUsize);
    // SAFETY: a test sink; it sleeps and keeps nothing.
    unsafe impl EvidenceSink for Count {
        fn begin(&self, _: &CrashEvent) -> Ticket {
            if self.0.fetch_add(1, std::sync::atomic::Ordering::AcqRel) >= 40 {
                // SAFETY: async-signal-safe.
                unsafe { libc::_exit(42) };
            }
            Ticket::NONE
        }
    }
    bugsee_native::tap_primary_sink_for_test(std::sync::Arc::new(Count(
        std::sync::atomic::AtomicUsize::new(0),
    )));
}

/// The same instruction and address on every call.
#[inline(never)]
unsafe fn write_the_page(p: *mut u8) {
    // SAFETY: the caller's mapped page.
    unsafe { std::ptr::write_volatile(std::hint::black_box(p), 1) }
}

/// A host (installed before the SDK's) that gives the fault up, as Rust's own handler
/// does, and writes a line each time it is called.
fn install_counting_giving_up_host(slow_ms: u32, raise_again: bool) {
    static RAISE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    RAISE.store(raise_again, std::sync::atomic::Ordering::Release);
    static SLOW_MS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    SLOW_MS.store(slow_ms, std::sync::atomic::Ordering::Release);
    extern "C" fn host(sig: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
        // SAFETY: async-signal-safe calls.
        unsafe {
            libc::write(1, b"HOST_CALL\n".as_ptr().cast(), 10);
            let ms = SLOW_MS.load(std::sync::atomic::Ordering::Acquire);
            if ms != 0 {
                let ts = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: (ms as i64 * 1_000_000) as _,
                };
                libc::nanosleep(&ts, std::ptr::null_mut());
            }
            libc::signal(sig, libc::SIG_DFL);
            if RAISE.load(std::sync::atomic::Ordering::Acquire) {
                libc::raise(sig);
            }
        }
    }
    for sig in [libc::SIGSEGV, libc::SIGBUS] {
        // SAFETY: installing a handler with a zeroed, then filled-in, sigaction.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = host as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

/// A host (installed before the SDK's) that does nothing about a fault and keeps
/// its place, after `slow_ms` milliseconds.
fn install_idle_host(slow_ms: u32) {
    static SLOW_MS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    SLOW_MS.store(slow_ms, std::sync::atomic::Ordering::Release);
    extern "C" fn host(_: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
        // SAFETY: async-signal-safe.
        unsafe { sleep_ms(SLOW_MS.load(std::sync::atomic::Ordering::Acquire)) };
    }
    for sig in [libc::SIGSEGV, libc::SIGBUS] {
        // SAFETY: installing a handler with a zeroed, then filled-in, sigaction.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = host as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

/// A handler installed AFTER the SDK's, which takes `slow_ms` milliseconds (a
/// logger) and then passes the fault down to it.
fn install_slow_handler_above(slow_ms: u32) {
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
    static SLOW_MS: AtomicU32 = AtomicU32::new(0);
    static BELOW: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];
    SLOW_MS.store(slow_ms, Ordering::Release);
    extern "C" fn above(sig: libc::c_int, info: *mut libc::siginfo_t, uc: *mut libc::c_void) {
        // SAFETY: async-signal-safe; the handler below is the SDK's, of this kind.
        unsafe {
            sleep_ms(SLOW_MS.load(Ordering::Acquire));
            let below = BELOW[usize::from(sig == libc::SIGBUS)].load(Ordering::Acquire);
            let f: extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void) =
                std::mem::transmute(below);
            f(sig, info, uc);
        }
    }
    for sig in [libc::SIGSEGV, libc::SIGBUS] {
        // SAFETY: installing a handler with a zeroed, then filled-in, sigaction.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = above as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
            libc::sigemptyset(&mut sa.sa_mask);
            let mut old: libc::sigaction = std::mem::zeroed();
            assert_eq!(libc::sigaction(sig, &sa, &mut old), 0);
            BELOW[usize::from(sig == libc::SIGBUS)].store(old.sa_sigaction, Ordering::Release);
        }
    }
}

/// `nanosleep`, which a signal handler may call.
///
/// # Safety
/// None beyond that of the call.
unsafe fn sleep_ms(ms: u32) {
    let ts = libc::timespec {
        tv_sec: (ms / 1000) as _,
        tv_nsec: ((ms % 1000) * 1_000_000) as _,
    };
    // SAFETY: a valid timespec.
    unsafe { libc::nanosleep(&ts, std::ptr::null_mut()) };
}

/// After faults the process lived through: say what the marker holds, then die of
/// something else (on the calling thread) so that the parent has a report to read.
fn report_after_survived() {
    let marker = std::env::var(PATH_ENV).unwrap_or_default();
    println!("SURVIVED_WRITES");
    println!(
        "MARKER_BYTES={}",
        std::fs::metadata(marker).map(|m| m.len()).unwrap_or(0)
    );
    // On this thread: a fault decided fatal that the process then lived through is
    // told from a dying process by a crash on the very thread that took it.
    fault_illegal_instruction();
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
mod second_fault_support {
    /// How many faults the host of the two-fault cases has seen.
    pub(crate) static HOST_CALLS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    pub(crate) static HOST_ENTERED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    /// The phases of `second_fault_after_end`, each set by the thread that reaches it.
    pub(crate) static SECOND_GO: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    pub(crate) static SECOND_IN_BEGIN: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    pub(crate) static FIRST_ENDED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    pub(crate) static SECOND_DECIDED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    pub(crate) static SECOND_TID: std::sync::atomic::AtomicU32 =
        std::sync::atomic::AtomicU32::new(0);

    pub(crate) static PAGE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    pub(crate) static RECOVERED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    /// Hosts (installed before the SDK's) for `SIGSEGV`, which puts the default action
    /// back and returns, and for `SIGBUS`, which recovers by mapping memory over the
    /// page that faulted.
    pub(crate) fn install_recovering_hosts() {
        extern "C" fn segv(_: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
            // SAFETY: async-signal-safe.
            unsafe { libc::signal(libc::SIGSEGV, libc::SIG_DFL) };
        }
        extern "C" fn bus(_: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
            // SAFETY: the kernel's siginfo; mmap is async-signal-safe.
            unsafe {
                let size = libc::sysconf(libc::_SC_PAGESIZE) as usize;
                let page = ((*info).si_addr() as usize) & !(size - 1);
                libc::mmap(
                    page as *mut libc::c_void,
                    size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_FIXED | libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                );
            }
        }
        for (sig, f) in [
            (
                libc::SIGSEGV,
                segv as extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void),
            ),
            (libc::SIGBUS, bus),
        ] {
            // SAFETY: installing a handler with a zeroed, then filled-in, sigaction.
            unsafe {
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = f as *const () as usize;
                sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
                libc::sigemptyset(&mut sa.sa_mask);
                libc::sigaction(sig, &sa, std::ptr::null_mut());
            }
        }
    }

    /// A mapping of `pages` pages of a file that is then emptied: writing to any of them
    /// is a `SIGBUS`. Returns its address and the page size. Made ahead of the faults,
    /// so that nothing but the faults themselves is left to do once they are due.
    pub(crate) fn emptied_mapping(pages: usize) -> (usize, usize) {
        use std::os::unix::io::AsRawFd;
        let path = std::env::temp_dir().join(format!("bugsee-bus-{}", std::process::id()));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        // SAFETY: a plain query.
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        file.set_len((pages * size) as u64).unwrap();
        // SAFETY: a shared mapping of the file, which is emptied before it is written.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                pages * size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(p, libc::MAP_FAILED);
        file.set_len(0).unwrap();
        let _ = std::fs::remove_file(&path);
        (p as usize, size)
    }

    /// Write to each of the first `pages` pages of an [`emptied_mapping`]: a `SIGBUS` for
    /// each, recovered or not by whichever host there is.
    pub(crate) fn touch_pages(mapping: (usize, usize), pages: usize) {
        let (p, size) = mapping;
        for i in 0..pages {
            // SAFETY: the page is mapped; the write is the fault.
            unsafe { std::ptr::write_volatile((p + i * size) as *mut u8, 1) };
        }
    }

    /// Hold the first flight to end, the first fault's, at its end until the other
    /// thread has recovered its faults.
    pub(crate) fn tap_hold_first_flight_end() {
        use bugsee_native_api::EvidenceSink;
        struct Hold;
        // SAFETY: a test sink; it waits on flags and keeps nothing.
        unsafe impl EvidenceSink for Hold {
            fn end(&self) {
                if !FIRST_ENDED.swap(true, std::sync::atomic::Ordering::AcqRel) {
                    wait_for(&RECOVERED);
                }
            }
        }
        bugsee_native::tap_primary_sink_for_test(std::sync::Arc::new(Hold));
    }

    /// Wait (bounded) until `flag` is set; a wait that runs out ends the child with a
    /// code of its own, so a test cannot pass without the interaction it is about.
    pub(crate) fn wait_for(flag: &std::sync::atomic::AtomicBool) {
        let ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 1_000_000,
        };
        for _ in 0..10_000 {
            if flag.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            // SAFETY: async-signal-safe.
            unsafe { libc::nanosleep(&ts, std::ptr::null_mut()) };
        }
        // SAFETY: async-signal-safe.
        unsafe { libc::_exit(78) };
    }

    /// A host handler that lets the second thread fault while the first is inside it,
    /// waits until that one is in the SDK's `begin`, then puts the default action back
    /// and returns (for both faults), as Rust's own handler does.
    pub(crate) fn install_releasing_host() {
        extern "C" fn host(_: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
            use std::sync::atomic::Ordering;
            if HOST_CALLS.fetch_add(1, Ordering::AcqRel) == 0 {
                SECOND_GO.store(true, Ordering::Release);
                wait_for(&SECOND_IN_BEGIN);
            }
            // SAFETY: async-signal-safe.
            unsafe { libc::signal(libc::SIGSEGV, libc::SIG_DFL) };
        }
        // SAFETY: installing a handler with a zeroed, then filled-in, sigaction.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = host as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(libc::SIGSEGV, &sa, std::ptr::null_mut());
        }
    }

    /// Hold the second fault in its `begin` until the first has ended its flight (its
    /// report complete, the process about to die of it), then let it go and keep the
    /// first from returning until the second has decided what to do.
    pub(crate) fn tap_second_fault_phases() {
        use bugsee_native_api::{CrashEvent, EvidenceSink, Outcome, Ticket};
        use std::sync::atomic::Ordering;
        struct Phases(std::sync::atomic::AtomicUsize);
        // SAFETY: a test sink; it waits on flags and keeps nothing.
        unsafe impl EvidenceSink for Phases {
            fn begin(&self, ev: &CrashEvent) -> Ticket {
                if self.0.fetch_add(1, Ordering::AcqRel) == 1 {
                    SECOND_TID.store(ev.tid, Ordering::Release);
                    SECOND_IN_BEGIN.store(true, Ordering::Release);
                    wait_for(&FIRST_ENDED);
                }
                Ticket::NONE
            }
            fn unwind(&self, ev: &CrashEvent, _: Ticket) {
                if ev.tid == SECOND_TID.load(Ordering::Acquire) {
                    SECOND_DECIDED.store(true, Ordering::Release);
                }
            }
            fn commit(&self, ev: &CrashEvent, _: Ticket) -> Outcome {
                if ev.tid == SECOND_TID.load(Ordering::Acquire) {
                    SECOND_DECIDED.store(true, Ordering::Release);
                }
                Outcome::Done
            }
            fn end(&self) {
                // The first flight to end is the first fault's.
                if !FIRST_ENDED.swap(true, Ordering::AcqRel) {
                    wait_for(&SECOND_DECIDED);
                }
            }
        }
        bugsee_native::tap_primary_sink_for_test(std::sync::Arc::new(Phases(
            std::sync::atomic::AtomicUsize::new(0),
        )));
    }

    /// A host `SIGSEGV` handler (installed before the SDK's) that holds the FIRST fault
    /// inside it, and puts the default action back and returns for any later one: what
    /// Rust's own handler does for a fault that is not a stack overflow.
    pub(crate) fn install_returning_host() {
        extern "C" fn host(_: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
            use std::sync::atomic::Ordering;
            if HOST_CALLS.fetch_add(1, Ordering::AcqRel) == 0 {
                HOST_ENTERED.store(true, Ordering::Release);
                // Bounded: the process is ended from the second fault. Ending here with a
                // code of its own tells the test the second fault never got that far.
                let ts = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 1_000_000,
                };
                for _ in 0..30_000 {
                    // SAFETY: async-signal-safe.
                    unsafe { libc::nanosleep(&ts, std::ptr::null_mut()) };
                }
                // SAFETY: async-signal-safe.
                unsafe { libc::_exit(77) };
            }
            // SAFETY: as above.
            unsafe { libc::signal(libc::SIGSEGV, libc::SIG_DFL) };
        }
        // SAFETY: installing a handler with a zeroed, then filled-in, sigaction.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = host as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(libc::SIGSEGV, &sa, std::ptr::null_mut());
        }
    }

    pub(crate) static GATE_WAITING: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    pub(crate) static A_HELD: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    pub(crate) static NEVER: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    pub(crate) static FORK_DONE: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    pub(crate) static HOLD_ONCE: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    /// What the first fault's report does at the point where its fault is decided
    /// fatal: 0 waits for another thread to reach the gate, 1 also waits for ever
    /// (bounded by the wait itself), 2 faults again, 3 fixes the page, 4 waits for a
    /// forked child, 5 has another component put a handler that fixes the page.
    pub(crate) static HOLD_MODE: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    /// A host handler (installed before the SDK's) that gives the fault up, as Rust's
    /// own does for a fault that is not a stack overflow: the default action back,
    /// then return. With `reinstalls` it puts a handler of its own there instead,
    /// which fixes the page.
    pub(crate) fn install_giving_up_host(reinstalls: bool) {
        static REINSTALLS: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        REINSTALLS.store(reinstalls, std::sync::atomic::Ordering::Release);
        extern "C" fn host(sig: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
            // SAFETY: async-signal-safe.
            unsafe {
                if REINSTALLS.load(std::sync::atomic::Ordering::Acquire) {
                    let mut sa: libc::sigaction = std::mem::zeroed();
                    sa.sa_sigaction = crate::other_host as *const () as usize;
                    sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
                    libc::sigemptyset(&mut sa.sa_mask);
                    libc::sigaction(sig, &sa, std::ptr::null_mut());
                } else {
                    libc::signal(sig, libc::SIG_DFL);
                }
            }
        }
        for sig in [libc::SIGSEGV, libc::SIGBUS] {
            // SAFETY: installing a handler with a zeroed, then filled-in, sigaction.
            unsafe {
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = host as *const () as usize;
                sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
                libc::sigemptyset(&mut sa.sa_mask);
                libc::sigaction(sig, &sa, std::ptr::null_mut());
            }
        }
    }

    /// Taps for the gate cases: the sink where the first fault is decided fatal
    /// (its frames are not written yet), and the point where a thread starts to wait.
    pub(crate) fn setup_gate_case(kind: &str) {
        use bugsee_native_api::EvidenceSink;
        use std::sync::atomic::Ordering;
        struct Hold;
        // SAFETY: a test sink; it waits on flags and keeps nothing.
        unsafe impl EvidenceSink for Hold {
            fn fatal_decided(&self, _: bugsee_native_api::Ticket) {
                if HOLD_ONCE.swap(true, Ordering::AcqRel) {
                    return;
                }
                A_HELD.store(true, Ordering::Release);
                SECOND_GO.store(true, Ordering::Release);
                match HOLD_MODE.load(Ordering::Acquire) {
                    0 | 1 => {
                        wait_for(&GATE_WAITING);
                        // SAFETY: async-signal-safe.
                        unsafe { libc::write(1, b"GATED\n".as_ptr().cast(), 6) };
                        if HOLD_MODE.load(Ordering::Acquire) == 1 {
                            wait_for(&NEVER);
                        }
                    }
                    2 => crate::fault_illegal_instruction(),
                    3 => {
                        let p = PAGE.load(Ordering::Acquire);
                        // SAFETY: async-signal-safe.
                        unsafe {
                            libc::mprotect(
                                p as *mut libc::c_void,
                                1,
                                libc::PROT_READ | libc::PROT_WRITE,
                            )
                        };
                    }
                    5 => {
                        // Another component puts a handler of its own over ours while
                        // the report is written; it fixes the page.
                        for sig in [libc::SIGSEGV, libc::SIGBUS] {
                            // SAFETY: async-signal-safe.
                            unsafe {
                                let mut sa: libc::sigaction = std::mem::zeroed();
                                sa.sa_sigaction = crate::other_host as *const () as usize;
                                sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
                                libc::sigemptyset(&mut sa.sa_mask);
                                libc::sigaction(sig, &sa, std::ptr::null_mut());
                            }
                        }
                    }
                    _ => wait_for(&FORK_DONE),
                }
            }
        }
        bugsee_native::tap_primary_sink_for_test(std::sync::Arc::new(Hold));
        fn waiting() {
            // SAFETY: async-signal-safe.
            unsafe { libc::write(1, b"WAITING\n".as_ptr().cast(), 8) };
            GATE_WAITING.store(true, std::sync::atomic::Ordering::Release);
        }
        fn waited_for_itself() {
            // SAFETY: async-signal-safe.
            unsafe { libc::_exit(76) };
        }
        let (mode, tap, wait_ms): (usize, fn(), u32) = match kind {
            "gate_wait_is_bounded" => (1, waiting, 2_000),
            "gate_stop_while_waiting" => (1, waiting, 20_000),
            "gate_not_for_itself" => (2, waited_for_itself, 20_000),
            "gate_host_recovers_later" | "gate_host_reinstalls" => (3, waiting, 0),
            "gate_handler_put_meanwhile" => (5, waiting, 0),
            "gate_fork_child" => (4, waiting, 20_000),
            _ => (0, waiting, 0),
        };
        HOLD_MODE.store(mode, Ordering::Release);
        bugsee_native::tap_gate_wait_for_test(tap);
        if wait_ms != 0 {
            bugsee_native::set_gate_wait_for_test(wait_ms);
        }
    }

    /// Ends the process on the spot, as the first fault's default action does when its
    /// host has returned. (`_exit`, not a signal: a signal to oneself is not delivered
    /// at once on every platform.)
    pub(crate) fn kill_self() {
        // SAFETY: async-signal-safe.
        unsafe { libc::_exit(79) };
    }
}
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
use second_fault_support::*;

/// The second handler a host puts in place of its first (see `install_giving_up_host`):
/// it fixes the page.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
extern "C" fn other_host(_: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
    let p = PAGE.load(std::sync::atomic::Ordering::Acquire);
    // SAFETY: async-signal-safe.
    unsafe {
        libc::mprotect(
            p as *mut libc::c_void,
            1,
            libc::PROT_READ | libc::PROT_WRITE,
        )
    };
}

/// How many times the stand-in hosts of the nested-signal cases swallowed their
/// signal: the first (`SIGSEGV`) and the second (`SIGBUS` or `SIGABRT`).
#[cfg(any(target_os = "linux", target_os = "android"))]
static SWALLOWED_SEGV: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(any(target_os = "linux", target_os = "android"))]
static SWALLOWED_NESTED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Host handlers (installed before the SDK) for `SIGSEGV`, `SIGBUS` and `SIGABRT`
/// that count the signal and return: a host that swallows what is sent to it.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn install_swallowing_hosts() {
    use std::sync::atomic::Ordering;
    extern "C" fn host(sig: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
        let counter = if sig == libc::SIGSEGV {
            &SWALLOWED_SEGV
        } else {
            &SWALLOWED_NESTED
        };
        counter.fetch_add(1, Ordering::AcqRel);
    }
    for sig in [libc::SIGSEGV, libc::SIGBUS, libc::SIGABRT] {
        // SAFETY: installing a handler with a zeroed, then filled-in, sigaction.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = host as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

/// Tap the primary sink so that the first `begin` of the handler (which runs on a
/// pivot stack, on a small alternate stack) sends `sig` to its own thread: the
/// signal arrives while that handler is live, deterministically.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn send_on_begin(sig: libc::c_int) {
    use bugsee_native_api::{CrashEvent, EvidenceSink, Ticket};
    struct SendOnBegin {
        sig: libc::c_int,
        once: std::sync::atomic::AtomicBool,
    }
    // SAFETY: a test sink; it makes one syscall and keeps nothing.
    unsafe impl EvidenceSink for SendOnBegin {
        fn begin(&self, _: &CrashEvent) -> Ticket {
            if !self.once.swap(true, std::sync::atomic::Ordering::AcqRel) {
                // SAFETY: plain syscalls.
                unsafe {
                    libc::syscall(
                        libc::SYS_tgkill,
                        libc::getpid(),
                        libc::syscall(libc::SYS_gettid),
                        self.sig,
                    );
                }
            }
            Ticket::NONE
        }
    }
    bugsee_native::tap_primary_sink_for_test(std::sync::Arc::new(SendOnBegin {
        sig,
        once: std::sync::atomic::AtomicBool::new(false),
    }));
}

struct Crashed {
    marker: String,
    modules: String,
    stdout: String,
    status: std::process::ExitStatus,
}

fn spawn_child(kind: &str, marker: &std::path::Path) -> std::process::Output {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["crash_matrix", "--exact", "--nocapture"])
        .env(KIND_ENV, kind)
        .env(PATH_ENV, marker);
    output_with_timeout(cmd, std::time::Duration::from_secs(60))
}

/// Run `cmd` to completion, killing it if it outlives `limit`, so a regression
/// that hangs the child fails fast instead of stalling the job.
fn output_with_timeout(mut cmd: Command, limit: std::time::Duration) -> std::process::Output {
    use std::io::Read;
    use std::process::Stdio;
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn child");
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let t_out = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = out.read_to_end(&mut v);
        v
    });
    let t_err = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = err.read_to_end(&mut v);
        v
    });
    let started = std::time::Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().expect("try_wait") {
            break s;
        }
        if started.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            panic!("child did not exit within {limit:?}; killed");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    std::process::Output {
        status,
        stdout: t_out.join().unwrap_or_default(),
        stderr: t_err.join().unwrap_or_default(),
    }
}

/// A directory of its own for every call: tests run in parallel and several run the
/// same `kind`, and each one removes its directory when it is done.
fn scratch_dir(kind: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("bugsee-matrix-{}-{n}-{kind}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn crash(kind: &str) -> Crashed {
    let dir = scratch_dir(kind);
    let marker = dir.join("crash_info.bgsfile");
    let output = spawn_child(kind, &marker);

    let c = Crashed {
        marker: std::fs::read_to_string(&marker).unwrap_or_default(),
        modules: std::fs::read_to_string(dir.join("crash_modules.bgsfile")).unwrap_or_default(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        status: output.status,
    };
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !c.status.success(),
        "[{kind}] child must die, not exit cleanly; stdout={:?}",
        c.stdout
    );
    c
}

fn frames(marker: &str) -> Vec<usize> {
    marker
        .lines()
        .flat_map(|l| l.split_whitespace())
        .filter_map(|t| t.strip_prefix("frame=0x"))
        .filter_map(|h| usize::from_str_radix(h, 16).ok())
        .collect()
}

fn recorded_signal(marker: &str) -> Option<i32> {
    marker
        .split_whitespace()
        .find_map(|t| t.strip_prefix("signal="))
        .and_then(|v| v.parse().ok())
}

fn crash_fn_from(stdout: &str) -> Option<usize> {
    stdout
        .lines()
        .find_map(|l| l.strip_prefix("CRASH_FN=0x"))
        .and_then(|h| usize::from_str_radix(h.trim(), 16).ok())
}

/// What the report will say about the fault, read back the way recovery reads it:
/// the symbolic `si_code`, the cause, and the crashing thread.
fn assert_identity_and_names(kind: &str, marker: &str) {
    use bugsee_evidence::parse::parse_crash_info;
    use bugsee_evidence::signal::{crash_cause, signal_code_name};

    let info = parse_crash_info(marker);
    let facts = bugsee_evidence::signal::FaultFacts {
        number: info.number,
        code: info.code,
        native_signal: info.native_signal,
        addr: usize::from_str_radix(info.addr.trim_start_matches("0x"), 16).unwrap(),
        addr_unknown: false,
        sp: info.sp,
        exception: info.exception,
        pc: info.frames.first().copied().unwrap_or(0),
        sent: info.sent,
    };
    let real = if info.native_signal != 0 {
        info.native_signal
    } else {
        info.number
    };
    let code_name = signal_code_name(real, info.code);
    let cause = crash_cause(&facts);
    let prefix = match kind {
        "segv"
        | "segv_thread"
        | "stack_overflow"
        | "stack_overflow_thread"
        | "segv_small_altstack"
        | "segv_small_altstack_two_threads"
        | "stack_overflow_small_altstack" => "SEGV_",
        "ill" => "ILL_",
        "fpe" => "FPE_",
        "bus" => "BUS_",
        "abort" | "assert" | "assert_long" => "SI_",
        other => panic!("no expectation for {other}"),
    };
    // Apple records an EXC_BAD_ACCESS as SIGSEGV with the code of whichever
    // signal the kernel raised, so a fault may carry a bus code there.
    let apple_bad_access = cfg!(target_vendor = "apple") && prefix == "SEGV_";
    // Darwin raises an `abort()` with no code at all, so there is no name to give.
    let apple_abort = cfg!(target_vendor = "apple") && prefix == "SI_";
    assert!(
        code_name
            .is_some_and(|n| n.starts_with(prefix) || (apple_bad_access && n.starts_with("BUS_")))
            || (apple_abort && code_name.is_none()),
        "[{kind}] code name {code_name:?} for {marker:?}"
    );
    let want_cause = match kind {
        "segv" | "segv_thread" | "segv_small_altstack" | "segv_small_altstack_two_threads" => {
            Some("null pointer dereference")
        }
        "stack_overflow" | "stack_overflow_thread" | "stack_overflow_small_altstack" => {
            Some("stack overflow")
        }
        "ill" => Some("illegal instruction"),
        "fpe" => Some("integer divide by zero"),
        // Darwin gives `abort()`, `raise` and `kill` one code: arm64 proves the signal
        // was sent from the exception state, x86_64 cannot say.
        "abort" | "assert" | "assert_long"
            if cfg!(all(target_vendor = "apple", target_arch = "aarch64")) =>
        {
            Some("SIGABRT sent by syscall (abort, raise or kill)")
        }
        "abort" | "assert" | "assert_long" if cfg!(target_vendor = "apple") => {
            Some("SIGABRT (abort, raise or kill)")
        }
        "abort" | "assert" | "assert_long" => Some("abort() or raise(SIGABRT) called"),
        _ => None,
    };
    if let Some(want) = want_cause {
        assert_eq!(cause, Some(want), "[{kind}] cause for {marker:?}");
    } else {
        assert!(cause.is_some(), "[{kind}] no cause for {marker:?}");
    }

    // Who crashed: a thread id, and the name where the thread has one.
    assert!(info.tid != 0, "[{kind}] no tid in {marker:?}");
    if kind.ends_with("_thread")
        || kind.ends_with("_small_altstack")
        || kind.ends_with("_two_threads")
    {
        assert_eq!(
            info.thread_name.as_deref(),
            Some(WORKER_NAME),
            "[{kind}] {marker:?}"
        );
    } else {
        assert!(
            info.thread_name.as_deref().is_some_and(|n| !n.is_empty()),
            "[{kind}] no thread name in {marker:?}"
        );
    }
    // The fault is on a thread's own stack: the stack pointer is recorded.
    assert!(info.sp != 0, "[{kind}] no sp in {marker:?}");

    // The text of a failed assert is the abort message; nothing else has one.
    if kind == "assert" || kind == "assert_long" {
        let message = info.abort_message.as_deref().unwrap_or_default();
        assert!(
            message.ends_with("matrix.c:42: matrix_fn: Assertion `matrix_value == 0' failed."),
            "[{kind}] abort message {message:?} in {marker:?}"
        );
        // The long one is past a piece of the writer's, and arrives whole.
        assert_eq!(message.len() > 300, kind == "assert_long", "{message:?}");
    } else {
        assert_eq!(info.abort_message, None, "[{kind}] {marker:?}");
    }
}

/// One test, one table: the child re-enters this same function (see `crash`).
#[test]
fn crash_matrix() {
    run_as_child_if_requested();

    // (kind, signal the marker must record)
    // `mut` is only needed on targets where one of the cfg-gated pushes below exists.
    #[allow(unused_mut)]
    let mut cases: Vec<(&str, i32)> = vec![
        ("segv", libc::SIGSEGV),
        ("segv_thread", libc::SIGSEGV),
        ("stack_overflow", libc::SIGSEGV),
        ("stack_overflow_thread", libc::SIGSEGV),
        ("abort", libc::SIGABRT),
        ("ill", libc::SIGILL),
    ];
    // Only x86 has a trapping integer divide.
    #[cfg(target_arch = "x86_64")]
    cases.push(("fpe", libc::SIGFPE));
    // Apple reports every EXC_BAD_ACCESS as SIGSEGV (including the kernel's
    // bus-error flavour), so the real-SIGBUS case is only meaningful elsewhere.
    #[cfg(not(target_vendor = "apple"))]
    cases.push(("bus", libc::SIGBUS));
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        cases.push(("assert", libc::SIGABRT));
        cases.push(("assert_long", libc::SIGABRT));
    }

    for (kind, want_signal) in cases {
        let c = crash(kind);
        assert_eq!(
            recorded_signal(&c.marker),
            Some(want_signal),
            "[{kind}] wrong signal recorded: {:?}",
            c.marker
        );
        assert!(
            c.marker.contains("address=0x") && c.marker.contains("time="),
            "[{kind}] marker header incomplete: {:?}",
            c.marker
        );
        let fr = frames(&c.marker);
        assert!(!fr.is_empty(), "[{kind}] no frames: {:?}", c.marker);
        assert!(fr.len() <= 64, "[{kind}] frame cap exceeded: {}", fr.len());

        assert_identity_and_names(kind, &c.marker);

        // The crash is a fatal signal to the OS too: the handler must let the
        // process die rather than swallow it. (Rust's own stack-overflow handler
        // converts that case to an abort, so only assert "a signal killed it".)
        assert!(
            c.status.signal().is_some(),
            "[{kind}] process was not terminated by a signal: {:?}",
            c.status
        );

        // The stack starts at the crash site, not the handler. Linux reads the
        // PC from the signal's ucontext, so it is exact there. A debug build
        // faults inside the `write_volatile` helper one call below the crash
        // function, so the function may be frame 0 or 1 — the handler's own
        // frames (7 deep) can never satisfy that.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(f) = crash_fn_from(&c.stdout) {
            assert!(
                fr.iter().take(2).any(|pc| (f..f + 512).contains(pc)),
                "[{kind}] crash function at {f:#x} is not in the first frames {:x?}; \
                 the handler's own frames leaked into the report",
                &fr[..fr.len().min(4)]
            );
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = crash_fn_from(&c.stdout);

        // Golden: the exact masked bytes of both files (see `common`).
        common::check_golden(
            &format!("{kind}.crash.info"),
            &common::mask_crash_info(&c.marker),
        );
        common::check_golden(
            &format!("{kind}.crash.modules"),
            &common::mask_modules(&c.modules, &common::test_binary_stem()),
        );
    }
}

/// What a report says of a `SIGABRT` that no fault raised, on Apple: `abort()`,
/// `raise` and `kill` all arrive with code 0, so the wording must not claim one of
/// them. arm64 proves from the exception state that the signal was sent (`sent=1`);
/// x86_64 cannot, and says what it could be.
#[test]
#[cfg(target_vendor = "apple")]
fn a_sent_sigabrt_is_worded_by_what_it_could_be_on_apple() {
    use bugsee_evidence::parse::parse_crash_info;
    use bugsee_evidence::signal::{crash_cause, FaultFacts};

    for kind in ["abort", "raise_abort"] {
        let c = crash(kind);
        let info = parse_crash_info(&c.marker);
        assert_eq!(info.number, libc::SIGABRT, "[{kind}] {:?}", c.marker);
        assert_eq!(info.code, 0, "[{kind}] {:?}", c.marker);
        let proven = cfg!(target_arch = "aarch64");
        assert_eq!(info.sent, proven, "[{kind}] {:?}", c.marker);
        let cause = crash_cause(&FaultFacts {
            number: info.number,
            code: info.code,
            sent: info.sent,
            ..FaultFacts::default()
        });
        assert_eq!(
            cause,
            Some(if proven {
                "SIGABRT sent by syscall (abort, raise or kill)"
            } else {
                "SIGABRT (abort, raise or kill)"
            }),
            "[{kind}] {:?}",
            c.marker
        );
    }
}

/// A `SIGSEGV` that was only sent (`raise`) and that the host swallows (Rust's own
/// handler resets the default action and returns) is not a crash: the process
/// lives and no marker is left, on Apple arm64 where the exception state proves it
/// was sent. (Apple x86_64 cannot tell it from a fault, so a marker may remain there
/// until the session ends cleanly.)
#[test]
#[cfg(all(target_vendor = "apple", target_arch = "aarch64"))]
fn a_swallowed_sent_sigsegv_leaves_no_marker_on_apple_arm64() {
    let dir = scratch_dir("raise_segv");
    let marker = dir.join("crash_info.bgsfile");
    let output = spawn_child("raise_segv", &marker);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let left = std::fs::read_to_string(&marker).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(output.status.success(), "{:?} {stdout:?}", output.status);
    assert!(stdout.contains("SURVIVED_RAISE"), "{stdout:?}");
    assert!(left.is_empty(), "a swallowed sent signal left {left:?}");
}

/// A thread made outside Rust (no alternate signal stack) that gets one from
/// `prepare_current_thread` still reaches the handler on a stack overflow.
#[test]
fn a_stack_overflow_on_a_prepared_foreign_thread_is_captured() {
    let c = crash("stack_overflow_foreign_thread");
    assert_eq!(
        recorded_signal(&c.marker),
        Some(libc::SIGSEGV),
        "{:?}",
        c.marker
    );
    assert!(!frames(&c.marker).is_empty(), "no frames: {:?}", c.marker);
    assert!(c.status.signal().is_some(), "{:?}", c.status);
}

/// The documented limit, and the control for the test above: a thread made
/// outside Rust is only covered once something calls `prepare_current_thread` on
/// it (the facade and C ABI expose that call, and the SDK's own threads make it
/// themselves).
///
/// Here: the same overflow
/// on a thread that did not call `prepare_current_thread` has nowhere to run the
/// handler, so the process dies of the signal with no marker. (Not on Android,
/// whose C library gives every thread a stack of its own.)
#[cfg(not(target_os = "android"))]
#[test]
fn a_stack_overflow_on_an_unprepared_foreign_thread_leaves_no_marker() {
    let c = crash("stack_overflow_unprepared_foreign_thread");
    assert!(c.marker.is_empty(), "unexpected marker: {:?}", c.marker);
    // The kernel decides which signal ends it (SIGSEGV on Linux; macOS differs).
    assert!(c.status.signal().is_some(), "{:?}", c.status);
}

/// `prepare_current_thread` is idempotent, never replaces a stack the thread
/// already has, and works before the handler is installed.
#[test]
fn prepare_current_thread_contract() {
    let kind = "prepare_contract";
    let dir = scratch_dir(kind);
    let out = spawn_child(kind, &dir.join("crash_info.bgsfile"));
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("PREPARE_CONTRACT_OK"),
        "{:?} stdout={stdout:?} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A handler that can block (here: on a FIFO with no reader, standing in for a
/// dead network mount) must not turn a crash into a hang. The watchdog kills the
/// process with `SIGALRM` once the handler's budget is spent.
#[test]
fn a_hung_handler_is_killed_instead_of_hanging() {
    let dir = scratch_dir("hung");
    let marker = dir.join("crash_info.bgsfile");
    let c_path = std::ffi::CString::new(marker.to_str().unwrap()).unwrap();
    // SAFETY: valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0, "mkfifo");

    let started = std::time::Instant::now();
    let output = spawn_child("hung_handler", &marker);
    let took = started.elapsed();
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(
        output.status.signal(),
        Some(libc::SIGALRM),
        "a wedged handler must be ended by the watchdog, got {:?}",
        output.status
    );
    assert!(
        took < std::time::Duration::from_secs(30),
        "the watchdog took {took:?}"
    );
}

/// The SDK must not swallow a crash another handler installed earlier wants to
/// see: after recording its marker, the previous handler still runs.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_previously_installed_handler_still_runs_after_ours() {
    let dir = scratch_dir("host");
    let marker = dir.join("crash_info.bgsfile");
    let output = spawn_child("host_handler", &marker);
    let written = std::fs::read_to_string(&marker).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        written.contains("signal=11"),
        "our marker is written first: {written:?}"
    );
    assert_eq!(
        output.status.code(),
        Some(77),
        "the host's handler must run and decide the exit; got {:?}",
        output.status
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("HOST_HANDLER_RAN"));
}

/// #223: a thread whose alternate signal stack is too small for the handler's own
/// phases (every spawned Rust thread's 8 KiB, less a CPU-dependent kernel frame)
/// used to die of the overflow with no report at all.
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod small_altstack {
    use super::*;

    fn assert_reported(kind: &str, c: &Crashed) {
        assert_eq!(
            recorded_signal(&c.marker),
            Some(libc::SIGSEGV),
            "[{kind}] no marker for the fault: {:?} (status {:?})",
            c.marker,
            c.status
        );
        let fr = frames(&c.marker);
        // More than the faulting PC the header already carries: the unwind ran.
        assert!(fr.len() > 1, "[{kind}] header only: {:?}", c.marker);
        if let Some(f) = crash_fn_from(&c.stdout) {
            assert!(
                fr.iter().take(2).any(|pc| (f..f + 512).contains(pc)),
                "[{kind}] the crash function at {f:#x} is not first in {:x?}",
                &fr[..fr.len().min(4)]
            );
        }
        assert_identity_and_names(kind, &c.marker);
    }

    #[test]
    fn a_fault_on_a_thread_with_a_tiny_alternate_stack_is_reported() {
        let c = crash("segv_small_altstack");
        assert_reported("segv_small_altstack", &c);
        assert_eq!(c.status.signal(), Some(libc::SIGSEGV), "{:?}", c.status);
    }

    #[test]
    fn a_stack_overflow_on_a_thread_with_a_tiny_alternate_stack_is_reported() {
        let c = crash("stack_overflow_small_altstack");
        assert_reported("stack_overflow_small_altstack", &c);
        assert!(c.status.signal().is_some(), "{:?}", c.status);
    }

    /// With `SIGABRT` not selected nothing reports the host's own `abort()`, so the
    /// frames must already be in the marker when the host runs.
    #[test]
    fn an_overflow_on_a_tiny_stack_is_complete_before_the_host_aborts() {
        let c = crash("stack_overflow_small_altstack_no_abrt");
        assert_eq!(
            recorded_signal(&c.marker),
            Some(libc::SIGSEGV),
            "{:?}",
            c.marker
        );
        assert!(frames(&c.marker).len() > 1, "no frames: {:?}", c.marker);
        assert!(c.status.signal().is_some(), "{:?}", c.status);
    }

    /// The host's handler is not moved: it runs on the thread's alternate stack, as
    /// it would without the SDK, and still decides the exit.
    #[test]
    fn a_host_handler_still_runs_on_the_threads_own_alternate_stack() {
        let dir = scratch_dir("small-host");
        let marker = dir.join("crash_info.bgsfile");
        let output = spawn_child("segv_small_altstack_host", &marker);
        let written = std::fs::read_to_string(&marker).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            output.status.code(),
            Some(77),
            "{:?} {stdout:?}",
            output.status
        );
        assert!(stdout.contains("HOST_ON_ALTSTACK"), "{stdout:?}");
        assert!(stdout.contains("HOST_HANDLER_RAN"), "{stdout:?}");
        assert!(
            written.contains("signal=11"),
            "our marker first: {written:?}"
        );
    }

    /// Two threads in the handler at once take a stack each; whichever wins the
    /// marker writes it whole, and the process still dies of the fault.
    #[test]
    fn two_threads_faulting_at_once_on_tiny_stacks_are_reported() {
        let c = crash("segv_small_altstack_two_threads");
        assert_reported("segv_small_altstack_two_threads", &c);
        assert_eq!(c.status.signal(), Some(libc::SIGSEGV), "{:?}", c.status);
    }

    /// A signal SENT to a thread (`pthread_kill`) while its handler runs on a pivot
    /// would, if deliverable, get its frame built at the top of the alternate stack,
    /// over the live handler's siginfo, ucontext and entry frame, and the first
    /// handler would then return through them. It waits instead, and a host that
    /// swallows it still does, after the first one is over.
    #[test]
    fn a_fault_signal_sent_during_the_pivot_waits_for_it_and_the_host_swallows_it() {
        let dir = scratch_dir("nested-bus");
        let marker = dir.join("crash_info.bgsfile");
        let output = spawn_child("nested_sent_bus", &marker);
        let _ = std::fs::remove_dir_all(&dir);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "the process must live: {:?} {stdout:?}",
            output.status
        );
        assert!(stdout.contains("SURVIVED_RAISE"), "{stdout:?}");
        assert!(stdout.contains("HOST_SEGV=1 HOST_NESTED=1"), "{stdout:?}");
    }

    /// The same with `SIGABRT`, which the SDK treats as ending the process when it
    /// reaches the host's stage: it ends of `SIGABRT`, as the host's own `abort()`
    /// would, and the report of the first signal is not lost to it.
    #[test]
    fn an_abort_sent_during_the_pivot_ends_the_process_with_the_first_report_kept() {
        let dir = scratch_dir("nested-abort");
        let marker = dir.join("crash_info.bgsfile");
        let output = spawn_child("nested_sent_abort", &marker);
        let written = std::fs::read_to_string(&marker).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            output.status.signal(),
            Some(libc::SIGABRT),
            "{:?} {stdout:?}",
            output.status
        );
        assert!(!stdout.contains("SURVIVED_RAISE"), "{stdout:?}");
        assert!(
            written.contains("signal=11"),
            "the first fault: {written:?}"
        );
        assert!(frames(&written).len() > 1, "header only: {written:?}");
    }

    /// More threads in the handler than there are pivot stacks: the extra ones keep
    /// the old behaviour (they may not manage to record), and nothing hangs.
    #[test]
    fn running_out_of_pivot_stacks_falls_back_without_hanging() {
        let dir = scratch_dir("small-exhausted");
        let marker = dir.join("crash_info.bgsfile");
        let output = spawn_child("segv_small_altstack_exhausted", &marker);
        let written = std::fs::read_to_string(&marker).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("RING_FULL"),
            "the ring was never filled, so nothing was exhausted: {:?} {:?}",
            output.status,
            String::from_utf8_lossy(&output.stdout)
        );
        // The threads past the ring run as before, on a stack too small for them, so
        // how the process ends (the host's exit, the fault, or the host's abort after
        // a refault) is not the point; a hang, ended by the watchdog, would be.
        assert!(
            output.status.code() == Some(77)
                || matches!(output.status.signal(), Some(s) if s != libc::SIGALRM),
            "the process must end of the host's exit or a fault, not hang: {:?}",
            output.status
        );
        // A report was started (which fault it ends up naming depends on which thread
        // got furthest on a stack that is too small for the old path).
        assert!(written.contains("signal="), "marker: {written:?}");
    }
}

/// #243: a second thread's fatal fault replaces the report of the first, which is
/// still in its host's handler. The first report is never truncated in place.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
mod second_fault {
    use super::*;

    /// The process ends while the second report is half written: the first stays.
    #[test]
    fn a_report_half_written_over_the_first_leaves_the_first_whole() {
        let c = crash("second_fault_midwrite");
        assert_eq!(c.status.code(), Some(79), "{:?}", c.status);
        assert_eq!(
            recorded_signal(&c.marker),
            Some(libc::SIGSEGV),
            "no marker: {:?}",
            c.marker
        );
        assert!(
            c.marker.contains("thread=first-fault"),
            "the first fault's report was replaced: {:?}",
            c.marker
        );
        // Where its alternate stack is too small to wait with the frames, the first
        // report is complete before the host runs, and must stay so.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert!(frames(&c.marker).len() > 1, "no frames: {:?}", c.marker);
    }

    /// When the second report completes it replaces the first, whole, and nothing is
    /// left beside it.
    #[test]
    fn a_completed_second_report_replaces_the_first() {
        let dir = scratch_dir("second-fault");
        let marker = dir.join("crash_info.bgsfile");
        let output = spawn_child("second_fault_replaces", &marker);
        let written = std::fs::read_to_string(&marker).unwrap_or_default();
        let mut names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("crash_info"))
            .collect();
        names.sort();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            output.status.signal(),
            Some(libc::SIGSEGV),
            "{:?}",
            output.status
        );
        assert!(written.contains("thread=second-fault"), "{written:?}");
        assert!(frames(&written).len() > 1, "no frames: {written:?}");
        assert_eq!(
            names,
            ["crash_info.bgsfile"],
            "a stray file beside the marker"
        );
    }

    /// Where the replacement cannot be built beside the marker (here the name it is
    /// built under is taken by a directory), the second report is written in place,
    /// as before, rather than lost.
    #[test]
    fn a_second_report_is_written_in_place_when_it_cannot_be_staged() {
        let dir = scratch_dir("second-fault-blocked");
        let marker = dir.join("crash_info.bgsfile");
        std::fs::create_dir(dir.join("crash_info.bgsfile.tmp")).unwrap();
        let output = spawn_child("second_fault_replaces", &marker);
        let written = std::fs::read_to_string(&marker).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            output.status.signal(),
            Some(libc::SIGSEGV),
            "{:?}",
            output.status
        );
        assert!(written.contains("thread=second-fault"), "{written:?}");
        assert!(frames(&written).len() > 1, "no frames: {written:?}");
    }

    /// A sent `SIGABRT` that a host swallows is decided fatal (it cannot be told from
    /// an `abort()`) and leaves a complete report, but the process lives: the crash
    /// that follows must replace it, not be dropped for it.
    #[test]
    fn a_crash_after_a_swallowed_abort_is_still_reported() {
        let c = crash("survived_abort_then_segv");
        assert!(c.stdout.contains("SURVIVED_ABORT"), "{:?}", c.stdout);
        assert_eq!(c.status.signal(), Some(libc::SIGSEGV), "{:?}", c.status);
        assert_eq!(
            recorded_signal(&c.marker),
            Some(libc::SIGSEGV),
            "{:?}",
            c.marker
        );
    }

    /// The same on another thread, at once: the crash is what is reported, not the
    /// abort the process survived.
    #[test]
    fn a_crash_on_another_thread_right_after_a_swallowed_abort_is_reported() {
        let c = crash("survived_abort_then_other_thread_segv");
        assert!(c.stdout.contains("SURVIVED_ABORT"), "{:?}", c.stdout);
        assert_eq!(c.status.signal(), Some(libc::SIGSEGV), "{:?}", c.status);
        assert_eq!(
            recorded_signal(&c.marker),
            Some(libc::SIGSEGV),
            "{:?}",
            c.marker
        );
    }

    /// The same on the thread that decided it, at once: that proves the process
    /// survived, and the crash is recorded.
    #[test]
    fn a_crash_on_the_same_thread_after_a_fault_the_process_survived_is_reported() {
        let c = crash("survived_fault_then_ill_at_once");
        assert!(c.stdout.contains("SURVIVED_SEGV"), "{:?}", c.stdout);
        assert_eq!(c.status.signal(), Some(libc::SIGILL), "{:?}", c.status);
        assert_eq!(
            recorded_signal(&c.marker),
            Some(libc::SIGILL),
            "{:?}",
            c.marker
        );
    }

    /// A fault decided fatal that the process survived (the page was mapped before the
    /// retry) is no reason to drop a crash of another thread much later.
    #[test]
    fn a_crash_long_after_a_fault_the_process_survived_is_reported() {
        let c = crash("survived_fault_then_late_ill");
        assert!(c.stdout.contains("SURVIVED_SEGV"), "{:?}", c.stdout);
        assert_eq!(c.status.signal(), Some(libc::SIGILL), "{:?}", c.status);
        assert_eq!(
            recorded_signal(&c.marker),
            Some(libc::SIGILL),
            "{:?}",
            c.marker
        );
    }

    /// The first thread's host gives its fault up and returns; its report is still
    /// being written when a second thread faults. The second waits: the process dies
    /// of the first fault, whose report has its frames.
    #[test]
    fn a_second_thread_faulting_during_the_first_report_waits_for_it() {
        let c = crash("gate_second_thread");
        assert!(c.stdout.contains("GATED"), "{:?}", c.stdout);
        assert_eq!(c.status.signal(), Some(libc::SIGSEGV), "{:?}", c.status);
        assert!(
            c.marker.contains("thread=first-fault"),
            "the report is not the first fault's: {:?}",
            c.marker
        );
        assert!(frames(&c.marker).len() > 1, "no frames: {:?}", c.marker);
    }

    /// The same on a thread whose alternate stack is too small for the phases (they
    /// run on a pivot stack).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn a_second_thread_faulting_during_a_pivoted_report_waits_for_it() {
        let c = crash("gate_second_thread_small");
        assert!(c.stdout.contains("GATED"), "{:?}", c.stdout);
        assert_eq!(c.status.signal(), Some(libc::SIGSEGV), "{:?}", c.status);
        assert!(
            c.marker.contains("thread=first-fault"),
            "the report is not the first fault's: {:?}",
            c.marker
        );
        assert!(frames(&c.marker).len() > 1, "no frames: {:?}", c.marker);
    }

    /// The wait ends: when the first thread does not finish, the second goes on to
    /// die of its own fault and the process ends (by that, not by the test's limit).
    #[test]
    fn the_wait_for_the_first_report_is_bounded() {
        let started = std::time::Instant::now();
        let c = crash("gate_wait_is_bounded");
        assert!(c.stdout.contains("GATED"), "{:?}", c.stdout);
        assert_eq!(c.status.signal(), Some(libc::SIGSEGV), "{:?}", c.status);
        assert!(started.elapsed().as_secs() < 8, "{:?}", started.elapsed());
        assert!(c.marker.contains("thread=second-fault"), "{:?}", c.marker);
    }

    /// A fault in the first thread's own handler, while it holds the gate, does not
    /// wait for itself.
    #[test]
    fn the_thread_that_holds_the_gate_does_not_wait_for_itself() {
        let c = crash("gate_not_for_itself");
        assert_ne!(c.status.code(), Some(76), "it waited for itself");
        assert!(c.status.signal().is_some(), "{:?}", c.status);
    }

    /// Stopping the SDK releases a thread that waits.
    #[test]
    fn stopping_the_sdk_releases_a_waiting_thread() {
        let started = std::time::Instant::now();
        let c = crash("gate_stop_while_waiting");
        assert!(c.stdout.contains("WAITING"), "{:?}", c.stdout);
        assert_eq!(c.status.signal(), Some(libc::SIGSEGV), "{:?}", c.status);
        assert!(started.elapsed().as_secs() < 8, "{:?}", started.elapsed());
    }

    /// A host that gave a fault up, and whose page is then fixed by someone else, goes
    /// on: the disposition is as the host left it (the default), not ours.
    #[test]
    fn a_fault_given_up_and_then_fixed_leaves_the_disposition_as_the_host_left_it() {
        let started = std::time::Instant::now();
        let c = crash("gate_host_recovers_later");
        // The thread that lived on does not hold the gate for the whole bound: the
        // later fault of another thread is let through after a short grace.
        assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
        assert!(c.stdout.contains("SURVIVED_FAULT"), "{:?}", c.stdout);
        assert!(c.stdout.contains("DISPOSITION_DEFAULT=1"), "{:?}", c.stdout);
        assert_eq!(c.status.signal(), Some(libc::SIGILL), "{:?}", c.status);
    }

    /// A host that puts a handler of its own back is left alone.
    #[test]
    fn a_host_that_puts_its_own_handler_back_keeps_it() {
        let c = crash("gate_host_reinstalls");
        assert!(c.stdout.contains("SURVIVED_FAULT"), "{:?}", c.stdout);
        assert!(c.stdout.contains("OTHER_HANDLER=1"), "{:?}", c.stdout);
        assert_eq!(c.status.signal(), Some(libc::SIGILL), "{:?}", c.status);
    }

    /// A handler another component puts in place while the report is written is not
    /// replaced by the default action afterwards: it recovers the fault.
    #[test]
    fn a_handler_put_in_place_during_the_report_is_left_alone() {
        let c = crash("gate_handler_put_meanwhile");
        assert!(c.stdout.contains("SURVIVED_FAULT"), "{:?}", c.stdout);
        assert!(c.stdout.contains("OTHER_HANDLER=1"), "{:?}", c.stdout);
        assert_eq!(c.status.signal(), Some(libc::SIGILL), "{:?}", c.status);
    }

    /// A forked child inherits no hold: it faults and dies at once.
    #[test]
    fn a_forked_child_does_not_wait_for_its_parents_report() {
        let c = crash("gate_fork_child");
        let ms: u64 = c
            .stdout
            .split("FORK_MS=")
            .nth(1)
            .and_then(|r| r.split_whitespace().next())
            .and_then(|v| v.parse().ok())
            .unwrap_or(u64::MAX);
        assert!(
            c.stdout.contains(&format!("FORK_SIGNAL={}", libc::SIGSEGV)),
            "{:?}",
            c.stdout
        );
        assert!(ms < 10_000, "the child waited: {:?}", c.stdout);
    }

    /// While the process is dying of a fatal fault whose report is complete, a thread
    /// whose faults its host recovers from must not end up with that report deleted:
    /// the recovery of one of them says nothing about the process.
    #[test]
    fn recovered_faults_meanwhile_leave_the_complete_report() {
        let c = crash("second_fault_recovered_meanwhile");
        assert_eq!(c.status.signal(), Some(libc::SIGSEGV), "{:?}", c.status);
        assert!(
            c.marker.contains("thread=first-fault"),
            "the report of the fault the process died of is gone: {:?}",
            c.marker
        );
        assert!(frames(&c.marker).len() > 1, "no frames: {:?}", c.marker);
    }

    /// The first fault's flight is over with its report complete, and the process is
    /// about to die of it, when a second thread (already inside the handler) begins:
    /// it must not truncate that report for a header of its own.
    #[test]
    fn a_fault_entering_as_the_process_dies_leaves_the_complete_report() {
        let c = crash("second_fault_after_end");
        assert_eq!(c.status.signal(), Some(libc::SIGSEGV), "{:?}", c.status);
        assert!(
            c.marker.contains("thread=first-fault"),
            "the first fault's report was replaced: {:?}",
            c.marker
        );
        assert!(frames(&c.marker).len() > 1, "no frames: {:?}", c.marker);
    }
}

/// A write to memory that is readable but not writable, where the host's handler is
/// Rust's own: it puts the default action back and returns for a fault that is not a
/// stack overflow, and the retry of the write ends the process. A host that fixes
/// the page and keeps its handler (a write barrier) is not a crash.
mod read_only_write {
    use super::*;

    /// What the process dies of for a protection fault: `SIGBUS` on Apple silicon.
    fn death_signals() -> [i32; 2] {
        if cfg!(target_vendor = "apple") {
            [libc::SIGBUS, libc::SIGSEGV]
        } else {
            [libc::SIGSEGV, libc::SIGSEGV]
        }
    }

    fn assert_reported(kind: &str, thread: Option<&str>) {
        let c = crash(kind);
        assert!(
            death_signals().contains(&c.status.signal().unwrap_or(0)),
            "{:?}",
            c.status
        );
        assert_eq!(
            recorded_signal(&c.marker),
            Some(libc::SIGSEGV),
            "no report: {:?}",
            c.marker
        );
        assert!(frames(&c.marker).len() > 1, "no frames: {:?}", c.marker);
        if let Some(thread) = thread {
            assert!(
                c.marker.contains(&format!("thread={thread}")),
                "{:?}",
                c.marker
            );
        }
    }

    #[test]
    fn a_write_to_a_read_only_page_is_reported() {
        assert_reported("ro_page", None);
    }

    #[test]
    fn a_write_to_a_read_only_page_on_a_spawned_thread_is_reported() {
        assert_reported("ro_page_thread", Some(WORKER_NAME));
    }

    #[test]
    fn a_write_to_read_only_data_is_reported() {
        assert_reported("ro_static", None);
    }

    /// The second thread faults while the first one's report is being written: it
    /// waits, and the report is the first one's, with its frames.
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[test]
    fn a_second_thread_writing_read_only_memory_waits_for_the_first_report() {
        let c = crash("gate_second_thread_ro");
        assert!(c.stdout.contains("GATED"), "{:?}", c.stdout);
        assert!(
            death_signals().contains(&c.status.signal().unwrap_or(0)),
            "{:?}",
            c.status
        );
        assert!(c.marker.contains("thread=first-fault"), "{:?}", c.marker);
        assert!(frames(&c.marker).len() > 1, "no frames: {:?}", c.marker);
    }

    /// Two threads write read-only pages at the same moment, with nothing held: the
    /// process dies of one of them and its report is whole in nearly every run
    /// (without the change there is none). The first, given-up pass of a fault takes
    /// no gate, so the other thread's host can put the default action back under
    /// its retry in the short time before it (the limit DESIGN.md states); that run
    /// leaves at most the other thread's report, or nothing.
    #[test]
    fn two_threads_writing_read_only_pages_at_once_leave_a_report() {
        let mut whole = 0;
        for _ in 0..5 {
            let c = crash("ro_two_threads");
            assert!(
                death_signals().contains(&c.status.signal().unwrap_or(0)),
                "{:?}",
                c.status
            );
            if frames(&c.marker).len() > 1 {
                assert_eq!(recorded_signal(&c.marker), Some(libc::SIGSEGV));
                assert!(!c.marker.contains("address=0x0\n"), "{:?}", c.marker);
                whole += 1;
            }
        }
        assert!(whole >= 3, "a whole report in {whole} of 5 runs");
    }

    /// The same with a null write on both threads (where Rust's host gives each up
    /// as well): a guard, it passes without the change.
    #[test]
    fn two_threads_writing_null_at_once_leave_a_whole_report() {
        for _ in 0..5 {
            assert_reported("null_two_threads", None);
        }
    }

    /// A write-barrier host makes pages writable and keeps its handler: no report is
    /// left for it (a guard: it passes without the change, and fails for one that
    /// reports every fault on a mapped page).
    #[test]
    fn a_write_barrier_host_recovers_without_a_report() {
        let c = crash("ro_write_barrier");
        assert!(c.stdout.contains("SURVIVED_WRITES"), "{:?}", c.stdout);
        assert!(c.stdout.contains("MARKER_BYTES=0"), "{:?}", c.stdout);
        assert_eq!(c.status.signal(), Some(libc::SIGILL), "{:?}", c.status);
    }

    /// The host that gave the fault up is asked once, not again for the retry.
    #[test]
    fn a_host_that_gave_the_fault_up_is_not_called_again_for_the_retry() {
        let c = crash("ro_host_called_once");
        assert_eq!(c.stdout.matches("HOST_CALL").count(), 1, "{:?}", c.stdout);
        assert_eq!(
            recorded_signal(&c.marker),
            Some(libc::SIGSEGV),
            "{:?}",
            c.marker
        );
        assert!(frames(&c.marker).len() > 1, "no frames: {:?}", c.marker);
    }

    /// A fault that comes back later than the window of a repeat is still reported,
    /// after a bounded number of rounds, and not retried for ever.
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[test]
    fn a_retry_that_is_not_recognised_does_not_become_an_endless_loop() {
        let c = crash("ro_late_retry");
        assert_ne!(c.status.code(), Some(42), "looped: {:?}", c.status);
        assert!(
            death_signals().contains(&c.status.signal().unwrap_or(0)),
            "{:?}",
            c.status
        );
        assert_eq!(
            recorded_signal(&c.marker),
            Some(libc::SIGSEGV),
            "{:?}",
            c.marker
        );
    }

    /// A write barrier whose page is protected again with a pause between is no
    /// loop, however often the same instruction writes the same address.
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[test]
    fn identical_faults_with_pauses_between_them_are_not_a_loop() {
        let c = crash("barrier_paced");
        assert!(c.stdout.contains("SURVIVED_WRITES"), "{:?}", c.stdout);
        assert!(c.stdout.contains("MARKER_BYTES=0"), "{:?}", c.stdout);
        assert_eq!(c.status.signal(), Some(libc::SIGILL), "{:?}", c.status);
    }

    /// The same fault coming straight back, which nothing repairs, still ends the
    /// process with a report: also when the host takes longer than the pause that
    /// breaks a run (the time in the handler is no pause), and when a slow handler
    /// installed after the SDK passes it down (then the time between two entries
    /// is not the process's own, and the count has no age).
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[test]
    fn an_endless_loop_is_still_ended_with_a_report() {
        for kind in ["loop_ro", "loop_slow_host", "loop_slow_handler_above"] {
            let c = crash(kind);
            assert_ne!(c.status.code(), Some(42), "{kind} looped: {:?}", c.status);
            assert!(
                death_signals().contains(&c.status.signal().unwrap_or(0)),
                "{kind}: {:?}",
                c.status
            );
            assert_eq!(
                recorded_signal(&c.marker),
                Some(libc::SIGSEGV),
                "{kind}: {:?}",
                c.marker
            );
            assert!(frames(&c.marker).len() > 1, "{kind}: {:?}", c.marker);
        }
    }

    /// A host that puts the default back and raises the signal again: it is asked
    /// once, and the report is of the write (its address), not of the raised signal.
    #[test]
    fn a_host_that_raises_the_signal_again_is_asked_once_and_the_write_is_reported() {
        let c = crash("ro_host_raises");
        assert_eq!(c.stdout.matches("HOST_CALL").count(), 1, "{:?}", c.stdout);
        assert_eq!(
            recorded_signal(&c.marker),
            Some(libc::SIGSEGV),
            "{:?}",
            c.marker
        );
        assert!(!c.marker.contains("address=0x0\n"), "{:?}", c.marker);
        assert!(frames(&c.marker).len() > 1, "no frames: {:?}", c.marker);
    }

    /// The same with a host that takes 300 ms: the record is dated when the handler
    /// ends, so a slow host does not use the window up.
    #[test]
    fn a_slow_host_is_still_asked_only_once() {
        let c = crash("ro_slow_host_called_once");
        assert_eq!(c.stdout.matches("HOST_CALL").count(), 1, "{:?}", c.stdout);
        assert_eq!(
            recorded_signal(&c.marker),
            Some(libc::SIGSEGV),
            "{:?}",
            c.marker
        );
    }

    /// A host that fixes the page and leaves the default action each time, for the
    /// same instruction and address again and again: no fault is the repeat of the
    /// one before (the pages fixed meanwhile), so the process lives. (Our handler
    /// stays over the default action, so the host is called from our chain each time;
    /// without the SDK the second write would end the process.)
    #[test]
    fn a_page_fixed_and_protected_again_at_the_same_address_is_not_a_repeat() {
        let c = crash("ro_fixed_leaves_default_again");
        assert!(c.stdout.contains("SURVIVED_WRITES"), "{:?}", c.stdout);
        assert!(c.stdout.contains("MARKER_BYTES=0"), "{:?}", c.stdout);
        assert_eq!(c.status.signal(), Some(libc::SIGILL), "{:?}", c.status);
    }

    /// A one-shot (`SA_RESETHAND`) host that repairs the page: the process lives on,
    /// so nothing is reported for the fault (a guard where the flag is not reported
    /// back, as on Apple, which cannot tell such a host).
    #[test]
    fn a_one_shot_host_that_fixes_the_page_is_not_reported() {
        let c = crash("ro_one_shot_fixes");
        assert!(c.stdout.contains("SURVIVED_WRITES"), "{:?}", c.stdout);
        assert!(c.stdout.contains("MARKER_BYTES=0"), "{:?}", c.stdout);
        assert_eq!(c.status.signal(), Some(libc::SIGILL), "{:?}", c.status);
    }

    /// A one-shot host that gives the fault up is still reported, with the write's
    /// frames, and is not asked a second time for the retry.
    #[test]
    fn a_one_shot_host_that_gives_the_fault_up_is_reported() {
        let c = crash("ro_one_shot_gives_up");
        assert!(
            death_signals().contains(&c.status.signal().unwrap_or(0)),
            "{:?}",
            c.status
        );
        assert_eq!(
            recorded_signal(&c.marker),
            Some(libc::SIGSEGV),
            "{:?}",
            c.marker
        );
        assert!(frames(&c.marker).len() > 1, "no frames: {:?}", c.marker);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert_eq!(c.stdout.matches("HOST_CALL").count(), 1, "{:?}", c.stdout);
    }

    /// A one-shot host that has run is gone, as it is for the process: the next
    /// fault that nothing repairs ends the process, and is reported, without the
    /// host being asked again.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn a_one_shot_host_is_not_asked_again_after_it_has_run() {
        let c = crash("ro_one_shot_second_fault");
        assert!(c.stdout.contains("SURVIVED_FIRST"), "{:?}", c.stdout);
        assert_eq!(c.stdout.matches("HOST_CALL").count(), 1, "{:?}", c.stdout);
        assert_eq!(
            recorded_signal(&c.marker),
            Some(libc::SIGSEGV),
            "{:?}",
            c.marker
        );
        assert!(frames(&c.marker).len() > 1, "no frames: {:?}", c.marker);
    }

    /// The SDK stopped and started again has its host back, one-shot as it was:
    /// what it ran for before the stop is not held against it.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn a_one_shot_host_is_asked_again_after_a_restart() {
        let c = crash("ro_one_shot_after_restart");
        assert!(c.stdout.contains("SURVIVED_WRITES"), "{:?}", c.stdout);
        assert_eq!(c.stdout.matches("HOST_CALL").count(), 2, "{:?}", c.stdout);
        assert!(c.stdout.contains("MARKER_BYTES=0"), "{:?}", c.stdout);
        assert_eq!(c.status.signal(), Some(libc::SIGILL), "{:?}", c.status);
    }

    /// A one-shot host that was called before the SDK was stopped and started does
    /// not mark the signal spent for the new installation, where another host has the
    /// signal: that host recovers the next fault.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn a_one_shot_host_running_across_a_restart_does_not_spend_the_next_host() {
        let c = crash("ro_one_shot_spent_in_flight");
        assert!(
            !c.stdout.contains("RENDEZVOUS_TIMEOUT"),
            "the host was never released (the restart did not happen in time): {:?}",
            c.stdout
        );
        assert!(c.stdout.contains("SURVIVED_WRITES"), "{:?}", c.stdout);
        assert_eq!(c.stdout.matches("HOST_CALL").count(), 2, "{:?}", c.stdout);
        assert!(c.stdout.contains("MARKER_BYTES=0"), "{:?}", c.stdout);
        assert_eq!(c.status.signal(), Some(libc::SIGILL), "{:?}", c.status);
    }

    /// A record of a fixed fault is of the installation that made it: when the SDK
    /// is stopped and started again, the same write to the same page is a fault of
    /// its own, for the host to repair, and not the retry of a fault given up.
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[test]
    fn a_record_does_not_outlive_the_installation_that_made_it() {
        let c = crash("ro_reinstall_stale_record");
        assert!(c.stdout.contains("SURVIVED_WRITES"), "{:?}", c.stdout);
        assert!(c.stdout.contains("MARKER_BYTES=0"), "{:?}", c.stdout);
        assert_eq!(c.status.signal(), Some(libc::SIGILL), "{:?}", c.status);
    }

    /// The same for a handler that is still inside its host when the SDK is stopped
    /// and started: it records its fault when it returns, for an installation that
    /// is gone.
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[test]
    fn a_handler_in_flight_across_a_restart_leaves_no_record_for_the_new_installation() {
        let c = crash("ro_reinstall_in_flight");
        assert!(
            !c.stdout.contains("RENDEZVOUS_TIMEOUT"),
            "the host was never released (the restart did not happen in time): {:?}",
            c.stdout
        );
        assert!(c.stdout.contains("SURVIVED_WRITES"), "{:?}", c.stdout);
        assert!(c.stdout.contains("MARKER_BYTES=0"), "{:?}", c.stdout);
        assert_eq!(c.status.signal(), Some(libc::SIGILL), "{:?}", c.status);
    }

    /// The default action is put back (by another thread's host) after the first
    /// pass of a given-up fault has finished and before its retry: the retry still
    /// finds our handler, so the write is reported.
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[test]
    fn a_default_action_put_back_before_the_retry_does_not_lose_the_report() {
        let c = crash("ro_default_put_back_meanwhile");
        assert!(
            death_signals().contains(&c.status.signal().unwrap_or(0)),
            "{:?}",
            c.status
        );
        assert_eq!(
            recorded_signal(&c.marker),
            Some(libc::SIGSEGV),
            "no report: {:?}",
            c.marker
        );
        assert!(frames(&c.marker).len() > 1, "no frames: {:?}", c.marker);
    }

    /// Another thread has a fault of its own recovered (the page made readable, the
    /// default action left) while a given-up fault waits for its retry: it does not
    /// take our handler off from under that retry.
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[test]
    fn another_threads_recovered_fault_leaves_our_handler_for_the_retry() {
        let c = crash("ro_undo_of_another_thread");
        assert!(!c.stdout.contains("DISP_DEFAULT"), "{:?}", c.stdout);
        assert!(
            death_signals().contains(&c.status.signal().unwrap_or(0)),
            "{:?}",
            c.status
        );
        assert_eq!(
            recorded_signal(&c.marker),
            Some(libc::SIGSEGV),
            "no report: {:?}",
            c.marker
        );
        assert!(frames(&c.marker).len() > 1, "no frames: {:?}", c.marker);
    }

    /// The same when the other thread has looked and found no record, and the
    /// given-up fault records itself before the other takes our handler off: it is put
    /// back at once.
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[test]
    fn a_handler_taken_off_after_a_record_appeared_is_put_back() {
        let c = crash("ro_undo_after_the_check");
        assert!(!c.stdout.contains("DISP_DEFAULT"), "{:?}", c.stdout);
        assert!(
            death_signals().contains(&c.status.signal().unwrap_or(0)),
            "{:?}",
            c.status
        );
        assert_eq!(
            recorded_signal(&c.marker),
            Some(libc::SIGSEGV),
            "no report: {:?}",
            c.marker
        );
        assert!(frames(&c.marker).len() > 1, "no frames: {:?}", c.marker);
    }

    /// A host that fixes the page and also leaves the default action in place is
    /// not a crash either: the retry shows the page was fixed, so nothing is
    /// reported for it (a guard: it passes without the change, and fails for a
    /// change that takes the default action back for the host giving up).
    #[test]
    fn a_host_that_fixes_the_page_and_leaves_the_default_action_is_not_reported() {
        let c = crash("ro_fixed_leaves_default");
        assert!(c.stdout.contains("SURVIVED_WRITES"), "{:?}", c.stdout);
        assert!(c.stdout.contains("MARKER_BYTES=0"), "{:?}", c.stdout);
        assert_eq!(c.status.signal(), Some(libc::SIGILL), "{:?}", c.status);
        assert_eq!(
            recorded_signal(&c.marker),
            Some(libc::SIGILL),
            "{:?}",
            c.marker
        );
    }
}
