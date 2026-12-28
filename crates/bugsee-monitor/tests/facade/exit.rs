//
//  exit.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The Windows exit-status observer, as an application meets it: the SDK launched
//! with the monitor, the host dying in each way a process can, and what the monitor
//! recorded and the next launch reported.
//!
//! The host dies by `abort()`, a fast-fail interrupt, a stack overflow, a heap
//! corruption, `ExitProcess`, `TerminateProcess` and an unserved Ctrl+C status. In
//! every case the status the monitor recorded must be the one the parent saw the
//! host end with, and the class derived from it the documented one. The rest of
//! the file holds the observer to its two promises: it never takes anything from
//! the in-process report (a panic that ends in `abort()` is still the panic's
//! report; an access violation still has frames, see `crash_with_a_monitor`) and a
//! clean stop leaves no record.

use super::*;

use bugsee_evidence::parse::{read_exit, ExitClass, ExitRecord};

/// Set to `1`: the child launches with `flush_at_exit`.
pub const ENV_HOOK: &str = "BGS_FACADE_HOOK";

pub fn hook_on() -> bool {
    std::env::var(ENV_HOOK).as_deref() == Ok("1")
}

#[cfg(windows)]
mod sys {
    #[link(name = "kernel32")]
    extern "system" {
        pub fn HeapAlloc(h: *mut core::ffi::c_void, flags: u32, n: usize)
            -> *mut core::ffi::c_void;
        pub fn HeapFree(h: *mut core::ffi::c_void, flags: u32, p: *mut core::ffi::c_void) -> i32;
        pub fn HeapCreate(options: u32, initial: usize, max: usize) -> *mut core::ffi::c_void;
        pub fn HeapSetInformation(
            h: *mut core::ffi::c_void,
            class: i32,
            info: *mut core::ffi::c_void,
            len: usize,
        ) -> i32;
        pub fn GetCurrentProcess() -> *mut core::ffi::c_void;
        pub fn TerminateProcess(p: *mut core::ffi::c_void, code: u32) -> i32;
    }
}

#[inline(never)]
#[allow(unconditional_recursion)]
fn recurse(n: u64) -> u64 {
    let pad = [n as u8; 256];
    std::hint::black_box(&pad);
    recurse(n + 1) + u64::from(pad[0])
}

/// What the child does to die, for the kinds of this file. `false`: not one of them.
#[cfg_attr(not(windows), allow(unused_variables))]
pub fn child_death(kind: &str) -> bool {
    match kind {
        "abort" => std::process::abort(),
        #[cfg(all(windows, target_arch = "x86_64"))]
        "fastfail" => {
            // SAFETY: `int 0x29` is the fast-fail interrupt: it ends the process.
            unsafe { std::arch::asm!("int 0x29", in("ecx") 7u32, options(noreturn)) }
        }
        "stack_overflow" => {
            std::process::exit(recurse(0) as i32);
        }
        #[cfg(windows)]
        "heap" => {
            // SAFETY: deliberately corrupting a heap of its own (no other thread
            // can reuse the block between the two frees): a block freed twice,
            // with termination on corruption on (HeapEnableTerminationOnCorruption).
            unsafe {
                let heap = sys::HeapCreate(0, 0, 0);
                sys::HeapSetInformation(heap, 1, std::ptr::null_mut(), 0);
                let p = sys::HeapAlloc(heap, 0, 64);
                sys::HeapFree(heap, 0, p);
                sys::HeapFree(heap, 0, p);
            }
            // Not reached when the heap ends the process.
            std::process::exit(0)
        }
        // Ends the process with an exception-looking status no handler of ours saw.
        #[cfg(windows)]
        "terminate_av" => {
            // SAFETY: ends this very process.
            unsafe { sys::TerminateProcess(sys::GetCurrentProcess(), 0xC000_0005) };
            std::process::exit(0)
        }
        "exit_zero" => std::process::exit(0),
        "exit_seven" => std::process::exit(7),
        #[cfg(windows)]
        "terminate" => {
            // SAFETY: ends this very process.
            unsafe { sys::TerminateProcess(sys::GetCurrentProcess(), 9) };
            std::process::exit(0)
        }
        // What an unserved console Ctrl+C ends a process with.
        "ctrl_c" => std::process::exit(0xC000_013Au32 as i32),
        "panic_abort" => {
            // What `panic = abort` does: the hook runs, then the runtime aborts.
            let _ = std::thread::spawn(|| panic!("exit observer test panic")).join();
            std::process::abort()
        }
        _ => false,
    }
}

struct Death {
    run: Run,
    record: ExitRecord,
    /// The status the parent saw the host end with.
    status: u32,
}

/// Run `kind`, wait for the monitor to finish, and read what it recorded.
fn die(name: &str, kind: &str, hook: bool) -> Result<Death, String> {
    let run = host(
        name,
        kind,
        "binary",
        "bin",
        &[(ENV_HOOK, if hook { "1" } else { "0" })],
    );
    expect(
        run.field("LAUNCHED", "backend").as_deref() == Some("OutOfProcess"),
        || format!("{}\n{}", run.stdout(), run.stderr()),
    )?;
    let pid = run.monitor_pid("LAUNCHED").ok_or("no monitor pid")?;
    gone(pid)?;
    let files = find_files(&run.dir, "crash_exit.bgsfile");
    expect(files.len() == 1, || {
        format!(
            "expected one crash_exit.bgsfile, found {}: {}",
            files.len(),
            run.stdout()
        )
    })?;
    expect(
        !find_files(&run.dir, "monitor_done.bgsmeta").is_empty(),
        || "the monitor left no done marker".into(),
    )?;
    let record = read_exit(&files[0]).ok_or("unreadable crash_exit.bgsfile")?;
    let status = run
        .out
        .status
        .code()
        .ok_or("the host left no exit status")? as u32;
    Ok(Death {
        run,
        record,
        status,
    })
}

fn expect_record(d: &Death, class: ExitClass) -> Result<(), String> {
    expect(d.record.exit_code == Some(d.status), || {
        format!(
            "recorded {:?}, the host ended with {:#x}",
            d.record.exit_code, d.status
        )
    })?;
    expect(d.record.class_for(true) == class, || {
        format!(
            "class {:?}, wanted {class:?} (status {:#x})",
            d.record.class_for(true),
            d.status
        )
    })?;
    expect(d.record.time > 0, || "no time in the record".into())?;
    expect(d.record.rss_kb.is_some_and(|kb| kb > 0), || {
        format!("no memory use in the record: {:?}", d.record)
    })?;
    expect(d.record.monitor_version.is_some(), || {
        "no monitor version".into()
    })
}

fn expect_status(d: &Death, want: u32) -> Result<(), String> {
    expect(d.status == want, || {
        format!("the host ended with {:#x}, wanted {want:#x}", d.status)
    })
}

pub fn abort_is_a_fast_fail() -> Result<(), String> {
    let d = die("obs-abort", "abort", false)?;
    expect_status(&d, 0xC000_0409)?;
    expect_record(&d, ExitClass::FastFail)
}

#[cfg(target_arch = "x86_64")]
pub fn a_fast_fail_interrupt_is_a_fast_fail() -> Result<(), String> {
    let d = die("obs-int29", "fastfail", false)?;
    expect_status(&d, 0xC000_0409)?;
    expect_record(&d, ExitClass::FastFail)
}

pub fn a_stack_overflow_is_signaled() -> Result<(), String> {
    let d = die("obs-stack", "stack_overflow", false)?;
    expect_status(&d, 0xC000_00FD)?;
    expect_record(&d, ExitClass::Signaled)
}

pub fn a_corrupted_heap_is_a_fast_fail() -> Result<(), String> {
    let d = die("obs-heap", "heap", false)?;
    expect_status(&d, 0xC000_0374)?;
    expect_record(&d, ExitClass::FastFail)
}

pub fn an_exit_code_is_recorded() -> Result<(), String> {
    let d = die("obs-seven", "exit_seven", false)?;
    expect_record(&d, ExitClass::ExitCode)?;
    let d = die("obs-terminate", "terminate", false)?;
    expect_status(&d, 9)?;
    expect_record(&d, ExitClass::ExitCode)
}

pub fn a_plain_exit_without_a_stop_is_recorded_as_unknown() -> Result<(), String> {
    let d = die("obs-zero", "exit_zero", false)?;
    expect_status(&d, 0)?;
    expect_record(&d, ExitClass::Unknown)
}

/// The decision of the owner: with the exit hook on, an unserved Ctrl+C is a
/// deliberate exit, so the design's `Terminated` does not apply.
pub fn ctrl_c_is_terminated_without_the_exit_hook_and_deliberate_with_it() -> Result<(), String> {
    let d = die("obs-ctrl-off", "ctrl_c", false)?;
    expect_status(&d, 0xC000_013A)?;
    expect_record(&d, ExitClass::Terminated)?;
    let d = die("obs-ctrl-on", "ctrl_c", true)?;
    expect_status(&d, 0xC000_013A)?;
    expect_record(&d, ExitClass::UserRequested)?;
    // The exit hook ended the session cleanly, so nothing is reported.
    expect(recover(&d.run.dir).is_empty(), || {
        "a deliberate exit was reported".into()
    })
}

/// What the next launch reports for a death of `kind`: the one abnormal-exit
/// report, its domain and the numbers it carries.
fn reported(
    name: &str,
    kind: &str,
    domain: &str,
    code: Option<u64>,
    class: ExitClass,
) -> Result<(), String> {
    let d = die(name, kind, false)?;
    expect(d.record.class_for(true) == class, || {
        format!(
            "{kind}: class {:?}, wanted {class:?}",
            d.record.class_for(true)
        )
    })?;
    let bundles = recover(&d.run.dir);
    expect(bundles.len() == 1, || {
        format!("{kind}: expected one report, got {}", bundles.len())
    })?;
    let crash = crash_json_from(&bundles[0]);
    expect(crash["exception"]["name"] == "AppExit", || {
        format!("{kind}: not an abnormal exit: {crash}")
    })?;
    expect(crash["exception"]["domain"] == domain, || {
        format!(
            "{kind}: domain {} not {domain}",
            crash["exception"]["domain"]
        )
    })?;
    let attrs = manifest_from(&bundles[0])["attrs"].clone();
    expect(attrs["bugsee.exit.code"].as_u64() == code, || {
        format!(
            "{kind}: bugsee.exit.code {} not {code:?}",
            attrs["bugsee.exit.code"]
        )
    })?;
    // Windows has no signal.
    expect(attrs.get("bugsee.exit.signal").is_none(), || {
        format!("{kind}: a signal on Windows: {attrs}")
    })
}

/// With the monitor on, an abnormal exit is reported under the class of the exit
/// and carries the exit code as an unsigned number: a fast fail, a status that looks
/// like an exception, a plain non-zero code and a zero code that no stop followed.
pub fn exits_are_reported_with_their_class_and_numbers() -> Result<(), String> {
    reported(
        "rep-abort",
        "abort",
        "AppExit::FastFail",
        Some(0xC000_0409),
        ExitClass::FastFail,
    )?;
    reported(
        "rep-status",
        "terminate_av",
        "AppExit::Signaled",
        Some(0xC000_0005),
        ExitClass::Signaled,
    )?;
    reported(
        "rep-seven",
        "exit_seven",
        "AppExit::ExitCode",
        Some(7),
        ExitClass::ExitCode,
    )?;
    reported(
        "rep-zero",
        "exit_zero",
        "AppExit::Unknown",
        Some(0),
        ExitClass::Unknown,
    )
}

/// With no monitor nothing changes: the same death is the plain abnormal exit, no
/// class and no number.
pub fn without_a_monitor_an_exit_is_reported_as_it_always_was() -> Result<(), String> {
    let run = host("rep-off", "abort", "inprocess", "bin", &[(ENV_HOOK, "0")]);
    died_of_a_signal_or_fault(&run)?;
    let bundles = recover(&run.dir);
    expect(bundles.len() == 1, || {
        format!("expected one report, got {}", bundles.len())
    })?;
    let crash = crash_json_from(&bundles[0]);
    expect(crash["exception"]["domain"] == "AppExit::Unknown", || {
        format!("domain {}", crash["exception"]["domain"])
    })?;
    let attrs = manifest_from(&bundles[0])["attrs"].clone();
    expect(
        attrs.get("bugsee.exit.code").is_none() && attrs.get("bugsee.exit.signal").is_none(),
        || format!("numbers without a monitor: {attrs}"),
    )
}

/// `abort()` ends the process with no handler of ours run: the report is the
/// abnormal exit, and its domain is the class the monitor recorded. A host that
/// restarts at once (no wait for the monitor to be gone) still gets exactly one
/// such report: recovery waits for the monitor's done marker.
pub fn an_abort_is_reported_with_its_class() -> Result<(), String> {
    let run = host("obs-report", "abort", "binary", "bin", &[(ENV_HOOK, "0")]);
    died_of_a_signal_or_fault(&run)?;
    let bundles = recover(&run.dir);
    expect(bundles.len() == 1, || {
        format!("expected one report, got {}", bundles.len())
    })?;
    let crash = crash_json_from(&bundles[0]);
    expect(crash["exception"]["name"] == "AppExit", || {
        format!("not an abnormal exit: {crash}")
    })?;
    let want = ExitClass::FastFail.domain();
    expect(crash["exception"]["domain"] == want.as_str(), || {
        format!("domain {} not {want}", crash["exception"]["domain"])
    })
}

/// An aborting panic keeps the panic's own report: the observer enriches the
/// abnormal-exit report only and never changes which report is built.
pub fn an_aborting_panic_keeps_its_report() -> Result<(), String> {
    let with = host(
        "obs-panic",
        "panic_abort",
        "binary",
        "bin",
        &[(ENV_HOOK, "0")],
    );
    died_of_a_signal_or_fault(&with)?;
    let without = host("obs-panic-ip", "panic_abort", "inprocess", "bin", &[]);
    died_of_a_signal_or_fault(&without)?;
    // The observer ran (it recorded the abort) and still changed nothing below.
    wait_until("the monitor's record", 30, || {
        !find_files(&with.dir, "crash_exit.bgsfile").is_empty()
    })?;
    let (a, b) = (recover(&with.dir), recover(&without.dir));
    expect(a.len() == 1 && b.len() == 1, || {
        format!("reports {} with the monitor, {} without", a.len(), b.len())
    })?;
    let (a, b) = (crash_json_from(&a[0]), crash_json_from(&b[0]));
    expect(a["exception"]["name"] != "AppExit", || {
        format!("the panic report was replaced by an exit: {a}")
    })?;
    expect(a["exception"]["name"] == b["exception"]["name"], || {
        format!("{} against {}", a["exception"], b["exception"])
    })?;
    expect(a["exception"]["reason"] == b["exception"]["reason"], || {
        format!("{} against {}", a["exception"], b["exception"])
    })
}

/// A host that stops cleanly says goodbye first: no record. (The host that merely
/// drops its monitor and keeps running is tested by the spawn suite.)
pub fn a_clean_stop_leaves_no_exit_record() -> Result<(), String> {
    let run = host("obs-clean", "clean", "binary", "bin", &[]);
    expect(run.out.status.success(), || run.stdout())?;
    let pid = run.monitor_pid("LAUNCHED").ok_or("no pid")?;
    gone(pid)?;
    expect(
        find_files(&run.dir, "crash_exit.bgsfile").is_empty(),
        || "a clean stop left an exit record".into(),
    )
}
