//
//  thread_stack.rs
//  bugsee-ffi
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! `bugsee_prepare_current_thread` through the C ABI.
//!
//! A host that is not Rust (an interpreter, C or C++ code) makes its threads with
//! `pthread_create`, so they have no alternate signal stack and a stack overflow
//! there would kill the process unreported. Each case runs in a child process
//! (this test binary, re-run with an environment variable) that launches the SDK
//! through the C ABI and overflows the stack of a raw pthread.

use bugsee_ffi::*;

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
mod unix {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::process::ExitStatusExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    const KIND_ENV: &str = "BUGSEE_FFI_STACK_KIND";

    #[inline(never)]
    #[allow(unconditional_recursion)]
    fn recurse(n: u64) -> u64 {
        let pad = [n as u8; 256];
        std::hint::black_box(&pad);
        recurse(n + 1) + pad[0] as u64
    }

    static PREPARED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    static LAUNCHED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    extern "C" fn entry_prepared(_: *mut libc::c_void) -> *mut libc::c_void {
        // A wrong status must not look like a captured crash: end cleanly (the
        // parent then sees no signal) instead of aborting after launch.
        if bugsee_prepare_current_thread() != BugseeStatus::Ok
            || bugsee_prepare_current_thread() != BugseeStatus::Ok
        {
            unsafe { libc::_exit(3) };
        }
        recurse(0);
        std::ptr::null_mut()
    }

    extern "C" fn entry_unprepared(_: *mut libc::c_void) -> *mut libc::c_void {
        recurse(0);
        std::ptr::null_mut()
    }

    /// Prepares before the SDK is launched, then waits for the launch.
    extern "C" fn entry_before_launch(_: *mut libc::c_void) -> *mut libc::c_void {
        if bugsee_prepare_current_thread() != BugseeStatus::Ok {
            unsafe { libc::_exit(3) };
        }
        PREPARED.store(true, std::sync::atomic::Ordering::SeqCst);
        while !LAUNCHED.load(std::sync::atomic::Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        recurse(0);
        std::ptr::null_mut()
    }

    fn run_pthread(entry: extern "C" fn(*mut libc::c_void) -> *mut libc::c_void) {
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

    fn launch() {
        let token = CString::new("ffiThreadStack").unwrap();
        let endpoint = CString::new("http://127.0.0.1:1").unwrap();
        assert_eq!(
            unsafe { bugsee_launch_with_endpoint(token.as_ptr(), endpoint.as_ptr()) },
            BugseeStatus::Ok
        );
    }

    /// The child side. A no-op in the ordinary run of this binary.
    #[test]
    fn child_entry() {
        let Ok(kind) = std::env::var(KIND_ENV) else {
            return;
        };
        match kind.as_str() {
            "prepared" => {
                launch();
                run_pthread(entry_prepared);
            }
            "unprepared" => {
                launch();
                run_pthread(entry_unprepared);
            }
            "prepared_before_launch" => {
                // SAFETY: as in `run_pthread`; joined only after the overflow
                // would have ended the process.
                let mut t: libc::pthread_t = unsafe { std::mem::zeroed() };
                assert_eq!(
                    unsafe {
                        libc::pthread_create(
                            &mut t,
                            std::ptr::null(),
                            entry_before_launch,
                            std::ptr::null_mut(),
                        )
                    },
                    0
                );
                while !PREPARED.load(std::sync::atomic::Ordering::SeqCst) {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                launch();
                LAUNCHED.store(true, std::sync::atomic::Ordering::SeqCst);
                unsafe { libc::pthread_join(t, std::ptr::null_mut()) };
            }
            other => panic!("unknown kind {other}"),
        }
        // Reached only when the overflow did not end the process.
        std::process::exit(0);
    }

    /// Killed by the fault itself (SIGSEGV, or SIGBUS where the kernel reports an
    /// overflow that way), not by an abort or a clean exit.
    fn is_overflow_signal(status: &std::process::ExitStatus) -> bool {
        matches!(status.signal(), Some(libc::SIGSEGV | libc::SIGBUS))
    }

    struct Outcome {
        status: std::process::ExitStatus,
        marker_bytes: u64,
    }

    fn crash(kind: &str) -> Outcome {
        let data =
            std::env::temp_dir().join(format!("bugsee-ffi-stack-{kind}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["unix::child_entry", "--exact", "--nocapture"])
            .env(KIND_ENV, kind)
            .env(bugsee::DATA_DIR_ENV, &data)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("spawn child");
        let marker_bytes = marker_size(&data);
        let _ = std::fs::remove_dir_all(&data);
        Outcome {
            status,
            marker_bytes,
        }
    }

    /// Size of the biggest crash marker under `dir`.
    fn marker_size(dir: &Path) -> u64 {
        let mut best = 0;
        let mut stack: Vec<PathBuf> = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&d) else {
                continue;
            };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p
                    .file_name()
                    .is_some_and(|n| n == bugsee::core::layout::CRASH_INFO_NAME)
                {
                    best = best.max(e.metadata().map(|m| m.len()).unwrap_or(0));
                }
            }
        }
        best
    }

    #[test]
    fn overflow_on_a_foreign_thread_prepared_through_the_c_abi_is_captured() {
        let c = crash("prepared");
        assert!(is_overflow_signal(&c.status), "{:?}", c.status);
        assert!(c.marker_bytes > 0, "no crash marker was written");
    }

    #[test]
    fn preparing_before_launch_still_covers_the_thread() {
        let c = crash("prepared_before_launch");
        assert!(is_overflow_signal(&c.status), "{:?}", c.status);
        assert!(c.marker_bytes > 0, "no crash marker was written");
    }

    /// The control: the same overflow without the call leaves nothing. (Not on
    /// Android, whose C library gives every thread a small stack of its own.)
    #[cfg(not(target_os = "android"))]
    #[test]
    fn overflow_on_an_unprepared_foreign_thread_leaves_no_marker() {
        let c = crash("unprepared");
        assert!(c.status.signal().is_some(), "{:?}", c.status);
        assert_eq!(c.marker_bytes, 0, "unexpected marker");
    }
}

/// Never needs a launch, and repeating it is harmless.
#[test]
fn prepare_current_thread_needs_no_launch_and_is_idempotent() {
    std::thread::spawn(|| {
        let want = if cfg!(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos"
        )) {
            BugseeStatus::Ok
        } else {
            BugseeStatus::Unsupported
        };
        for _ in 0..3 {
            assert_eq!(bugsee_prepare_current_thread(), want);
        }
    })
    .join()
    .unwrap();
}

/// Windows has nothing to set up: a harmless no-op the caller can tell apart from
/// a failure.
#[cfg(windows)]
#[test]
fn prepare_current_thread_is_a_noop_on_windows() {
    assert_eq!(bugsee_prepare_current_thread(), BugseeStatus::Unsupported);
    assert!(!bugsee_last_error().is_null());
    assert_eq!(
        bugsee::Bugsee::prepare_current_thread(),
        bugsee::ThreadStack::Unsupported
    );
}
