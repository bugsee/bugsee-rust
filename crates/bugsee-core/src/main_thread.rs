//
//  main_thread.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Which thread is the process's real main thread.
//!
//! Rust names the thread that runs its own `main` `"main"`, but a host that
//! embeds the SDK through the C API (or loads it as a plugin) owns the process
//! entry point, so its main thread carries no Rust name at all. The operating
//! system knows better:
//!
//! - Apple platforms: `pthread_main_np`, plus the forking thread of a `fork()`
//!   child (the system keeps reporting the parent's main thread, which does not
//!   exist in the child), noted by the SDK's `pthread_atfork` hook.
//! - Linux and Android: the main thread is the one whose thread id equals the
//!   process id. This also holds in a `fork()` child, whose only thread gets the
//!   child's pid as its id.
//! - Windows: there is no such query, so [`init`] finds the process's initial
//!   thread once (the earliest-created thread) and remembers its id.
//!
//! In a `fork()` child the only thread is the process's main thread: Linux and
//! Android get that from the thread-id rule, Apple from the atfork note (so only
//! when the SDK's fork hook was installed before the fork; otherwise the thread
//! name decides, as before). The Windows rule assumes the initial thread is still
//! alive: if a host has ended it, the earliest-created surviving thread is taken
//! as main, and its panics follow the main-thread path (reported inline only
//! with `report_panics_from_hook`).
//! If the creation time of any thread of the process cannot be read, the Windows
//! answer is unknown and the name-based heuristic applies.
//!
//! Other platforms report `false`, which leaves the caller on its name-based
//! heuristic.

#[cfg(target_vendor = "apple")]
use std::sync::atomic::{AtomicUsize, Ordering};

/// `pthread_self()` of the thread that survived the latest `fork()` in this
/// process, or 0 when the process is not a fork child.
#[cfg(target_vendor = "apple")]
static FORK_CHILD_MAIN: AtomicUsize = AtomicUsize::new(0);

/// In a `fork()` child, from the `pthread_atfork` hook on the forking thread:
/// that thread is now the process's main thread. Atomics only.
#[cfg(unix)]
pub(crate) fn note_fork_child() {
    #[cfg(target_vendor = "apple")]
    // SAFETY: `pthread_self` has no preconditions.
    FORK_CHILD_MAIN.store(unsafe { libc::pthread_self() } as usize, Ordering::Relaxed);
}

/// Prepare the answer for platforms that cannot compute it on demand (Windows).
/// Idempotent and cheap after the first call; a no-op elsewhere. Call it at
/// launch, from any thread, before [`is_main_thread`] is relied on.
pub fn init() {
    #[cfg(windows)]
    windows::init();
}

/// Whether the calling thread is the process's main thread. Allocation-free and
/// lock-free, so it is safe to call from a panic hook.
pub fn is_main_thread() -> bool {
    #[cfg(target_vendor = "apple")]
    {
        // SAFETY: no preconditions.
        unsafe {
            libc::pthread_main_np() != 0 || {
                let child = FORK_CHILD_MAIN.load(Ordering::Relaxed);
                child != 0 && child == libc::pthread_self() as usize
            }
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: `gettid` and `getpid` take no arguments and cannot fail.
        unsafe { libc::syscall(libc::SYS_gettid) as libc::pid_t == libc::getpid() }
    }
    #[cfg(windows)]
    {
        windows::is_main_thread()
    }
    #[cfg(not(any(
        target_vendor = "apple",
        target_os = "linux",
        target_os = "android",
        windows
    )))]
    {
        false
    }
}

#[cfg(windows)]
mod windows {
    use std::sync::atomic::{AtomicU32, Ordering};

    use crate::win32;

    /// Thread id of the initial thread; 0 until found (or if it cannot be).
    pub(super) static MAIN_TID: AtomicU32 = AtomicU32::new(0);

    pub(super) fn init() {
        if MAIN_TID.load(Ordering::Relaxed) == 0 {
            MAIN_TID.store(initial_thread_id().unwrap_or(0), Ordering::Relaxed);
        }
    }

    pub(super) fn is_main_thread() -> bool {
        let main = MAIN_TID.load(Ordering::Relaxed);
        // SAFETY: no preconditions.
        main != 0 && main == unsafe { win32::GetCurrentThreadId() }
    }

    /// The id of the thread of this process with the earliest creation time.
    ///
    /// Creation times have a coarse resolution, so a loader worker started within
    /// the same tick could tie with the initial thread. The strict comparison
    /// keeps the first of equals, and Toolhelp has been observed (not documented)
    /// to list a process's threads in creation order, so the initial thread wins
    /// the tie. Ties with loader worker threads started during process start-up
    /// are likely, not just possible: this ordering is what decides them.
    fn initial_thread_id() -> Option<u32> {
        // SAFETY: plain Win32 calls; every handle opened here is closed, and the
        // entry is a correctly sized, initialised `THREADENTRY32`.
        unsafe {
            let pid = win32::GetCurrentProcessId();
            let snapshot = win32::CreateToolhelp32Snapshot(win32::TH32CS_SNAPTHREAD, 0);
            if snapshot.is_null() || snapshot as isize == -1 {
                return None;
            }
            let mut entry = win32::ThreadEntry32 {
                size: std::mem::size_of::<win32::ThreadEntry32>() as u32,
                usage: 0,
                thread_id: 0,
                owner_process_id: 0,
                base_priority: 0,
                delta_priority: 0,
                flags: 0,
            };
            let mut best: Option<(u64, u32)> = None;
            // A thread of this process whose creation time could not be read might
            // be the initial one, so the answer is then unknown, not the minimum of
            // the rest (which could name a worker as main for good).
            let mut incomplete = false;
            let mut more = win32::Thread32First(snapshot, &mut entry) != 0;
            while more {
                if entry.owner_process_id == pid {
                    let thread = win32::OpenThread(
                        win32::THREAD_QUERY_LIMITED_INFORMATION,
                        0,
                        entry.thread_id,
                    );
                    if thread.is_null() {
                        // A thread that ended after the snapshot (invalid
                        // parameter) cannot be the live initial thread; any other
                        // failure (access denied, ...) leaves it unknown.
                        if win32::GetLastError() != win32::ERROR_INVALID_PARAMETER {
                            incomplete = true;
                        }
                    } else {
                        let (mut created, mut a, mut b, mut c) = (0u64, 0u64, 0u64, 0u64);
                        let mut exit_code = 0u32;
                        if win32::GetThreadTimes(thread, &mut created, &mut a, &mut b, &mut c) == 0
                            || win32::GetExitCodeThread(thread, &mut exit_code) == 0
                        {
                            incomplete = true;
                        } else if exit_code != win32::STILL_ACTIVE {
                            // Already exited: not the live initial thread.
                        } else if best.is_none_or(|(t, _)| created < t) {
                            best = Some((created, entry.thread_id));
                        }
                        win32::CloseHandle(thread);
                    }
                }
                entry.size = std::mem::size_of::<win32::ThreadEntry32>() as u32;
                more = win32::Thread32Next(snapshot, &mut entry) != 0;
            }
            win32::CloseHandle(snapshot);
            if incomplete {
                return None;
            }
            best.map(|(_, tid)| tid)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows: the lookup must actually find a thread, or the whole rule is off.
    #[cfg(windows)]
    #[test]
    fn the_windows_lookup_finds_the_initial_thread() {
        use std::sync::atomic::Ordering;
        init();
        let main = windows::MAIN_TID.load(Ordering::Relaxed);
        assert_ne!(main, 0, "initial thread not found");
        // SAFETY: no preconditions.
        let me = unsafe { crate::win32::GetCurrentThreadId() };
        assert_ne!(main, me, "libtest runs this test on a spawned thread");
    }

    #[test]
    fn a_spawned_thread_is_not_the_main_thread() {
        init();
        assert!(!std::thread::spawn(is_main_thread).join().unwrap());
    }

    /// A `fork()` child's only thread is its main thread, even when the parent
    /// forked from a worker thread.
    #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
    #[test]
    fn the_thread_that_survives_a_fork_is_the_main_thread() {
        // The fork holds every registered lock; keep it clear of the tests that
        // assert a registered lock is free.
        let _serial = crate::fork::test_serial();
        crate::fork::install_fork_hook();
        let status = std::thread::spawn(|| {
            // The forking thread is a worker here, so it is not main yet.
            assert!(!is_main_thread());
            // SAFETY: the child only reads atomics and `_exit`s.
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                // SAFETY: `_exit` ends the child at once.
                unsafe { libc::_exit(if is_main_thread() { 0 } else { 1 }) };
            }
            let mut status = 0;
            // SAFETY: `pid` is our child.
            unsafe { libc::waitpid(pid, &mut status, 0) };
            status
        })
        .join()
        .unwrap();
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    }
}
