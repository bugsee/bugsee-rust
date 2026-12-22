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
//! - Apple platforms: `pthread_main_np`.
//! - Linux and Android: the main thread is the one whose thread id equals the
//!   process id. This also holds in a `fork()` child, whose only thread gets the
//!   child's pid as its id.
//! - Windows: there is no such query, so [`init`] finds the process's initial
//!   thread once (the earliest-created thread) and remembers its id.
//!
//! Other platforms report `false`, which leaves the caller on its name-based
//! heuristic.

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
        unsafe { libc::pthread_main_np() != 0 }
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
    static MAIN_TID: AtomicU32 = AtomicU32::new(0);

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
            let mut more = win32::Thread32First(snapshot, &mut entry) != 0;
            while more {
                if entry.owner_process_id == pid {
                    let thread = win32::OpenThread(
                        win32::THREAD_QUERY_LIMITED_INFORMATION,
                        0,
                        entry.thread_id,
                    );
                    if !thread.is_null() {
                        let (mut created, mut a, mut b, mut c) = (0u64, 0u64, 0u64, 0u64);
                        if win32::GetThreadTimes(thread, &mut created, &mut a, &mut b, &mut c) != 0
                            && best.is_none_or(|(t, _)| created < t)
                        {
                            best = Some((created, entry.thread_id));
                        }
                        win32::CloseHandle(thread);
                    }
                }
                entry.size = std::mem::size_of::<win32::ThreadEntry32>() as u32;
                more = win32::Thread32Next(snapshot, &mut entry) != 0;
            }
            win32::CloseHandle(snapshot);
            best.map(|(_, tid)| tid)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_spawned_thread_is_not_the_main_thread() {
        init();
        assert!(!std::thread::spawn(is_main_thread).join().unwrap());
    }
}
