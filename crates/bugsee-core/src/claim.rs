//
//  claim.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Cross-process exclusive claims on on-disk work items, and session liveness.
//!
//! Several processes can share one data directory — a prefork server's master
//! and its workers, containers sharing a volume — and the work items in it (a
//! crashed session to recover, a queued report to upload) must each be handled
//! by exactly one of them, or the backend receives duplicates.
//!
//! A claim is an **OS byte-range lock** on a small `*.lock` file:
//!
//! * unix: `fcntl(F_SETLK)`, a *process-scoped* lock. The kernel releases it the
//!   instant the process dies, however it dies, and a `fork` child does not
//!   inherit it.
//! * Windows: `LockFileEx` on the handle, released when the handle closes or the
//!   process exits.
//!
//! Because the kernel is the arbiter there is nothing to go stale: no owner pid
//! to probe, no start time, no lease to expire, no takeover protocol. That is
//! also why it is correct across **pid namespaces** (two containers sharing a
//! volume, both with a pid 1) and across pid reuse, where recording a pid in a
//! file is not. The lock file itself may be left behind by a dead holder; it is
//! just an unlocked file, and anyone may lock it.
//!
//! Two costs of process-scoped locks, both handled here:
//!
//! * They do not exclude *threads* of one process, so an in-process registry of
//!   held paths does that.
//! * POSIX drops a process's locks on a file when it closes **any** descriptor
//!   for that file. So a lock file is never opened twice by one process: every
//!   open (claim or probe) registers the path first, and a claim closes its
//!   descriptor *before* leaving the registry. Registry keys are canonicalised
//!   (`/tmp` and `/private/tmp`, relative and absolute, are one file).
//!
//! **Unsupported locks.** Some filesystems reject byte-range locks outright (NFS
//! without lockd: `ENOLCK`; FUSE/9p: `EOPNOTSUPP`/`ENOSYS`/`EINVAL`). The base
//! scheme (`O_EXCL` files) worked there, so refusing to claim would be a
//! regression: a queue that never drains. Instead such a claim degrades to
//! thread-only exclusion (announced once on stderr), and a probe reports
//! [`Probe::Unknown`] so the caller falls back to its pid check.
//!
//! **Locks that succeed but do not exclude** (Docker Desktop bind mounts, WSL2
//! drvfs/9p, NFS mounted `nolock`). [`probe_exclusion`] catches the ones that
//! grant overlapping locks to two handles of one process (Linux, Windows) and
//! the SDK warns once at launch; a mount that excludes locally but not across
//! hosts cannot be detected from one host. Processes sharing a directory over
//! such a mount can deliver a report twice; run one SDK host per directory there.
//!
//! The SDK relies on no file timestamps for claims; the only ones it reads are
//! the grace windows for half-written files in `recovery` and `queue`, which
//! assume clocks that agree to within seconds.
//!
//! None of this runs on the crash path; it allocates freely.

use std::path::Path;

pub use bugsee_evidence::lock::{reset_after_fork, Claim};
#[cfg(test)]
use std::path::PathBuf;

#[cfg(test)]
pub(crate) use bugsee_evidence::lock::{network_filesystem, probe_exclusion, Exclusion};
pub(crate) use bugsee_evidence::lock::{
    probe, remove_if_free, warn_if_locks_do_not_exclude, Probe,
};
#[cfg(test)]
pub(crate) use bugsee_evidence::lock::{BEFORE_PROBE_OPEN, FORCE_NONEXCLUSIVE, FORCE_UNSUPPORTED};

/// Try to claim `path` (created if absent). `None` if another process, or another
/// thread of this one, holds it, or if it cannot be claimed.
pub fn try_claim(path: &Path) -> Option<Claim> {
    // A dying process must not start work a kill would leave half-claimed.
    if crate::crash_flush::is_dying() {
        return None;
    }
    bugsee_evidence::lock::try_claim(path)
}

/// Like [`try_claim`] for a directory that may be full or read-only, where the
/// lock file cannot be created but the work (recover a crash, deliver a queued
/// report) is still worth doing: `Some(None)` means "no claim could be made,
/// proceed unclaimed". The cost is that two processes sharing such a directory
/// may both do the work, and the backend deduplicates. `None` means another
/// process (or thread) holds the claim.
pub fn try_claim_lenient(path: &Path) -> Option<Option<Claim>> {
    if crate::crash_flush::is_dying() {
        return None;
    }
    bugsee_evidence::lock::try_claim_lenient(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("bugsee-claim-{}", crate::util::random_hex(8)));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn a_claim_is_exclusive_and_released_on_drop() {
        let dir = tmp();
        let path = dir.join("x.lock");
        let first = try_claim(&path).expect("first claim");
        assert!(first.is_os_locked());
        assert!(try_claim(&path).is_none(), "already held");
        assert!(matches!(probe(&path), Probe::Held));
        drop(first);
        assert!(matches!(probe(&path), Probe::Free));
        assert!(try_claim(&path).is_some(), "free again after release");
    }

    #[test]
    fn a_leftover_lock_file_from_a_dead_holder_is_just_free() {
        let dir = tmp();
        let path = dir.join("x.lock");
        // Contents are irrelevant: a dead holder's pid, even one that collides
        // with a live process (here, our own), must not block anything.
        std::fs::write(&path, std::process::id().to_string()).unwrap();
        assert!(matches!(probe(&path), Probe::Free));
        assert!(try_claim(&path).is_some());
    }

    #[test]
    fn a_missing_lock_file_probes_free_and_is_not_created() {
        let dir = tmp();
        let path = dir.join("nope.lock");
        assert!(matches!(probe(&path), Probe::Vanished));
        assert!(!path.exists());
    }

    #[test]
    fn probing_never_takes_or_drops_a_lock() {
        // POSIX drops a process's locks on a file when ANY descriptor for it
        // closes; the registry must keep a second open from ever happening.
        let dir = tmp();
        let path = dir.join("x.lock");
        let held = try_claim(&path).unwrap();
        assert!(try_claim(&path).is_none());
        assert!(matches!(probe(&path), Probe::Held));
        assert!(
            try_claim(&path).is_none(),
            "probing must not have closed our lock"
        );
        drop(held);
        // And a probe of a free file leaves it free for the next claimer.
        assert!(matches!(probe(&path), Probe::Free));
        assert!(try_claim(&path).is_some());
    }

    #[test]
    fn one_file_under_two_spellings_is_one_claim() {
        let dir = tmp();
        let path = dir.join("x.lock");
        let held = try_claim(&path).unwrap();
        // The same file through a `..` detour.
        let detour = dir.join("sub").join("..").join("x.lock");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        assert!(try_claim(&detour).is_none());
        drop(held);
    }

    #[test]
    fn racing_claimers_of_one_path_yield_exactly_one_holder() {
        for _ in 0..100 {
            let dir = tmp();
            let path = dir.join("x.lock");
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let (path, barrier) = (path.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        let claim = try_claim(&path);
                        // Hold until every thread has tried.
                        barrier.wait();
                        claim.is_some()
                    })
                })
                .collect();
            let holders = handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .filter(|held| *held)
                .count();
            assert_eq!(holders, 1, "exactly one claimer may win");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_lock_that_grants_overlapping_requests_is_reported_and_leaves_no_probe_file() {
        let dir = tmp();
        FORCE_NONEXCLUSIVE.with(|f| f.set(true));
        assert_eq!(probe_exclusion(&dir), Exclusion::NotEnforced);
        FORCE_NONEXCLUSIVE.with(|f| f.set(false));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    }

    #[test]
    fn a_real_filesystem_is_never_reported_as_non_exclusive() {
        let dir = tmp();
        let found = probe_exclusion(&dir);
        if cfg!(any(target_os = "linux", windows)) {
            assert_eq!(found, Exclusion::Enforced);
        } else {
            assert_eq!(found, Exclusion::Unknown);
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    }

    #[test]
    fn a_probe_file_left_by_a_killed_process_is_reaped_but_a_fresh_one_is_not() {
        let dir = tmp();
        let old = dir.join(".lockprobe-old");
        let fresh = dir.join(".lockprobe-fresh");
        std::fs::File::create(&fresh).unwrap();
        let f = std::fs::File::create(&old).unwrap();
        f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(600))
            .unwrap();
        drop(f);
        let _ = probe_exclusion(&dir);
        assert!(!old.exists());
        assert!(fresh.exists());
    }

    #[test]
    fn network_filesystem_is_none_for_a_missing_directory() {
        assert_eq!(network_filesystem(&tmp().join("missing")), None);
    }

    #[test]
    fn a_missing_directory_is_unknown_not_an_error() {
        let dir = tmp().join("missing");
        assert_eq!(probe_exclusion(&dir), Exclusion::Unknown);
    }

    #[test]
    fn a_filesystem_that_rejects_locks_degrades_to_thread_only_claims() {
        let dir = tmp();
        let path = dir.join("x.lock");
        FORCE_UNSUPPORTED.with(|f| f.set(true));
        let first = try_claim(&path).expect("must still claim");
        assert!(!first.is_os_locked());
        assert!(try_claim(&path).is_none(), "threads are still excluded");
        drop(first);
        assert!(try_claim(&path).is_some(), "and it is released on drop");
        // A probe cannot say: the caller must use another signal.
        assert!(matches!(probe(&path), Probe::Unknown));
        FORCE_UNSUPPORTED.with(|f| f.set(false));
    }
}
