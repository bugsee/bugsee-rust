//
//  legacy.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Removal of the crash-evidence layout earlier builds used, with no migration.
//!
//! Before the layout of `capture/generations/<id>/`, a data directory held
//! `parts/<n>/` (capture parts and evidence together), `sessions/<n>.*` (liveness
//! and recovery bookkeeping), a `gen` counter hint and number-named records in
//! `health/`. No release has shipped with that layout, so none of it is read: the
//! first launch removes it, in every directory recovery scans. Only the queue,
//! whose layout did not change, is still delivered from them.
//!
//! An older build may still be running in a shared directory. Whatever belongs to
//! a session that today's rules (the ones the old `session_is_crashed` applied)
//! would not call crashed is left alone, and retried at the next launch. The old
//! names are spelled here on purpose: they are not part of the current layout, so
//! `bugsee-evidence::layout` does not carry them.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const SESSIONS_DIR: &str = "sessions";
const PARTS_DIR: &str = "parts";
const GEN_FILE: &str = "gen";
const HEALTH_DIR: &str = "health";
/// What followed a generation number in `sessions/` (`<n>.alive`, ...).
const SESSION_SUFFIXES: &[&str] = &[
    "alive",
    "lock",
    "beat",
    "attempts",
    "recover.lock",
    "claim",
    "claim.takeover",
];
/// What followed a generation number in `health/`.
const HEALTH_SUFFIXES: &[&str] = &["live", "json", "acked", "live.tmp", "json.tmp"];

/// Best-effort removal of the legacy entries of `data_dir`. Failures are ignored.
pub fn remove_legacy(data_dir: &Path) {
    let sessions = data_dir.join(SESSIONS_DIR);
    let parts = data_dir.join(PARTS_DIR);
    let mut keep = Keep {
        sessions: &sessions,
        self_pid: std::process::id(),
        judged: BTreeMap::new(),
    };

    // Each number is judged when it is first met, in every pass: an older build
    // that starts during the removal (a rolling upgrade) has its marker, lock and
    // parts appear after an earlier pass, and must be left alone as well.
    // Only what the old layout wrote is removed: `sessions/<n>.<known suffix>`,
    // `parts/<n>` (all digits) and `health/<n>.<known suffix>`. The directories are
    // named generically and may be a host's own (`data_dir` accepts any path), so
    // anything else stays.
    if let Ok(read) = std::fs::read_dir(&sessions) {
        for entry in read.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(n) = numbered(&name, SESSION_SUFFIXES) else {
                continue;
            };
            // The old layout wrote plain files here; a directory or a link that
            // happens to carry such a name is not ours.
            if !is_plain_file(&entry.path()) || keep.is_kept(n) {
                continue;
            }
            if name.ends_with(".lock") {
                // A lock file goes only if nobody holds it, as the old sweep did.
                crate::claim::remove_if_free(&entry.path());
            } else {
                remove_entry(&entry.path());
            }
        }
    }
    if let Ok(read) = std::fs::read_dir(&parts) {
        for entry in read.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(n) = parse_number(&name) else {
                continue;
            };
            if keep.is_kept(n) || !looks_like_old_parts(&entry.path()) {
                continue;
            }
            remove_entry(&entry.path());
        }
    }
    // The number-named health records: `<n>.live`, `.json`, `.acked` and the temp
    // forms. Ids of the new layout are not numbers, so they never match.
    if let Ok(read) = std::fs::read_dir(data_dir.join(HEALTH_DIR)) {
        for entry in read.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(n) = numbered(&name, HEALTH_SUFFIXES) else {
                continue;
            };
            if is_plain_file(&entry.path()) && !keep.is_kept(n) {
                remove_entry(&entry.path());
            }
        }
    }
    // The generation counter hint belongs to the old tree as a whole.
    // Only a plain file holding a number is ours.
    let gen_file = data_dir.join(GEN_FILE);
    if !keep.judged.values().any(|kept| *kept)
        && std::fs::symlink_metadata(&gen_file).is_ok_and(|m| m.is_file())
        && std::fs::read_to_string(&gen_file).is_ok_and(|c| parse_number(c.trim()).is_some())
    {
        let _ = std::fs::remove_file(&gen_file);
    }
    // Only if empty: an entry kept for a live older build keeps its directory.
    let _ = std::fs::remove_dir(&sessions);
    let _ = std::fs::remove_dir(&parts);
}

/// The legacy generation numbers judged so far, and whether an older build may
/// still be running each.
struct Keep<'a> {
    sessions: &'a Path,
    self_pid: u32,
    judged: BTreeMap<u64, bool>,
}

impl Keep<'_> {
    /// Whether session `n` is not ours to disturb: it has a marker and today's
    /// rules (the old `session_is_crashed`) do not call it crashed. The verdict is
    /// made when the number is first met WITH a marker and then kept, because
    /// removing a dead session's lock file changes what the rules would answer for
    /// the rest of its entries. A number without a marker is not judged for good
    /// (an older build may create one later in the removal).
    fn is_kept(&mut self, n: u64) -> bool {
        if self.judged.get(&n) == Some(&true) {
            return true;
        }
        let marker = self.sessions.join(format!("{n}.alive"));
        // An older build that is rebuilding this session's report holds its recovery
        // lock: not ours to take the session from. Probed on every call, even after
        // a "crashed" verdict, because that build may have started since.
        let recovering = self.sessions.join(format!("{n}.recover.lock"));
        if recovering.exists()
            && matches!(crate::claim::probe(&recovering), crate::claim::Probe::Held)
        {
            self.judged.insert(n, true);
            return true;
        }
        if let Some(kept) = self.judged.get(&n) {
            return *kept;
        }
        if !marker.exists() {
            return false;
        }
        let kept = !legacy_session_is_crashed(self.sessions, n, self.self_pid);
        self.judged.insert(n, kept);
        kept
    }
}

/// The generation number of `<n>.<suffix>` where the suffix is one of `suffixes`.
fn numbered(name: &str, suffixes: &[&str]) -> Option<u64> {
    let (stem, suffix) = name.split_once('.')?;
    if !suffixes.contains(&suffix) {
        return None;
    }
    parse_number(stem)
}

/// A generation number as the old layout wrote it: decimal digits only.
fn parse_number(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Files the old layouts wrote directly in `parts/<n>` (before and after the file
/// extension rename): the evidence, the panic files, the scope and the context.
const OLD_SESSION_FILES: &[&str] = &[
    "crash.info",
    "crash.modules",
    "crash.minidump",
    "panic.info",
    "panic.unwinding",
    "crash_info.bgsfile",
    "crash_modules.bgsfile",
    "minidump.bgsfile",
    "panic_info.bgsfile",
    "panic_unwinding.bgsmeta",
    "scope.json",
    "scope.bgsfile",
    "context.json",
    "context.bgsfile",
];

/// Whether `parts/<n>` holds exactly what the old layout put there: numbered part
/// folders that hold only capture-part files, and the files of
/// [`OLD_SESSION_FILES`] (or their temp forms). A host's own directory that
/// happens to be named by digits has other things in it and is left alone.
fn looks_like_old_parts(dir: &Path) -> bool {
    let Ok(read) = std::fs::read_dir(dir) else {
        return false;
    };
    // Entry types matter: a directory named like one of our files is a host's.
    let is_file = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file());
    let is_dir = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    read.flatten().all(|e| {
        let name = e.file_name().to_string_lossy().into_owned();
        if parse_number(&name).is_some() {
            return is_dir(&e.path())
                && std::fs::read_dir(e.path()).is_ok_and(|inner| {
                    inner.flatten().all(|f| {
                        let n = f.file_name().to_string_lossy().into_owned();
                        (n.ends_with(".part") || n.ends_with(".bgsfile")) && is_file(&f.path())
                    })
                });
        }
        (OLD_SESSION_FILES.contains(&name.as_str())
            || OLD_SESSION_FILES.iter().any(|f| {
                name.strip_prefix(f)
                    .is_some_and(|rest| rest.starts_with('.') && rest.ends_with(".tmp"))
            }))
            && is_file(&e.path())
    })
}

/// Whether `path` is a regular file itself, not a link to one or a directory.
fn is_plain_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
}

fn remove_entry(path: &Path) {
    let is_dir = std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir());
    let _ = if is_dir {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    };
}

/// Whether the legacy session `n` (marker `sessions/<n>.alive`) is dead, by the
/// rules the old `session_is_crashed` applied, in its order: a lock file that
/// exists decides on its own when it probes `Held` (alive) or `Free` (dead, unless
/// the marker is empty and fresh, a launch in progress); `Vanished` and `Unknown`
/// fall through to the heartbeat and the pid.
fn legacy_session_is_crashed(sessions: &Path, n: u64, self_pid: u32) -> bool {
    let marker: PathBuf = sessions.join(format!("{n}.alive"));
    let lock = sessions.join(format!("{n}.lock"));
    if lock.exists() {
        match crate::claim::probe(&lock) {
            crate::claim::Probe::Held => return false,
            crate::claim::Probe::Free => {
                return !(marker_is_empty(&marker) && marker_is_fresh(&marker));
            }
            crate::claim::Probe::Vanished | crate::claim::Probe::Unknown => {}
        }
    }
    marker_is_dead(&marker, sessions.join(format!("{n}.beat")), self_pid)
}

/// How recently a legacy heartbeat file must have been touched to count as alive.
const HEARTBEAT_STALE: std::time::Duration = std::time::Duration::from_secs(180);
/// Grace window for an empty (pid-not-yet-written) legacy marker.
const EMPTY_MARKER_GRACE: std::time::Duration = std::time::Duration::from_secs(30);

fn marker_is_dead(marker: &Path, beat: PathBuf, self_pid: u32) -> bool {
    if std::fs::metadata(beat)
        .and_then(|m| m.modified())
        .is_ok_and(|t| t.elapsed().map(|age| age < HEARTBEAT_STALE).unwrap_or(true))
    {
        return false;
    }
    let owner = std::fs::read_to_string(marker).unwrap_or_default();
    let owner = owner.trim();
    if owner.is_empty() {
        return !marker_is_fresh(marker);
    }
    match owner.parse::<u32>() {
        // A marker bearing our own pid is a dead prior incarnation.
        Ok(pid) => pid == self_pid || !crate::process::is_alive(pid),
        Err(_) => true,
    }
}

fn marker_is_empty(marker: &Path) -> bool {
    std::fs::read_to_string(marker).is_ok_and(|s| s.trim().is_empty())
}

fn marker_is_fresh(marker: &Path) -> bool {
    std::fs::metadata(marker)
        .and_then(|m| m.modified())
        .map(|modified| {
            modified
                .elapsed()
                .map(|age| age < EMPTY_MARKER_GRACE)
                .unwrap_or(true)
        })
        .unwrap_or(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claim::try_claim;

    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("bugsee-legacy-{}", crate::util::random_hex(8)));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// An old-layout session `n`: marker with `owner`, its parts and a health record.
    fn old_session(data: &Path, n: u64, owner: &str) {
        std::fs::create_dir_all(data.join("sessions")).unwrap();
        std::fs::create_dir_all(data.join("health")).unwrap();
        std::fs::write(data.join("sessions").join(format!("{n}.alive")), owner).unwrap();
        let part = data.join("parts").join(n.to_string()).join("0");
        std::fs::create_dir_all(&part).unwrap();
        std::fs::write(part.join("log.part"), b"x").unwrap();
        std::fs::write(
            data.join("parts").join(n.to_string()).join("crash.info"),
            b"x",
        )
        .unwrap();
        std::fs::write(data.join("health").join(format!("{n}.live")), b"{}").unwrap();
    }

    #[test]
    fn a_dead_old_tree_is_removed_entirely_including_health_records() {
        let data = tmp();
        old_session(&data, 1, "0");
        old_session(&data, 2, "0");
        std::fs::write(data.join("sessions/1.attempts"), "1").unwrap();
        std::fs::write(data.join("sessions/1.recover.lock"), "").unwrap();
        std::fs::write(data.join("sessions/1.lock"), "").unwrap();
        std::fs::write(data.join("sessions/1.claim"), "").unwrap();
        std::fs::write(data.join("sessions/1.claim.takeover"), "").unwrap();
        // A stale heartbeat (a fresh one would mean alive).
        let beat = data.join("sessions/2.beat");
        std::fs::write(&beat, "").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&beat)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
            .unwrap();
        std::fs::write(data.join("gen"), "2").unwrap();
        // Leftovers of every number-named health form, finished and acknowledged.
        for name in [
            "1.json",
            "2.acked",
            "3.live.tmp",
            "3.json.tmp",
            "3.json",
            "4.live",
        ] {
            std::fs::write(data.join("health").join(name), b"{}").unwrap();
        }
        // An orphan parts directory of a session that ended cleanly.
        std::fs::create_dir_all(data.join("parts/9/0")).unwrap();
        // What is not legacy: the queue, the new tree, new-style health records.
        std::fs::create_dir_all(data.join("queue")).unwrap();
        std::fs::write(data.join("queue/a.bundle"), b"x").unwrap();
        let new_gen = data.join("capture/generations/5-6/crash");
        std::fs::create_dir_all(&new_gen).unwrap();
        std::fs::write(data.join("health/5-6.json"), b"{}").unwrap();

        remove_legacy(&data);

        assert!(!data.join("sessions").exists());
        assert!(!data.join("parts").exists());
        assert!(!data.join("gen").exists());
        let health: Vec<_> = std::fs::read_dir(data.join("health"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(health, vec!["5-6.json".to_string()]);
        assert!(data.join("queue/a.bundle").exists());
        assert!(new_gen.exists());
    }

    #[test]
    fn a_missing_directory_is_nothing_to_remove() {
        remove_legacy(&tmp().join("absent"));
    }

    #[test]
    fn sessions_an_older_build_may_still_be_running_are_left_for_a_later_launch() {
        let data = tmp();
        // 1: holds its lock (alive in any pid namespace). 2: fresh heartbeat, the
        // only signal on a lock-less filesystem. 3: an empty fresh marker, a launch
        // in progress. 4: dead. 5: a lock that is free, so dead whatever the pid.
        old_session(&data, 1, "4294967290");
        let _held = try_claim(&data.join("sessions/1.lock")).unwrap();
        old_session(&data, 2, "4294967290");
        std::fs::write(data.join("sessions/2.beat"), "").unwrap();
        old_session(&data, 3, "");
        old_session(&data, 4, "0");
        old_session(&data, 5, "1");
        std::fs::write(data.join("sessions/5.lock"), "").unwrap();
        std::fs::write(data.join("gen"), "5").unwrap();

        remove_legacy(&data);

        for n in [1, 2, 3] {
            assert!(
                data.join("sessions").join(format!("{n}.alive")).exists(),
                "session {n} is not dead and must not be disturbed"
            );
            assert!(data.join("parts").join(n.to_string()).exists(), "parts {n}");
            assert!(data.join("health").join(format!("{n}.live")).exists());
        }
        assert!(data.join("sessions/1.lock").exists());
        for n in [4, 5] {
            assert!(!data.join("sessions").join(format!("{n}.alive")).exists());
            assert!(!data.join("parts").join(n.to_string()).exists());
            assert!(!data.join("health").join(format!("{n}.live")).exists());
        }
        assert!(!data.join("sessions/5.lock").exists());
        assert!(data.join("gen").exists(), "the old tree is still in use");

        // A later launch, once they are gone, finishes the job.
        drop(_held);
        std::fs::remove_file(data.join("sessions/2.beat")).unwrap();
        std::fs::write(data.join("sessions/2.alive"), "0").unwrap();
        std::fs::write(data.join("sessions/3.alive"), "0").unwrap();
        std::fs::write(data.join("sessions/1.alive"), "0").unwrap();
        std::fs::write(data.join("sessions/1.lock"), "").unwrap();
        remove_legacy(&data);
        assert!(!data.join("sessions").exists() && !data.join("parts").exists());
        assert!(!data.join("gen").exists());
    }

    #[test]
    fn an_old_marker_naming_our_own_pid_is_a_dead_prior_incarnation() {
        let data = tmp();
        old_session(&data, 1, &std::process::id().to_string());
        remove_legacy(&data);
        assert!(!data.join("parts").exists());
    }

    #[test]
    fn entries_the_old_layout_never_wrote_are_left_alone() {
        let data = tmp();
        old_session(&data, 1, "0");
        // A host's own trees under the same generic names, and a `gen` that is
        // not a counter.
        std::fs::create_dir_all(data.join("sessions/web")).unwrap();
        std::fs::write(data.join("sessions/web/s1"), "x").unwrap();
        std::fs::write(data.join("sessions/notes.txt"), "x").unwrap();
        std::fs::create_dir_all(data.join("parts/2024/reports")).unwrap();
        std::fs::write(data.join("parts/2024/reports/q1.pdf"), "x").unwrap();
        // Digit-named host trees, and names that merely start like ours.
        std::fs::create_dir_all(data.join("parts/2025/01")).unwrap();
        std::fs::write(data.join("parts/2025/01/invoice.pdf"), "x").unwrap();
        std::fs::create_dir_all(data.join("parts/2026")).unwrap();
        std::fs::create_dir_all(data.join("parts/2027/scope.json")).unwrap();
        std::fs::write(data.join("parts/2027/scope.json/notes.txt"), "x").unwrap();
        std::fs::write(data.join("parts/2026/scope.pdf"), "x").unwrap();
        std::fs::create_dir_all(data.join("parts/uploads")).unwrap();
        std::fs::write(data.join("parts/uploads/a"), "x").unwrap();
        std::fs::write(data.join("parts/12ab"), "x").unwrap();
        std::fs::write(data.join("health/readme"), "x").unwrap();
        // Numeric prefixes with names the old layout never used.
        std::fs::write(data.join("sessions/2026.notes"), "x").unwrap();
        std::fs::write(data.join("health/2026.csv"), "x").unwrap();
        std::fs::write(data.join("gen"), "not a counter").unwrap();

        remove_legacy(&data);

        assert!(!data.join("sessions/1.alive").exists());
        assert!(!data.join("parts/1").exists());
        for kept in [
            "sessions/web/s1",
            "sessions/notes.txt",
            "parts/uploads/a",
            "parts/2024/reports/q1.pdf",
            "parts/2025/01/invoice.pdf",
            "parts/2026/scope.pdf",
            "parts/2027/scope.json/notes.txt",
            "parts/12ab",
            "health/readme",
            "sessions/2026.notes",
            "health/2026.csv",
            "gen",
        ] {
            assert!(data.join(kept).exists(), "{kept} is not the old layout's");
        }
    }

    #[test]
    fn a_session_an_older_build_is_recovering_is_left_alone() {
        let data = tmp();
        old_session(&data, 1, "0");
        let _held = try_claim(&data.join("sessions/1.recover.lock")).unwrap();
        remove_legacy(&data);
        assert!(data.join("sessions/1.alive").exists());
        assert!(data.join("parts/1").exists());
        assert!(data.join("health/1.live").exists());
        drop(_held);
        remove_legacy(&data);
        assert!(!data.join("sessions/1.alive").exists());
        assert!(!data.join("parts/1").exists());
    }

    #[test]
    fn a_recovery_that_starts_after_a_dead_verdict_still_keeps_the_session() {
        let data = tmp();
        old_session(&data, 1, "0");
        let sessions = data.join("sessions");
        let mut keep = Keep {
            sessions: &sessions,
            self_pid: std::process::id(),
            judged: Default::default(),
        };
        assert!(!keep.is_kept(1), "judged crashed");
        let _held = try_claim(&sessions.join("1.recover.lock")).unwrap();
        assert!(keep.is_kept(1), "an older build began recovering it since");
    }

    #[test]
    fn a_directory_or_link_named_like_a_session_or_health_record_is_not_removed() {
        let data = tmp();
        std::fs::create_dir_all(data.join("sessions")).unwrap();
        std::fs::create_dir_all(data.join("health")).unwrap();
        // Host-owned directories with legacy-looking names, holding something.
        for dir in ["sessions/7.alive", "sessions/7.beat", "health/7.json"] {
            std::fs::create_dir_all(data.join(dir)).unwrap();
            std::fs::write(data.join(dir).join("host.txt"), "mine").unwrap();
        }
        // A link to a host file, under legacy-looking names.
        let target = data.join("host-owned.txt");
        std::fs::write(&target, "mine").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target, data.join("sessions/8.alive")).unwrap();
            std::os::unix::fs::symlink(&target, data.join("sessions/8.lock")).unwrap();
            std::os::unix::fs::symlink(&target, data.join("health/8.live")).unwrap();
        }
        // A plain file of the same family still goes.
        std::fs::write(data.join("sessions/9.attempts"), "1").unwrap();
        std::fs::write(data.join("health/9.live"), b"{}").unwrap();

        remove_legacy(&data);

        for dir in ["sessions/7.alive", "sessions/7.beat", "health/7.json"] {
            assert!(data.join(dir).join("host.txt").exists(), "{dir}");
        }
        #[cfg(unix)]
        for link in ["sessions/8.alive", "sessions/8.lock", "health/8.live"] {
            assert!(
                std::fs::symlink_metadata(data.join(link)).is_ok(),
                "{link} stays"
            );
        }
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "mine");
        assert!(!data.join("sessions/9.attempts").exists());
        assert!(!data.join("health/9.live").exists());
    }
}
