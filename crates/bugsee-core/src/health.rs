//
//  health.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Session health: a durable record of how each run of the application ended
//! (issue #12), the SDK half of release health / crash-free sessions.
//!
//! **Experimental and unstable; there is no wire contract for it.** A session
//! is registered once, and a crash is sent as a crash report; there is no way for an SDK
//! to report a session's end, status, duration or error count. These records are
//! therefore kept locally and never sent; what release health does send is the session
//! registration itself, made eagerly at launch (see `runtime`), because a
//! run that never uploads would otherwise never register its session. Off by default.
//! DESIGN.md (release health) lists what the wire contract still has to define. This
//! module is `doc(hidden)` and may change without notice.
//!
//! # Lifecycle
//!
//! One **session** is one SDK launch (one generation, named by its
//! [`GenerationId`]), whatever the process
//! does: a desktop app, a long-running server and a short-lived CLI all start it
//! at launch and end it at a clean stop. There is no idle timeout; a server's
//! session is the process's life.
//!
//! ```text
//! launch        health/<id>.live    written (status ok, 0 errors)
//! handled error health/<id>.live    error count rewritten (rate limited)
//! clean stop    health/<id>.json    written (ok | errored), then .live removed
//! crash / kill  .live stays; the NEXT launch's recovery finalizes it as
//!               crashed (crash evidence) or abnormal (none), then removes it
//! ```
//!
//! A non-main-thread panic is an **error**, not a crash: the process survives,
//! and counting it as a crash would corrupt crash-free rates.
//!
//! # Exactly once
//!
//! A finished record is named by its generation id and written by whoever holds
//! the session (the live process at a clean stop, or the process holding the
//! generation's `crash/recover.bgslock` at recovery), via a temp file and a
//! rename. A finalizer that finds the record already there (or its `<id>.acked`
//! tombstone, left by [`acknowledge`]) only removes the `.live` file, so a retry
//! after a crash between the two steps cannot flip a status or count a session
//! twice. An id is not reused while a record names it: creating a session checks
//! this directory (`has_record`) and takes the next millisecond on a hit, so
//! even a wiped marker tree and a clock that stepped back cannot hand out an id
//! that has a record.
//!
//! Limits: records of the legacy and extra recovery directories are not
//! surfaced (only the primary data directory's are); [`MAX_FINISHED`] prunes the
//! oldest records even if never acknowledged; an unacknowledged record of a
//! session recovered right at launch may not be listed until that recovery has
//! run (it is asynchronous past the launch-path budget); and a server that is
//! stopped by SIGTERM, `exec`s or calls `_exit` without dropping its guard ends
//! its session `abnormal`, not `ok`: drop the guard from the termination
//! handler (see the shutdown contract, #8).
//!
//! None of this runs on the crash path: the signal handler and panic hook write
//! nothing here. The crash is inferred at the next launch from the evidence the
//! handlers already leave.

use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use bugsee_evidence::layout::{GenerationId, CRASH_DIR, PARTS_DIR};

use crate::capture::store::SAMPLER_CHANNEL;
use crate::model::environment::Environment;

const HEALTH_DIR: &str = "health";
/// Newest finished records kept; older ones are pruned when a session finishes.
pub const MAX_FINISHED: usize = 256;

/// How a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SessionStatus {
    /// Ended cleanly with no handled errors.
    Ok,
    /// Ended cleanly but reported at least one handled error (including a
    /// panic on a non-main thread).
    Errored,
    /// The process died of a fatal signal or an uncaught panic.
    Crashed,
    /// The process vanished without evidence of a crash (SIGKILL, OOM kill,
    /// power loss).
    Abnormal,
}

/// The durable record of one session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SessionRecord {
    /// Schema version of this record.
    pub version: u32,
    /// Random id, stable across the session's records.
    pub session_id: String,
    /// The generation id (`<capture-start ms>-<pid>`), a string in the JSON record.
    #[serde(with = "id_string")]
    pub generation: GenerationId,
    /// Epoch ms.
    pub started_at: i64,
    /// Epoch ms; for a crashed or abnormal session, the last activity seen.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub ended_at: Option<i64>,
    pub status: SessionStatus,
    /// Handled errors counted in the session. Approximate for a session that
    /// died: counts after the last rewrite are lost.
    pub errors: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub duration_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub package_id: Option<String>,
    /// The release: the application version and build.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub app_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub app_build: Option<String>,
    pub platform: String,
    pub sdk_version: String,
}

/// `GenerationId` as its text form in a JSON record.
mod id_string {
    use bugsee_evidence::layout::GenerationId;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(id: &GenerationId, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(id)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<GenerationId, D::Error> {
        let text = String::deserialize(d)?;
        GenerationId::parse(&text)
            .ok_or_else(|| serde::de::Error::custom(format!("not a generation id: {text:?}")))
    }
}

fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join(HEALTH_DIR)
}

fn live_path(data_dir: &Path, generation: GenerationId) -> PathBuf {
    dir(data_dir).join(format!("{generation}.live"))
}

fn finished_path(data_dir: &Path, generation: GenerationId) -> PathBuf {
    dir(data_dir).join(format!("{generation}.json"))
}

fn acked_path(data_dir: &Path, generation: GenerationId) -> PathBuf {
    dir(data_dir).join(format!("{generation}.acked"))
}

/// The temp file for `path`: its own name plus `.tmp`, so `<id>.live` and
/// `<id>.json` never share one.
fn tmp_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".tmp");
    PathBuf::from(name)
}

/// Write `record` atomically (temp file, then rename).
fn write_record(path: &Path, record: &SessionRecord) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(record).map_err(std::io::Error::other)?;
    let tmp = tmp_path(path);
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

fn read_record(path: &Path) -> Option<SessionRecord> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// The live session's record, owned by the running process.
pub struct HealthTracker {
    data_dir: PathBuf,
    record: SessionRecord,
    /// Monotonic start, so a clean session's duration survives clock changes.
    started: Instant,
}

impl HealthTracker {
    /// Start tracking the session `generation` in `data_dir`. `None` when the
    /// record cannot be written (the session then simply is not tracked).
    pub fn start(
        data_dir: &Path,
        generation: GenerationId,
        env: &Environment,
    ) -> Option<HealthTracker> {
        // An empty path would resolve against the working directory.
        if data_dir.as_os_str().is_empty() {
            return None;
        }
        std::fs::create_dir_all(dir(data_dir)).ok()?;
        let record = SessionRecord {
            version: 2,
            session_id: crate::util::random_hex(8),
            generation,
            started_at: crate::util::epoch_ms(),
            ended_at: None,
            status: SessionStatus::Ok,
            errors: 0,
            duration_ms: None,
            package_id: env.app.package_id.clone(),
            app_version: env.app.version.clone(),
            app_build: env.app.build.clone(),
            platform: env.platform.os_type.clone(),
            sdk_version: env.sdk.version.clone(),
        };
        write_record(&live_path(data_dir, generation), &record).ok()?;
        Some(HealthTracker {
            data_dir: data_dir.to_path_buf(),
            record,
            started: Instant::now(),
        })
    }

    /// Bring the record up to `errors` handled errors (the process-wide counter,
    /// which the reporting path bumps without touching the disk) and persist it
    /// if that changed anything. Called from the worker's tick, never from a
    /// caller's thread.
    pub fn sync_errors(&mut self, errors: u64) {
        if errors == self.record.errors {
            return;
        }
        self.record.errors = errors;
        if errors > 0 {
            self.record.status = SessionStatus::Errored;
        }
        let _ = write_record(
            &live_path(&self.data_dir, self.record.generation),
            &self.record,
        );
    }

    /// The directory this session's records live in.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// The record as it stands.
    pub fn record(&self) -> &SessionRecord {
        &self.record
    }

    /// Drop the live record of a session that never began (a launch that failed
    /// after this tracker started): nothing of it is to be counted.
    pub fn discard(&self) {
        let live = live_path(&self.data_dir, self.record.generation);
        let _ = std::fs::remove_file(tmp_path(&live));
        let _ = std::fs::remove_file(live);
    }

    /// End the session cleanly: publish the finished record, then drop the live
    /// one.
    pub fn finish_clean(&self, errors: u64) {
        let duration = self.started.elapsed().as_millis() as i64;
        let mut record = self.record.clone();
        record.errors = errors;
        record.status = if errors > 0 {
            SessionStatus::Errored
        } else {
            SessionStatus::Ok
        };
        record.ended_at = Some(record.started_at + duration);
        record.duration_ms = Some(duration);
        publish(&self.data_dir, record);
    }
}

/// Finish a session that died, from the process that recovered it. Marks it
/// `status` (`Crashed` or `Abnormal`) unless a finished record already exists,
/// which is left alone. Idempotent; a missing live record (release health was
/// off for that run) does nothing.
pub fn finalize_dead(
    data_dir: &Path,
    generation: GenerationId,
    status: SessionStatus,
    last_activity: Option<i64>,
) {
    let live = live_path(data_dir, generation);
    let Some(mut record) = read_record(&live) else {
        // Unreadable or absent: nothing to report, but do not leave junk.
        let _ = std::fs::remove_file(&live);
        let _ = std::fs::remove_file(tmp_path(&live));
        return;
    };
    record.status = status;
    // The last sign of life: the newest capture part, or the live record's own
    // last write (an error count), whichever is later.
    let live_written = std::fs::metadata(&live)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64);
    let end = last_activity
        .into_iter()
        .chain(live_written)
        .fold(record.started_at, i64::max);
    record.ended_at = Some(end);
    record.duration_ms = Some(end - record.started_at);
    publish(data_dir, record);
}

/// Write the finished record unless one exists, then remove the live one.
fn publish(data_dir: &Path, record: SessionRecord) {
    let done = finished_path(data_dir, record.generation);
    // Settled already: the host took it (tombstone) or an intact record exists.
    // An unreadable one (zero-length after a power loss) is rewritten.
    let settled = acked_path(data_dir, record.generation).exists() || read_record(&done).is_some();
    if !settled {
        let _ = write_record(&done, &record);
    }
    // Only drop the live record once the finished one is durable: a failure
    // leaves it for the next recovery, which finds the finished one and stops.
    if settled || read_record(&done).is_some() {
        let _ = std::fs::remove_file(live_path(data_dir, record.generation));
    }
    prune(data_dir, record.generation);
}

/// Drop the oldest finished records beyond [`MAX_FINISHED`].
///
/// `published` is the record that was just written: it is never dropped, however
/// old its id looks (after a backwards clock step the newest record can carry the
/// smallest id, and pruning it at once would lose the session just finished). A
/// record stamped later than now (its id's milliseconds) is neither dropped nor
/// counted toward the cap: without that, records stamped in the future would push
/// out all the real history. They age out when the clock reaches them.
fn prune(data_dir: &Path, published: GenerationId) {
    let now = crate::util::epoch_ms().max(0) as u64;
    let mut gens: Vec<GenerationId> = finished_generations(data_dir)
        .into_iter()
        .filter(|g| g.ms <= now)
        .collect();
    if gens.len() > MAX_FINISHED {
        gens.sort_unstable();
        for g in &gens[..gens.len() - MAX_FINISHED] {
            if *g != published {
                let _ = std::fs::remove_file(finished_path(data_dir, *g));
            }
        }
    }
}

fn finished_generations(data_dir: &Path) -> Vec<GenerationId> {
    let Ok(read) = std::fs::read_dir(dir(data_dir)) else {
        return Vec::new();
    };
    read.flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            GenerationId::parse(name.strip_suffix(".json")?)
        })
        .collect()
}

/// Finished sessions in `data_dir`, oldest first by id (which orders by the
/// start time in ms, so records made under one clock are in order), that have
/// not been [`acknowledge`]d.
pub fn finished(data_dir: &Path) -> Vec<SessionRecord> {
    if data_dir.as_os_str().is_empty() {
        return Vec::new();
    }
    let mut gens = finished_generations(data_dir);
    gens.sort_unstable();
    gens.into_iter()
        .filter_map(|g| read_record(&finished_path(data_dir, g)))
        .collect()
}

/// Forget a finished session once the host (or a future transport) has taken it.
/// Leaves a `<id>.acked` tombstone, so a finalizer that still finds the
/// session's marker (a recovery racing the acknowledgement) cannot write the
/// record again and have it counted twice. [`gc`] drops the tombstone once the
/// marker is gone.
pub fn acknowledge(data_dir: &Path, generation: GenerationId) {
    if data_dir.as_os_str().is_empty() {
        return;
    }
    let _ = std::fs::write(acked_path(data_dir, generation), b"");
    let _ = std::fs::remove_file(finished_path(data_dir, generation));
}

/// Sweep leftovers of generations other than `own` that no longer have a
/// liveness marker (`alive` says whether one does): tombstones, whose job is
/// done, and `.live` records no recovery will ever finish. Called from
/// [`crate::recovery::gc_orphans`].
pub(crate) fn gc(data_dir: &Path, own: Option<GenerationId>, alive: impl Fn(GenerationId) -> bool) {
    let Ok(read) = std::fs::read_dir(dir(data_dir)) else {
        return;
    };
    for entry in read.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some((stem, ext)) = name.split_once('.') else {
            continue;
        };
        let Some(generation) = GenerationId::parse(stem) else {
            continue;
        };
        if Some(generation) == own || alive(generation) {
            continue;
        }
        if matches!(ext, "acked" | "live" | "live.tmp" | "json.tmp") {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Whether any record names `generation`: a live or finished one, a tombstone, or
/// a temp file of either. A new session must not take such an id, or its outcome
/// would be silently taken for the settled one.
pub(crate) fn has_record(data_dir: &Path, generation: GenerationId) -> bool {
    let live = live_path(data_dir, generation);
    let done = finished_path(data_dir, generation);
    [
        tmp_path(&live),
        live,
        tmp_path(&done),
        done,
        acked_path(data_dir, generation),
    ]
    .iter()
    .any(|p| p.exists())
}

/// The last sign of life of a dead generation (epoch ms): the newest modification
/// time of what the session captured and of the scope and context it persisted,
/// which it writes as it runs.
///
/// `crash/` is ignored entirely: everything in it is liveness, recovery
/// bookkeeping or evidence written at the moment of death (or after it), never
/// capture activity, so a post-mortem file added there cannot move the stamp. The
/// walk goes one level deeper than the old layout's did, into `parts/`, whose own
/// modification time is not counted (it changes when a part folder is evicted).
pub(crate) fn last_activity(generation_dir: &Path) -> Option<i64> {
    let mut newest = None::<i64>;
    for entry in std::fs::read_dir(generation_dir).ok()?.flatten() {
        let name = entry.file_name();
        if name == CRASH_DIR {
            continue;
        }
        let t = if name == PARTS_DIR {
            newest_mtime(&entry.path(), 3)
        } else {
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_dir() {
                continue;
            }
            mtime_ms(&meta)
        };
        newest = newest.max(t);
    }
    newest
}

/// The last time the session did capture work that something other than the
/// worker's own clock asked for (epoch ms): [`last_activity`] without the
/// periodic telemetry sampler's file ([`SAMPLER_CHANNEL`]), and counting files
/// only, never the folder timestamps that creating a file moves.
///
/// What judges "the session survived its panic" wants this one. The worker keeps
/// sampling and rotating for as long as the process lives, and on Windows a
/// fast-fail abort takes seconds to finish the process, so a sample written in
/// those seconds says the process was dying, not that the app carried on.
pub(crate) fn last_app_activity(generation_dir: &Path) -> Option<i64> {
    let mut newest = None::<i64>;
    for entry in std::fs::read_dir(generation_dir).ok()?.flatten() {
        let name = entry.file_name();
        if name == CRASH_DIR {
            continue;
        }
        let t = if name == PARTS_DIR {
            newest_app_file_mtime(&entry.path(), 3)
        } else {
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_dir() {
                continue;
            }
            mtime_ms(&meta)
        };
        newest = newest.max(t);
    }
    newest
}

/// The newest modification time of a file under `dir` (to `depth` levels down)
/// that is not the sampler's.
fn newest_app_file_mtime(dir: &Path, depth: u32) -> Option<i64> {
    let sampler = format!("{SAMPLER_CHANNEL}{}", bugsee_evidence::layout::PART_SUFFIX);
    let mut newest = None::<i64>;
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let Ok(meta) = entry.metadata() else { continue };
        let t = if meta.is_dir() {
            if depth == 0 {
                continue;
            }
            newest_app_file_mtime(&entry.path(), depth - 1)
        } else if entry.file_name() == sampler.as_str() {
            continue;
        } else {
            mtime_ms(&meta)
        };
        newest = newest.max(t);
    }
    newest
}

fn mtime_ms(meta: &std::fs::Metadata) -> Option<i64> {
    meta.modified()
        .ok()
        .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
}

/// The newest modification time (epoch ms) under `dir`, to `depth` levels down.
pub(crate) fn newest_mtime(dir: &Path, depth: u32) -> Option<i64> {
    let mut newest = None::<i64>;
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let Ok(meta) = entry.metadata() else { continue };
        // Rotation creates empty part directories whether or not anything was
        // captured; only files are capture activity.
        if meta.is_dir() && depth == 0 {
            continue;
        }
        let mut t = mtime_ms(&meta);
        if meta.is_dir() && depth > 0 {
            t = t.max(newest_mtime(&entry.path(), depth - 1));
        }
        newest = newest.max(t);
    }
    newest
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("bugsee-health-{}", crate::util::random_hex(8)));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn env() -> Environment {
        Environment::detect_with(
            "9.9.9",
            &Default::default(),
            &crate::model::environment::AppIdentity {
                package_id: Some("app".into()),
                version: Some("1.2.3".into()),
                build: Some("45".into()),
                ..Default::default()
            },
        )
    }

    /// A generation started `n` ms after the epoch by pid 1.
    fn g(n: u64) -> GenerationId {
        GenerationId::new(n, 1)
    }

    #[test]
    fn a_clean_session_is_ok_and_carries_the_release() {
        let d = tmp();
        let t = HealthTracker::start(&d, g(1), &env()).unwrap();
        assert!(live_path(&d, g(1)).exists());
        t.finish_clean(0);
        assert!(!live_path(&d, g(1)).exists());
        let all = finished(&d);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].status, SessionStatus::Ok);
        assert_eq!(all[0].errors, 0);
        assert_eq!(all[0].app_version.as_deref(), Some("1.2.3"));
        assert_eq!(all[0].app_build.as_deref(), Some("45"));
        assert!(all[0].duration_ms.unwrap() >= 0);
    }

    #[test]
    fn records_are_named_by_the_id_and_carry_it_as_a_string() {
        let d = tmp();
        let id = GenerationId::new(1_797_512_345_678, 48_213);
        HealthTracker::start(&d, id, &env())
            .unwrap()
            .finish_clean(0);
        assert!(dir(&d).join("1797512345678-48213.json").exists());
        let text = std::fs::read_to_string(dir(&d).join("1797512345678-48213.json")).unwrap();
        assert!(
            text.contains(r#""generation":"1797512345678-48213""#),
            "{text}"
        );
        assert_eq!(finished(&d)[0].generation, id);
        // An id that is not canonical is not a record.
        std::fs::write(dir(&d).join("1-02.json"), &text).unwrap();
        assert_eq!(finished(&d).len(), 1);
    }

    #[test]
    fn handled_errors_make_the_session_errored_not_crashed() {
        let d = tmp();
        let mut t = HealthTracker::start(&d, g(1), &env()).unwrap();
        t.sync_errors(2);
        t.finish_clean(2);
        let r = &finished(&d)[0];
        assert_eq!((r.status, r.errors), (SessionStatus::Errored, 2));
    }

    #[test]
    fn a_dead_session_is_finalized_once_whoever_asks() {
        let d = tmp();
        let _t = HealthTracker::start(&d, g(3), &env()).unwrap();
        finalize_dead(&d, g(3), SessionStatus::Crashed, None);
        // A second finalizer (a retry after a crash between the two steps, with
        // the live record put back) must not flip or duplicate the status.
        let _t2 = HealthTracker::start(&d, g(3), &env());
        finalize_dead(&d, g(3), SessionStatus::Abnormal, None);
        let all = finished(&d);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].status, SessionStatus::Crashed);
        assert!(!live_path(&d, g(3)).exists());
    }

    #[test]
    fn finalizing_a_session_that_was_not_tracked_does_nothing() {
        let d = tmp();
        finalize_dead(&d, g(5), SessionStatus::Crashed, None);
        assert!(finished(&d).is_empty());
    }

    #[test]
    fn acknowledged_and_old_records_are_dropped() {
        let d = tmp();
        for n in 1..=(MAX_FINISHED as u64 + 3) {
            HealthTracker::start(&d, g(n), &env())
                .unwrap()
                .finish_clean(0);
        }
        let all = finished(&d);
        assert_eq!(all.len(), MAX_FINISHED);
        assert_eq!(all[0].generation, g(4));
        acknowledge(&d, g(4));
        assert_eq!(finished(&d).len(), MAX_FINISHED - 1);
    }

    #[test]
    fn prune_keeps_the_record_just_published_and_ignores_future_stamps() {
        let d = tmp();
        std::fs::create_dir_all(dir(&d)).unwrap();
        let now = crate::util::epoch_ms() as u64;
        // 256 records stamped in the future (a clock that ran ahead and was set
        // back): they do not count toward the cap, and are not dropped.
        for n in 0..MAX_FINISHED as u64 {
            let id = GenerationId::new(now + 10_000_000 + n, 9);
            write_record(&finished_path(&d, id), &sample(id)).unwrap();
        }
        // The 256 newest real ones, and 5 older.
        for n in 0..(MAX_FINISHED as u64 + 5) {
            let id = g(1_000 + n);
            write_record(&finished_path(&d, id), &sample(id)).unwrap();
        }
        // The record just published is the oldest of all (the clock stepped back).
        let published = g(1);
        write_record(&finished_path(&d, published), &sample(published)).unwrap();
        prune(&d, published);
        let kept = finished_generations(&d);
        let real: Vec<_> = kept.iter().filter(|id| id.ms <= now).collect();
        let future = kept.iter().filter(|id| id.ms > now).count();
        assert_eq!(
            future, MAX_FINISHED,
            "future-stamped records are not pruned"
        );
        assert!(
            kept.contains(&published),
            "the just-published record survives"
        );
        assert_eq!(real.len(), MAX_FINISHED + 1, "the 256 newest real, plus it");
        assert!(!kept.contains(&g(1_000)), "an old real one went");
        assert!(kept.contains(&g(1_000 + MAX_FINISHED as u64 + 4)));
    }

    fn sample(id: GenerationId) -> SessionRecord {
        SessionRecord {
            version: 2,
            session_id: "s".into(),
            generation: id,
            started_at: 1,
            ended_at: Some(2),
            status: SessionStatus::Ok,
            errors: 0,
            duration_ms: Some(1),
            package_id: None,
            app_version: None,
            app_build: None,
            platform: "p".into(),
            sdk_version: "v".into(),
        }
    }

    #[test]
    fn an_acknowledged_session_is_not_counted_again_by_a_late_finalizer() {
        let d = tmp();
        let t = HealthTracker::start(&d, g(2), &env()).unwrap();
        t.finish_clean(0);
        acknowledge(&d, g(2));
        assert!(finished(&d).is_empty());
        // The marker survived (a recovery racing the acknowledgement): the
        // finalizer finds the tombstone and writes nothing.
        let _again = HealthTracker::start(&d, g(2), &env());
        finalize_dead(&d, g(2), SessionStatus::Crashed, None);
        assert!(finished(&d).is_empty());
        assert!(!live_path(&d, g(2)).exists());
        // Once the marker is gone the tombstone is swept.
        gc(&d, Some(g(10)), |_| false);
        assert!(!acked_path(&d, g(2)).exists());
    }

    #[test]
    fn gc_keeps_what_a_live_marker_or_our_own_generation_still_needs() {
        let d = tmp();
        HealthTracker::start(&d, g(1), &env()).unwrap();
        HealthTracker::start(&d, g(2), &env()).unwrap();
        HealthTracker::start(&d, g(3), &env()).unwrap();
        // 1: marker present (a peer); 2: no marker (junk); 3: our own.
        gc(&d, Some(g(3)), |id| id == g(1));
        assert!(live_path(&d, g(1)).exists());
        assert!(!live_path(&d, g(2)).exists());
        assert!(live_path(&d, g(3)).exists());
        // A later id is no longer shielded by its order: only our own id is.
        HealthTracker::start(&d, g(9), &env()).unwrap();
        gc(&d, Some(g(3)), |_| false);
        assert!(!live_path(&d, g(9)).exists());
    }

    #[test]
    fn a_zero_length_finished_record_is_rewritten() {
        let d = tmp();
        std::fs::create_dir_all(dir(&d)).unwrap();
        std::fs::write(finished_path(&d, g(4)), b"").unwrap();
        HealthTracker::start(&d, g(4), &env())
            .unwrap()
            .finish_clean(0);
        assert_eq!(finished(&d).len(), 1);
    }

    #[test]
    fn any_record_form_names_an_id_that_a_new_session_must_not_take() {
        let d = tmp();
        std::fs::create_dir_all(dir(&d)).unwrap();
        assert!(!has_record(&d, g(7)));
        for name in [
            "7-1.live",
            "7-1.json",
            "7-1.acked",
            "7-1.live.tmp",
            "7-1.json.tmp",
        ] {
            std::fs::write(dir(&d).join(name), b"").unwrap();
            assert!(has_record(&d, g(7)), "{name}");
            std::fs::remove_file(dir(&d).join(name)).unwrap();
        }
        assert!(!has_record(&d, g(8)));
        assert_ne!(
            tmp_path(&live_path(&d, g(7))),
            tmp_path(&finished_path(&d, g(7)))
        );
    }

    #[test]
    fn the_app_activity_stamp_ignores_the_telemetry_sample_and_folder_times() {
        use std::time::Duration;
        let d = tmp();
        let gen = d.join("gen");
        let part = gen.join(crate::layout::PARTS_DIR).join("00000000000001");
        std::fs::create_dir_all(&part).unwrap();
        let log = part.join("log.bgsfile");
        std::fs::write(&log, b"x").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&log)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(50))
            .unwrap();
        // A fresh sample and a fresh (otherwise empty) part: the worker's clock.
        let next = gen.join(crate::layout::PARTS_DIR).join("00000000000002");
        std::fs::create_dir_all(&next).unwrap();
        std::fs::write(next.join("traces.system.bgsfile"), b"x").unwrap();
        let now = crate::util::epoch_ms();
        let got = last_app_activity(&gen).unwrap();
        assert!((now - got - 50_000).abs() < 5_000, "the log file, 50 s ago");
        // Other channels, including user traces, are the app's.
        std::fs::write(next.join("traces.user.bgsfile"), b"x").unwrap();
        assert!(now - last_app_activity(&gen).unwrap() < 5_000);
        // Nothing but a sample is no app activity at all.
        let only = d.join("only");
        let p = only.join(crate::layout::PARTS_DIR).join("00000000000001");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("traces.system.bgsfile"), b"x").unwrap();
        assert_eq!(last_app_activity(&only), None);
        assert!(last_activity(&only).is_some());
    }

    #[test]
    fn the_last_activity_stamp_ignores_crash_and_the_parts_directory_itself() {
        use std::time::Duration;
        let d = tmp();
        let gen = d.join("gen");
        std::fs::create_dir_all(gen.join(crate::layout::PARTS_DIR)).unwrap();
        std::fs::create_dir_all(gen.join(crate::layout::CRASH_DIR)).unwrap();
        std::fs::write(gen.join(crate::layout::SCOPE_NAME), b"{}").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(gen.join(crate::layout::SCOPE_NAME))
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(50))
            .unwrap();
        // Fresh files in crash/ (evidence, a monitor's progress, an exit record)
        // never count, whatever their names; nor does the freshly made `parts/`
        // directory's own modification time.
        for name in [
            "crash_info.bgsfile",
            "monitor_progress.bgsmeta",
            "crash_exit.bgsfile",
        ] {
            std::fs::write(gen.join(crate::layout::CRASH_DIR).join(name), b"x").unwrap();
        }
        let got = last_activity(&gen).unwrap();
        let now = crate::util::epoch_ms();
        assert!(
            (now - got - 50_000).abs() < 5_000,
            "the scope file, 50 s ago"
        );
        // A part file and its folder count, as capture activity.
        let part = gen.join(crate::layout::PARTS_DIR).join("00000000000001");
        std::fs::create_dir_all(&part).unwrap();
        std::fs::write(part.join("log.bgsfile"), b"x").unwrap();
        assert!(now - last_activity(&gen).unwrap() < 5_000);
        // A generation with nothing but crash/ has no stamp.
        let empty = d.join("empty");
        std::fs::create_dir_all(empty.join(crate::layout::CRASH_DIR)).unwrap();
        std::fs::write(
            empty
                .join(crate::layout::CRASH_DIR)
                .join("crash_exit.bgsfile"),
            b"x",
        )
        .unwrap();
        assert_eq!(last_activity(&empty), None);
    }
}
