//
//  queue.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The durable outbound queue. Assembled report bundles are persisted here so
//! delivery survives network failures and process restarts: each entry is the
//! bundle ZIP plus a `.req` sidecar (the `request.json` body), a `.meta`
//! sidecar (the retry counter) and, once identical recovered crashes have been
//! collapsed into it, a `.repeats` sidecar (one byte per collapsed copy). The uploader drains this directory
//! with retry caps; a fresh launch resumes it (DESIGN.md §10). Once the server has an issue for
//! the report there are an `.endpoint` and an `.issue` sidecar ([`IssueLink`]), and while somebody else
//! uploads the bundle an `.uploading` one ([`crate::uploads`]).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::reporting::AssembledReport;
use crate::transport::IssueLink;

/// Sub-directory holding queued bundles.
const QUEUE_DIR: &str = "queue";

/// A queued report on disk.
pub struct QueuedReport {
    /// Path to the `*.bundle.zip`.
    pub bundle: PathBuf,
}

impl QueuedReport {
    fn req_path(&self) -> PathBuf {
        sibling(&self.bundle, "req")
    }
    fn meta_path(&self) -> PathBuf {
        sibling(&self.bundle, "meta")
    }
    fn endpoint_path(&self) -> PathBuf {
        sibling(&self.bundle, "endpoint")
    }
    fn issue_path(&self) -> PathBuf {
        sibling(&self.bundle, "issue")
    }
    fn uploading_path(&self) -> PathBuf {
        sibling(&self.bundle, "uploading")
    }
    fn lock_path(&self) -> PathBuf {
        sibling(&self.bundle, "lock")
    }
    fn repeats_path(&self) -> PathBuf {
        sibling(&self.bundle, "repeats")
    }
}

/// Most repeats a queued report counts; beyond it the count saturates.
const MAX_REPEATS: u64 = 65_535;

/// How many identical recovered crashes were collapsed into this queued report
/// (0 if none). The total occurrences are `1 + repeats`. Kept in a local sidecar
/// only; it is not part of the uploaded request.
pub fn repeats(report: &QueuedReport) -> u64 {
    std::fs::metadata(report.repeats_path()).map_or(0, |m| m.len().min(MAX_REPEATS))
}

/// Record one more collapsed repeat against a queued report. One byte is appended
/// per repeat (`O_APPEND`), so concurrent processes sharing the data directory
/// cannot lose each other's increments the way a read-modify-write would.
///
/// Returns whether the repeat was recorded against a report that is still queued.
/// `false` means the caller must not treat its crash as collapsed: either the
/// report is gone, or the sidecar could not be written (a scanner or peer briefly
/// holding a newly created file on Windows, a full or read-only disk), in which
/// case the crash keeps its evidence rather than vanish uncounted. The open is
/// retried up to `attempts` times first, since such holds are transient. The count is
/// approximate: a session recovered again after a crash between the append and
/// the discard of its evidence is counted twice (bounded by the recovery attempt
/// cap).
fn note_repeat(report: &QueuedReport, attempts: u32) -> bool {
    use std::io::Write;
    let path = report.repeats_path();
    if std::fs::metadata(&path).is_ok_and(|m| m.len() >= MAX_REPEATS) {
        return report.bundle.exists();
    }
    let mut recorded = false;
    for attempt in 0..attempts {
        if attempt > 0 {
            std::thread::sleep(REPEAT_WRITE_RETRY_DELAY);
        }
        let written = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&path)
            .and_then(|mut f| f.write_all(b"."));
        if written.is_ok() {
            recorded = true;
            break;
        }
    }
    // The report can have been delivered or retired since it was listed; then the
    // append has recreated a sidecar for nothing, and it is no copy to collapse
    // into. Say so, so the caller keeps its own evidence.
    if report.bundle.exists() {
        recorded
    } else {
        let _ = std::fs::remove_file(&path);
        false
    }
}

/// Opens of the `.repeats` sidecar [`note_repeat`] makes before giving up on the
/// first matching copy; later copies get one, since sidecars fail per file.
const REPEAT_WRITE_ATTEMPTS: u32 = 3;
/// Pause between those opens.
const REPEAT_WRITE_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(20);

/// Claim a queued report for delivery, so that of several processes draining one
/// shared queue exactly one uploads it. Released when the guard drops.
pub fn try_claim(report: &QueuedReport) -> Option<crate::claim::Claim> {
    crate::claim::try_claim(&report.lock_path())
}

/// [`try_claim`] that still lets delivery proceed when the queue directory cannot
/// accept a claim file (full or read-only); see [`crate::claim::try_claim_lenient`].
pub fn try_claim_lenient(report: &QueuedReport) -> Option<Option<crate::claim::Claim>> {
    crate::claim::try_claim_lenient(&report.lock_path())
}

fn sibling(bundle: &Path, ext: &str) -> PathBuf {
    let mut s = bundle.as_os_str().to_os_string();
    s.push(".");
    s.push(ext);
    PathBuf::from(s)
}

/// The queue directory under `data_dir`.
pub fn queue_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(QUEUE_DIR)
}

/// Persist an assembled report to the queue.
///
/// The bundle is written to a temp file and atomically `rename`d into place as
/// the final step, so a concurrent reader (the uploader) or a crash mid-write
/// never observes a partially-written `.bundle.zip`.
pub fn enqueue(data_dir: &Path, report: &AssembledReport) -> std::io::Result<()> {
    let dir = queue_dir(data_dir);
    std::fs::create_dir_all(&dir)?;
    let bundle = dir.join(&report.bundle_name);
    std::fs::write(sibling(&bundle, "req"), &report.request_json)?;
    // meta: "<retry> <next_attempt_epoch_ms>".
    std::fs::write(sibling(&bundle, "meta"), "0 0")?;
    // Write to a temp path, then atomically rename into place last.
    let tmp = sibling(&bundle, "tmp");
    std::fs::write(&tmp, &report.zip)?;
    std::fs::rename(&tmp, &bundle)?;
    Ok(())
}

/// List queued bundles (entries missing their sidecars are skipped).
pub fn list_pending(data_dir: &Path) -> Vec<QueuedReport> {
    let mut out = Vec::new();
    let read = match std::fs::read_dir(queue_dir(data_dir)) {
        Ok(r) => r,
        Err(_) => return out,
    };
    for entry in read.flatten() {
        let path = entry.path();
        if path.to_string_lossy().ends_with(".bundle.zip") {
            let qr = QueuedReport { bundle: path };
            if qr.req_path().exists() {
                out.push(qr);
            }
        }
    }
    out
}

/// Most reports the launch-path recovery will leave queued before it stops adding
/// recovered crashes (see [`admit_recovered`]).
pub const MAX_QUEUED_REPORTS: usize = 64;
/// Most queued entries [`admit_recovered`] reads while looking for a duplicate.
const MAX_SCANNED_REPORTS: usize = 4 * MAX_QUEUED_REPORTS;
/// Most queued bundle bytes before the same.
pub const MAX_QUEUED_BYTES: u64 = 64 << 20;

/// Whether the launch-path recovery should queue a recovered crash.
#[derive(Debug, PartialEq, Eq)]
pub enum Admission {
    Admit,
    /// A queued report already carries exactly this signature set. The repeat has
    /// been counted against it (see [`repeats`]); the caller drops its own copy. A
    /// repeat that could not be counted is not reported as this: it is `Admit` (`Full` at the cap).
    Duplicate,
    /// The queue is at its entry or byte cap.
    Full,
}

/// Decide whether a recovered crash with `signatures` may be queued.
///
/// A host in a crash loop re-reports the same crash on every start, and the loop
/// is faster than the uploader, so neither the server's duplicate verdict nor the
/// local blacklist is ever reached. Instead the first copy stays queued and
/// later copies with the identical, non-empty signature set are dropped and
/// counted against it ([`repeats`]); once it has been delivered a recurrence is
/// queued again. A repeat is recognised even when the queue is full, so it is
/// counted rather than deferred. The queue is also capped (entries and bytes):
/// beyond it the caller keeps the crash's evidence for the background pass rather
/// than queue more on the launch path. Reports without signatures are never
/// treated as duplicates. At most 256 queued entries are read while looking for a duplicate (a repeat
/// of a report beyond that is queued by the background pass, uncounted).
pub fn admit_recovered(data_dir: &Path, signatures: &[String]) -> Admission {
    let wanted: BTreeSet<&String> = signatures.iter().collect();
    let mut count = 0usize;
    // Sidecars fail per file, so every matching copy is tried; but the retry pause is
    // paid on the first only, not once per copy.
    let mut attempts = REPEAT_WRITE_ATTEMPTS;
    let mut bytes = 0u64;
    let mut full = false;
    for report in list_pending(data_dir) {
        count += 1;
        bytes += std::fs::metadata(&report.bundle).map_or(0, |m| m.len());
        full |= count >= MAX_QUEUED_REPORTS || bytes >= MAX_QUEUED_BYTES;
        if count > MAX_SCANNED_REPORTS {
            break;
        }
        if wanted.is_empty() {
            if full {
                break;
            }
            continue;
        }
        let queued: BTreeSet<String> = std::fs::read(report.req_path())
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|v| {
                v.get("signatures").and_then(|s| s.as_array()).map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
            })
            .unwrap_or_default();
        if queued.len() == wanted.len() && wanted.iter().all(|s| queued.contains(*s)) {
            if note_repeat(&report, attempts) {
                return Admission::Duplicate;
            }
            attempts = 1;
            // Gone since it was listed, or its count could not be recorded: not a
            // copy to collapse into, so the caller keeps its own evidence.
            continue;
        }
    }
    if full {
        Admission::Full
    } else {
        Admission::Admit
    }
}

/// Load a queued report's request body, retry count, and the earliest next-attempt
/// time (epoch ms). Fails if the bundle cannot be read: there is nothing to make an
/// issue for then.
pub fn load(report: &QueuedReport) -> std::io::Result<(Vec<u8>, u32, i64)> {
    std::fs::File::open(&report.bundle)?;
    let request = std::fs::read(report.req_path())?;
    let (retry, next_attempt_ms) = read_meta(report);
    Ok((request, retry, next_attempt_ms))
}

fn read_meta(report: &QueuedReport) -> (u32, i64) {
    let text = std::fs::read_to_string(report.meta_path()).unwrap_or_default();
    let mut parts = text.split_whitespace();
    let retry = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let next = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (retry, next)
}

/// How many attempts have failed so far.
pub fn retry_count(report: &QueuedReport) -> u32 {
    read_meta(report).0
}

/// Record a report's retry count and next-attempt time.
pub fn set_meta(report: &QueuedReport, retry: u32, next_attempt_ms: i64) {
    let _ = std::fs::write(report.meta_path(), format!("{retry} {next_attempt_ms}"));
}

/// The earliest next-attempt time for a queued report (epoch ms), reading only
/// the small meta sidecar.
pub fn next_attempt(report: &QueuedReport) -> i64 {
    read_meta(report).1
}

/// What earlier attempts have learned about the report's issue. A retry resumes at the
/// PUT (step 3) instead of re-POSTing `create_issue` (which would mint a duplicate
/// issue, or be refused as a duplicate and dropped without ever uploading it).
pub fn link(report: &QueuedReport) -> IssueLink {
    let read = |path| std::fs::read_to_string(path).unwrap_or_default();
    let text = |s: &str| Some(s.trim().to_string()).filter(|s| !s.is_empty());
    let ids = read(report.issue_path());
    let mut ids = ids.split('\n');
    IssueLink {
        endpoint: text(&read(report.endpoint_path())),
        issue_id: ids.next().and_then(text),
        recording_id: ids.next().and_then(text),
        doubtful: ids.next().is_some(),
    }
}

/// Replace the sidecar at `path` in one step, so that neither a crash nor a full disk
/// loses what it had, with a file that only the owner can read.
fn replace_private(report: &QueuedReport, path: &Path, text: &str) -> std::io::Result<()> {
    // Its own name for each process: claims do not exclude others on every file system.
    let tmp = sibling(&report.bundle, &format!("{}.tmp", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options
        .open(&tmp)
        .and_then(|mut file| std::io::Write::write_all(&mut file, text.as_bytes()))
        .and_then(|()| std::fs::rename(&tmp, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// Keep `link` for the next attempt. `.endpoint` is the bare URL, or absent, as SDK
/// versions without `.issue` expect it; `.issue` has the two ids, a line each, and a third
/// line if the URL is doubtful. Whoever has the URL can use it, so only the owner may read it.
pub fn set_link(report: &QueuedReport, link: &IssueLink) {
    let line = |s: &Option<String>| s.clone().unwrap_or_default();
    let mut ids = [&link.issue_id, &link.recording_id].map(line).join("\n");
    if link.doubtful {
        ids.push_str("\ndoubtful");
    }
    let keep = |path: PathBuf, text: &str| {
        let _ = match text.trim() {
            "" => std::fs::remove_file(path),
            _ => replace_private(report, &path, text),
        };
    };
    keep(report.issue_path(), &ids);
    keep(report.endpoint_path(), &line(&link.endpoint));
}

/// Whether somebody else was given the bundle to upload and has not said how it went.
pub fn is_uploading(report: &QueuedReport) -> bool {
    report.uploading_path().exists()
}

/// Mark the report before its bundle is given away (`started`: once it is, and goes on
/// without this process). `new_link` says that the URL was made for this upload.
pub fn set_uploading(report: &QueuedReport, new_link: bool, started: bool) {
    let link = if new_link { "new" } else { "kept" };
    let state = if started { " started" } else { "" };
    let _ = std::fs::write(report.uploading_path(), format!("{link}{state}"));
}

fn uploading_mark(report: &QueuedReport) -> String {
    std::fs::read_to_string(report.uploading_path()).unwrap_or_default()
}

/// Whether the upload goes on without the process that began it.
pub fn is_upload_started(report: &QueuedReport) -> bool {
    uploading_mark(report).ends_with("started")
}

/// Whether the upload that the mark is about has a URL that was made for it.
pub(crate) fn uploads_to_new_link(report: &QueuedReport) -> bool {
    uploading_mark(report).starts_with("new")
}

pub fn clear_uploading(report: &QueuedReport) {
    let _ = std::fs::remove_file(report.uploading_path());
}

/// Delete a queued report (bundle + all sidecars).
pub fn remove(report: &QueuedReport) {
    let _ = std::fs::remove_file(&report.bundle);
    let _ = std::fs::remove_file(report.req_path());
    let _ = std::fs::remove_file(report.meta_path());
    let _ = std::fs::remove_file(report.endpoint_path());
    let _ = std::fs::remove_file(report.issue_path());
    let _ = std::fs::remove_file(report.repeats_path());
    clear_uploading(report);
    // The delivering claimant's own lock file (removing a held lock file is fine:
    // the item is gone, so no one will look for it).
    let _ = std::fs::remove_file(report.lock_path());
}

/// The bundle file's base name, which is unique.
pub fn bundle_name(report: &QueuedReport) -> String {
    report
        .bundle
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The crash dedup signatures a report carries, from its `request.json`.
pub fn signatures_of(request_json: &[u8]) -> Vec<String> {
    serde_json::from_slice::<serde_json::Value>(request_json)
        .ok()
        .and_then(|v| {
            v.get("signatures").and_then(|s| s.as_array()).map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
        })
        .unwrap_or_default()
}

fn blacklist_path(data_dir: &Path) -> PathBuf {
    queue_dir(data_dir).join(".blacklist")
}

static BLACKLIST_READS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How many times the on-disk blacklist has been read since process start.
/// Exists so tests can prove a rate-limited storm performs no disk reads.
#[doc(hidden)]
pub fn blacklist_read_count() -> usize {
    BLACKLIST_READS.load(std::sync::atomic::Ordering::Relaxed)
}

/// The locally blacklisted signatures in `data_dir` (empty if none or unreadable).
pub fn blacklisted_signatures(data_dir: &Path) -> BTreeSet<String> {
    load_blacklist(data_dir)
}

fn load_blacklist(data_dir: &Path) -> BTreeSet<String> {
    BLACKLIST_READS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::fs::read_to_string(blacklist_path(data_dir))
        .map(|s| {
            s.lines()
                .filter(|l| !l.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

/// Persist crash signatures the server told us to stop sending (the too-many-similar verdict).
///
/// Appends only the not-yet-present signatures, each on its own line, under
/// `O_APPEND`. Appending (rather than read-modify-rewrite of the whole set) is
/// safe under concurrent writers sharing the data dir: each small append is
/// atomic, so no process can lose another's addition — which a rewrite would,
/// silently un-blacklisting a signature and resurrecting a suppressed crash loop.
/// Reads dedup, so a duplicate line from a rare append race is harmless.
pub fn blacklist_add(data_dir: &Path, sigs: &[String]) {
    if sigs.is_empty() {
        return;
    }
    let existing = load_blacklist(data_dir);
    let fresh: Vec<&String> = sigs.iter().filter(|s| !existing.contains(*s)).collect();
    if fresh.is_empty() {
        return;
    }
    let _ = std::fs::create_dir_all(queue_dir(data_dir));
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(blacklist_path(data_dir))
    {
        use std::io::Write;
        for s in fresh {
            let _ = writeln!(f, "{s}");
        }
    }
}

/// Reap orphaned queue sidecars: a `.req`/`.meta`/`.repeats`/`.tmp` file with no matching
/// `.bundle.zip`, left by a process killed mid-`enqueue`/`remove` (neither is
/// crash-atomic across its multiple files). Without this they accumulate
/// unbounded. Call once at startup on the worker thread, before any enqueue, so
/// it never races this process's own queue writes.
///
/// A peer sharing the directory may be mid-`enqueue` right now (sidecars written,
/// bundle not yet renamed into place), and its in-flight files look exactly like
/// orphans. Reaping them would strand the bundle without its `.req`, losing the
/// report, so only files untouched for [`ORPHAN_GRACE`] are reaped.
pub fn gc_orphans(data_dir: &Path) {
    let dir = queue_dir(data_dir);
    let read = match std::fs::read_dir(&dir) {
        Ok(r) => r,
        Err(_) => return,
    };
    for entry in read.flatten() {
        let path = entry.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        // Sidecar name is `<bundle>.<req|meta|endpoint|lock|repeats|tmp>`; stripping the suffix yields
        // the bundle file name it belongs to.
        let bundle_name = name
            .strip_suffix(".req")
            .or_else(|| name.strip_suffix(".meta"))
            .or_else(|| name.strip_suffix(".endpoint"))
            .or_else(|| name.strip_suffix(".repeats"))
            .or_else(|| name.strip_suffix(".issue"))
            .or_else(|| name.strip_suffix(".uploading"))
            .or_else(|| name.strip_suffix(".lock"))
            // Leftovers of an earlier claim scheme.
            .or_else(|| name.strip_suffix(".claim"))
            .or_else(|| name.strip_suffix(".claim.takeover"))
            .or_else(|| name.strip_suffix(".tmp"));
        if let Some(bundle_name) = bundle_name {
            if !dir.join(bundle_name).exists() && untouched_for(&path, ORPHAN_GRACE) {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

/// How long an orphan-looking queue file must sit untouched before it is reaped
/// (see [`gc_orphans`]); far longer than any `enqueue` takes.
const ORPHAN_GRACE: std::time::Duration = std::time::Duration::from_secs(60);

/// Whether `path` was last modified at least `grace` ago. Unknown or future-dated
/// times count as recent: the conservative answer never disturbs a live peer.
pub(crate) fn untouched_for(path: &Path, grace: std::time::Duration) -> bool {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age >= grace)
}

/// Whether any of `sigs` is locally blacklisted (report should be suppressed).
pub fn any_blacklisted(data_dir: &Path, sigs: &[String]) -> bool {
    if sigs.is_empty() {
        return false;
    }
    let set = load_blacklist(data_dir);
    sigs.iter().any(|s| set.contains(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn queue_report(data: &Path, sigs: &[&str]) {
        let list: Vec<String> = sigs.iter().map(|s| format!("\"{s}\"")).collect();
        enqueue(
            data,
            &AssembledReport {
                bundle_name: format!("{}.bundle.zip", crate::util::random_hex(10)),
                zip: b"z".to_vec(),
                request_json: format!("{{\"signatures\":[{}]}}", list.join(",")).into_bytes(),
            },
        )
        .unwrap();
    }

    #[test]
    fn recovered_crashes_are_deduplicated_against_the_queue_and_capped() {
        let data = std::env::temp_dir().join(format!("bugsee-qadm-{}", crate::util::random_hex(8)));
        let sig = |s: &str| vec![s.to_string()];
        assert_eq!(admit_recovered(&data, &sig("a")), Admission::Admit);
        queue_report(&data, &["a"]);
        assert_eq!(admit_recovered(&data, &sig("a")), Admission::Duplicate);
        assert_eq!(admit_recovered(&data, &sig("b")), Admission::Admit);
        // A different signature SET is not a duplicate; neither is no signature.
        assert_eq!(
            admit_recovered(&data, &["a".to_string(), "b".to_string()]),
            Admission::Admit
        );
        assert_eq!(admit_recovered(&data, &[]), Admission::Admit);
        for i in 1..MAX_QUEUED_REPORTS {
            queue_report(&data, &[&format!("s{i}")]);
        }
        assert_eq!(admit_recovered(&data, &sig("new")), Admission::Full);
        // A repeat of a queued crash is still collapsed (and counted) when full.
        let before = list_pending(&data).iter().map(repeats).sum::<u64>();
        assert_eq!(admit_recovered(&data, &sig("s5")), Admission::Duplicate);
        assert_eq!(
            list_pending(&data).iter().map(repeats).sum::<u64>(),
            before + 1
        );
        let _ = std::fs::remove_dir_all(&data);
    }

    #[test]
    fn collapsed_repeats_are_counted_on_the_kept_report_and_cleaned_with_it() {
        let data = std::env::temp_dir().join(format!("bugsee-qrep-{}", crate::util::random_hex(8)));
        let sig = vec!["a".to_string()];
        queue_report(&data, &["a"]);
        let kept = list_pending(&data).pop().unwrap();
        assert_eq!(repeats(&kept), 0);
        for _ in 0..3 {
            assert_eq!(admit_recovered(&data, &sig), Admission::Duplicate);
        }
        assert_eq!(repeats(&kept), 3);
        // A different crash is not counted against it.
        assert_eq!(admit_recovered(&data, &["b".to_string()]), Admission::Admit);
        assert_eq!(repeats(&kept), 3);
        let sidecar = kept.repeats_path();
        remove(&kept);
        assert!(!sidecar.exists());
        let _ = std::fs::remove_dir_all(&data);
    }

    #[test]
    fn a_repeat_against_a_vanished_report_leaves_no_sidecar_and_is_not_collapsed() {
        let data =
            std::env::temp_dir().join(format!("bugsee-qgone-{}", crate::util::random_hex(8)));
        std::fs::create_dir_all(queue_dir(&data)).unwrap();
        let gone = QueuedReport {
            bundle: queue_dir(&data).join("x.bundle.zip"),
        };
        assert!(!note_repeat(&gone, 1));
        assert!(!gone.repeats_path().exists());
        let _ = std::fs::remove_dir_all(&data);
    }

    #[test]
    fn a_repeat_that_cannot_be_counted_is_not_collapsed() {
        let data =
            std::env::temp_dir().join(format!("bugsee-qnocount-{}", crate::util::random_hex(8)));
        let sig = vec!["a".to_string()];
        queue_report(&data, &["a"]);
        let kept = list_pending(&data).pop().unwrap();
        // A directory where the sidecar belongs: it can never be opened for append.
        std::fs::create_dir(kept.repeats_path()).unwrap();
        assert!(!note_repeat(&kept, 1));
        // The crash keeps its evidence (queued again) instead of being dropped uncounted.
        assert_eq!(admit_recovered(&data, &sig), Admission::Admit);
        let _ = std::fs::remove_dir_all(&data);
    }

    #[test]
    fn a_later_copy_with_a_writable_sidecar_still_takes_the_count() {
        let data =
            std::env::temp_dir().join(format!("bugsee-qlater-{}", crate::util::random_hex(8)));
        let sig = vec!["a".to_string()];
        queue_report(&data, &["a"]);
        queue_report(&data, &["a"]);
        let copies = list_pending(&data);
        assert_eq!(copies.len(), 2);
        // Whichever the scan reaches first, one copy's sidecar is unusable and the
        // other's is not: the repeat is counted against the usable one.
        std::fs::create_dir(copies[0].repeats_path()).unwrap();
        assert_eq!(admit_recovered(&data, &sig), Admission::Duplicate);
        assert_eq!(repeats(&copies[1]), 1);
        let _ = std::fs::remove_dir_all(&data);
    }

    #[test]
    fn gc_spares_a_peers_in_flight_enqueue_and_reaps_old_orphans() {
        let data = std::env::temp_dir().join(format!("bugsee-qgc-{}", crate::util::random_hex(8)));
        let dir = queue_dir(&data);
        std::fs::create_dir_all(&dir).unwrap();
        // A peer mid-enqueue: sidecars written, bundle not yet renamed into place.
        let fresh = dir.join("a.bundle.zip.req");
        std::fs::write(&fresh, "{}").unwrap();
        let old = dir.join("b.bundle.zip.req");
        std::fs::write(&old, "{}").unwrap();
        let f = std::fs::OpenOptions::new().write(true).open(&old).unwrap();
        f.set_modified(std::time::SystemTime::now() - ORPHAN_GRACE * 2)
            .unwrap();
        drop(f);

        gc_orphans(&data);

        assert!(fresh.exists(), "an in-flight enqueue must not be reaped");
        assert!(!old.exists(), "an old orphan must be reaped");
        let _ = std::fs::remove_dir_all(&data);
    }
}
