//
//  hostscope.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The user identifier and attributes of a host that uses the C interface: kept
//! in every lifecycle state, and from one run to the next.
//!
//! The Rust facade's own [`Bugsee::set_email`](crate::Bugsee::set_email) and
//! [`Bugsee::set_attribute`](crate::Bugsee::set_attribute) do not come here: they
//! act on the running session only. Nothing here happens until
//! [`enable`] has been called, which only the C interface does.
//!
//! There are two things to keep apart:
//!
//! - the **record**: what this process's host set, removed or cleared. It lives as
//!   long as the process, a stop does not touch it, and every start that arms a
//!   store applies it again;
//! - what earlier runs **saved** in the data directory now in use, which is read
//!   when a store is armed and forgotten when it is disarmed.
//!
//! What reports carry is the two together, the host's values over the saved ones.
//! That is also what is written back to the data directory, oldest first.
//!
//! The one lock here is a leaf of the fork protocol, never held across a file
//! write: files are written to a temporary name outside it and renamed under it,
//! and only when nothing newer has been renamed meanwhile.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use bugsee_core::fork::ForkMutex;
use bugsee_core::model::scope::{Scope, SCOPE_FILE};
use bugsee_core::RecorderHandle;
use serde_json::{json, Map, Value};

/// The largest attribute value, in bytes.
pub const MAX_VALUE: usize = 1024;
/// The most bytes the keys and values of all attributes may take together.
pub const MAX_TOTAL: usize = 25 * 1024;
/// How many removals are remembered for a later start. A host that sets and
/// removes ever new keys would otherwise grow the record without end.
const MAX_REMOVALS: usize = 1024;
/// A saved file larger than this is not one this module wrote.
const MAX_FILE: u64 = 16 << 20;
/// A temporary file this old was left by a process that died while writing it.
const STALE_TEMPORARY: std::time::Duration = std::time::Duration::from_secs(60);

/// The bytes a value counts as: those of a string, or of the compact JSON of
/// anything else.
pub fn stored_len(value: &Value) -> usize {
    match value {
        Value::String(s) => s.len(),
        other => other.to_string().len(),
    }
}

/// A set would take a value, or all attributes together, over the limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverLimit;

/// A store that is armed: where what the host sets is written at once.
struct Armed {
    /// The data directory; `None` in memory mode.
    dir: Option<PathBuf>,
    /// The scope file of an early start's session, which no recorder writes.
    early_scope: Option<PathBuf>,
    saved_user: Option<String>,
    /// Saved by earlier runs and not replaced or removed since, oldest first.
    saved: Vec<(String, Value)>,
}

struct Record {
    /// `None` while the host has neither set nor cleared the identifier.
    user: Option<Option<String>>,
    /// What the host set, oldest first; `None` is a removal.
    attributes: Vec<(String, Option<Value>)>,
    /// A clear of all attributes was made: saved ones are not taken up again.
    cleared: bool,
    armed: Option<Armed>,
    /// The number of the latest change.
    version: u64,
    /// The number of the change the saved file holds, and the early scope file.
    saved_version: u64,
    early_version: u64,
}

impl Record {
    const fn new() -> Record {
        Record {
            user: None,
            attributes: Vec::new(),
            cleared: false,
            armed: None,
            version: 0,
            saved_version: 0,
            early_version: 0,
        }
    }

    fn user(&self) -> Option<&str> {
        match &self.user {
            Some(user) => user.as_deref(),
            None => self.armed.as_ref().and_then(|a| a.saved_user.as_deref()),
        }
    }

    /// Everything in effect, oldest first.
    fn effective(&self) -> impl Iterator<Item = (&str, &Value)> {
        let saved = self.armed.as_ref().map_or(&[][..], |a| a.saved.as_slice());
        saved.iter().map(|(k, v)| (k.as_str(), v)).chain(
            self.attributes
                .iter()
                .filter_map(|(k, v)| v.as_ref().map(|v| (k.as_str(), v))),
        )
    }

    fn total_without(&self, key: &str) -> usize {
        self.effective()
            .filter(|(k, _)| *k != key)
            .map(|(k, v)| k.len() + stored_len(v))
            .sum()
    }

    fn forget(&mut self, key: &str) {
        self.attributes.retain(|(k, _)| k != key);
        if let Some(armed) = &mut self.armed {
            armed.saved.retain(|(k, _)| k != key);
        }
    }

    fn remove(&mut self, key: &str) {
        self.forget(key);
        self.attributes.push((key.to_owned(), None));
        if self.attributes.iter().filter(|(_, v)| v.is_none()).count() > MAX_REMOVALS {
            if let Some(oldest) = self.attributes.iter().position(|(_, v)| v.is_none()) {
                self.attributes.remove(oldest);
            }
        }
    }

    /// Apply the record to what a data directory had saved, and drop the oldest
    /// saved attributes that no longer fit: never the host's.
    fn merge(
        &self,
        saved_user: Option<String>,
        saved: Vec<(String, Value)>,
    ) -> (Option<String>, Vec<(String, Value)>) {
        let user = if self.user.is_some() {
            None
        } else {
            saved_user
        };
        let mut kept: Vec<(String, Value)> = Vec::new();
        if !self.cleared {
            let mut total: usize = self
                .attributes
                .iter()
                .filter_map(|(k, v)| v.as_ref().map(|v| k.len() + stored_len(v)))
                .sum();
            // Newest first, so that what is dropped is the oldest.
            for (key, value) in saved.into_iter().rev() {
                if self.attributes.iter().any(|(k, _)| *k == key)
                    || kept.iter().any(|(k, _)| *k == key)
                    || stored_len(&value) > MAX_VALUE
                {
                    continue;
                }
                let size = key.len() + stored_len(&value);
                if total.saturating_add(size) > MAX_TOTAL {
                    break;
                }
                total += size;
                kept.push((key, value));
            }
            kept.reverse();
        }
        (user, kept)
    }
}

static RECORD: ForkMutex<Record> = ForkMutex::new(Record::new);
static ENABLED: AtomicBool = AtomicBool::new(false);

pub(crate) fn register() {
    RECORD.ensure_registered();
}

/// From now on a start that arms a store reads and applies the host's scope.
pub fn enable() {
    register();
    ENABLED.store(true, Ordering::SeqCst);
}

fn enabled() -> bool {
    ENABLED.load(Ordering::SeqCst)
}

fn load(dir: &Path) -> (Option<String>, Vec<(String, Value)>) {
    let path = dir.join(bugsee_core::layout::HOST_SCOPE_NAME);
    let read = || -> Option<Value> {
        if std::fs::metadata(&path).ok()?.len() > MAX_FILE {
            return None;
        }
        serde_json::from_slice(&std::fs::read(&path).ok()?).ok()
    };
    let Some(file) = read() else {
        return (None, Vec::new());
    };
    let user = file.get("user").and_then(Value::as_str).map(str::to_owned);
    let attributes = file
        .get("attributes")
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|entry| {
                    let key = entry.get(0)?.as_str()?.to_owned();
                    Some((key, entry.get(1)?.clone()))
                })
                .collect()
        })
        .unwrap_or_default();
    (user, attributes)
}

fn remove_stale_temporaries(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let prefix = format!("{}.", bugsee_core::layout::HOST_SCOPE_NAME);
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let stale = || {
            let modified = entry.metadata().ok()?.modified().ok()?;
            Some(modified.elapsed().ok()? > STALE_TEMPORARY)
        };
        if name.starts_with(&prefix) && name.ends_with(".tmp") && stale() == Some(true) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// A store was armed: read what `dir` saved, apply the record to it, and write the
/// result. `early_scope` is the scope file of an early start's session; `recorder`
/// the recorder of a launch.
pub(crate) fn arm(
    dir: Option<&Path>,
    early_generation: Option<bugsee_core::layout::GenerationId>,
    recorder: Option<&RecorderHandle>,
) {
    if !enabled() {
        return;
    }
    if let Some(dir) = dir {
        remove_stale_temporaries(dir);
    }
    let (user, saved) = dir.map(load).unwrap_or_default();
    let early_scope = dir.zip(early_generation).map(|(dir, generation)| {
        bugsee_core::layout::generation_dir(dir, generation).join(SCOPE_FILE)
    });
    {
        let mut record = RECORD.lock();
        let (saved_user, saved) = record.merge(user, saved);
        record.armed = Some(Armed {
            dir: dir.map(Path::to_path_buf),
            early_scope,
            saved_user,
            saved,
        });
        record.version += 1;
    }
    publish(recorder.cloned());
}

/// The early start's session ended and the store stays armed: its scope file is
/// no longer written.
pub(crate) fn end_early_session() {
    if enabled() {
        if let Some(armed) = &mut RECORD.lock().armed {
            armed.early_scope = None;
        }
    }
}

/// The store was disarmed: what was saved for its directory is forgotten, and
/// changes wait in memory for the next start.
pub(crate) fn disarm() {
    if enabled() {
        RECORD.lock().armed = None;
    }
}

/// Write what is in effect to wherever it is kept now: the recorder's session, the
/// early start's session, and the data directory.
fn publish(recorder: Option<RecorderHandle>) {
    if let Some(recorder) = recorder {
        // Read inside the recorder's scope lock, so that of two writers the later
        // one always applies the newer record.
        recorder.with_scope(|scope| {
            let record = RECORD.lock();
            scope.email = record.user().map(str::to_owned);
            scope.attributes = record
                .effective()
                .map(|(k, v)| (k.to_owned(), v.clone()))
                .collect::<Map<_, _>>();
        });
    }
    save();
}

/// Write the early session's scope file and the data directory's saved file.
fn save() {
    // In a forked child that has not revived the SDK the armed store is the
    // parent's: the change waits in the record until the child's own is armed.
    if crate::api::unrevived_child() {
        return;
    }
    let (version, dir, early, user, attributes) = {
        let record = RECORD.lock();
        let Some(armed) = &record.armed else {
            return;
        };
        (
            record.version,
            armed.dir.clone(),
            armed.early_scope.clone(),
            record.user().map(str::to_owned),
            record
                .effective()
                .map(|(k, v)| (k.to_owned(), v.clone()))
                .collect::<Vec<_>>(),
        )
    };
    if let Some(path) = early {
        let scope = Scope {
            email: user.clone(),
            attributes: attributes.iter().cloned().collect(),
            ..Scope::default()
        };
        let staged = scope.stage(&path, version);
        let mut record = RECORD.lock();
        if version > record.early_version {
            record.early_version = version;
            // A rename; a failure leaves the complete temporary file, which
            // recovery reads.
            let _ = staged.commit(&path, version, false);
        } else {
            drop(record);
            staged.discard();
        }
    }
    let Some(dir) = dir else {
        return;
    };
    let path = dir.join(bugsee_core::layout::HOST_SCOPE_NAME);
    let empty = user.is_none() && attributes.is_empty();
    let temporary = dir.join(format!(
        "{}.{}.{version}.tmp",
        bugsee_core::layout::HOST_SCOPE_NAME,
        std::process::id()
    ));
    if !empty {
        let bytes = json!({ "v": 1, "user": user, "attributes": attributes }).to_string();
        if std::fs::write(&temporary, bytes).is_err() {
            // Nothing stale is left to come back: an identity or a value that the
            // host replaced must not be the one a later run reports.
            let _ = std::fs::remove_file(&temporary);
            let _ = std::fs::remove_file(&path);
            return;
        }
    }
    let mut record = RECORD.lock();
    if version > record.saved_version {
        record.saved_version = version;
        if empty {
            let _ = std::fs::remove_file(&path);
        } else if std::fs::rename(&temporary, &path).is_err() {
            let _ = std::fs::remove_file(&temporary);
            let _ = std::fs::remove_file(&path);
        }
    } else {
        drop(record);
        let _ = std::fs::remove_file(&temporary);
    }
}

/// Set or clear the user identifier.
pub(crate) fn set_user(user: Option<String>) {
    {
        let mut record = RECORD.lock();
        record.user = Some(user);
        record.version += 1;
    }
    // The recorder is looked up after the change is recorded: a launch that
    // publishes its recorder meanwhile then carries the change either way.
    publish(crate::__host::recorder());
}

/// The user identifier in effect.
pub(crate) fn user() -> Option<String> {
    RECORD.lock().user().map(str::to_owned)
}

pub(crate) fn set_attribute(key: &str, value: Value) -> Result<(), OverLimit> {
    {
        let mut record = RECORD.lock();
        let size = stored_len(&value);
        if size > MAX_VALUE
            || record
                .total_without(key)
                .saturating_add(key.len())
                .saturating_add(size)
                > MAX_TOTAL
        {
            return Err(OverLimit);
        }
        record.forget(key);
        record.attributes.push((key.to_owned(), Some(value)));
        record.version += 1;
    }
    publish(crate::__host::recorder());
    Ok(())
}

/// Remove one attribute. `true` where a store is armed and there was no such key.
pub(crate) fn clear_attribute(key: &str) -> bool {
    // Longer than anything that can have been set or saved: there is nothing to
    // remove, now or at a later start.
    if key.len() > MAX_TOTAL {
        return RECORD.lock().armed.is_some();
    }
    let missing = {
        let mut record = RECORD.lock();
        let missing = record.armed.is_some() && !record.effective().any(|(k, _)| k == key);
        record.remove(key);
        record.version += 1;
        missing
    };
    publish(crate::__host::recorder());
    missing
}

pub(crate) fn clear_attributes() {
    {
        let mut record = RECORD.lock();
        record.attributes.clear();
        record.cleared = true;
        if let Some(armed) = &mut record.armed {
            armed.saved.clear();
        }
        record.version += 1;
    }
    publish(crate::__host::recorder());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(attributes: &[(&str, Option<&str>)]) -> Record {
        let mut r = Record::new();
        r.attributes = attributes
            .iter()
            .map(|(k, v)| (k.to_string(), v.map(Value::from)))
            .collect();
        r
    }

    fn saved(entries: &[(&str, usize)]) -> Vec<(String, Value)> {
        entries
            .iter()
            .map(|(k, n)| (k.to_string(), Value::from("x".repeat(*n))))
            .collect()
    }

    fn keys(entries: &[(String, Value)]) -> Vec<&str> {
        entries.iter().map(|(k, _)| k.as_str()).collect()
    }

    #[test]
    fn a_value_counts_as_its_stored_bytes() {
        assert_eq!(stored_len(&Value::from("\u{e9}")), 2);
        assert_eq!(stored_len(&Value::from(12)), 2);
        assert_eq!(stored_len(&json!({"a": [1, true]})), 14);
    }

    #[test]
    fn the_oldest_saved_attributes_are_dropped_and_never_the_hosts() {
        // 25 saved of 1002 bytes each (2-byte key) are 25050 bytes; the host's
        // 1002 more do not fit beside all of them.
        let entries: Vec<(String, usize)> = (10..35).map(|i| (i.to_string(), 1000)).collect();
        let entries: Vec<(&str, usize)> = entries.iter().map(|(k, n)| (k.as_str(), *n)).collect();
        let value = "y".repeat(1000);
        let r = record(&[("hh", Some(&value))]);
        let (_, kept) = r.merge(None, saved(&entries));
        assert_eq!(kept.len(), 24);
        assert_eq!(kept[0].0, "11", "the oldest went");
        assert_eq!(kept[23].0, "34");
        // With room for all of them none is dropped.
        let (_, kept) = record(&[]).merge(None, saved(&entries));
        assert_eq!(kept.len(), 25);
    }

    #[test]
    fn what_the_host_did_wins_over_what_was_saved() {
        let r = record(&[("set", Some("new")), ("removed", None)]);
        let (user, kept) = r.merge(
            Some("old".into()),
            saved(&[("set", 1), ("removed", 1), ("other", 1), ("big", 1025)]),
        );
        assert_eq!(user.as_deref(), Some("old"));
        assert_eq!(keys(&kept), ["other"]);

        let mut r = record(&[]);
        r.cleared = true;
        r.user = Some(None);
        let (user, kept) = r.merge(Some("old".into()), saved(&[("a", 1)]));
        assert_eq!((user, kept.len()), (None, 0));
    }

    #[test]
    fn removals_are_bounded() {
        let mut r = Record::new();
        for i in 0..MAX_REMOVALS + 10 {
            r.remove(&i.to_string());
        }
        assert_eq!(r.attributes.len(), MAX_REMOVALS);
        assert_eq!(r.attributes[0].0, "10");
    }
}
