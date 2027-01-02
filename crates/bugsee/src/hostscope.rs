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
//! The data directory's file holds the two together, oldest first. Processes may
//! share the directory, so the file is never rewritten from memory: under a lock
//! file it is read, **this process's own changes** that are not in it yet are
//! applied, and it is replaced. A change that could not be written stays pending
//! and is tried again at the next one. What a forked child inherits is the
//! parent's: the child reports it, and never writes it.
//!
//! The one lock in memory is a leaf of the fork protocol. No file is written or
//! waited for under it; the early session's file is renamed into place under it.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bugsee_core::fork::{ForkMutex, ForkMutexGuard};
use bugsee_core::model::scope::{Scope, SCOPE_FILE};
use bugsee_core::RecorderHandle;
use serde_json::{json, Map, Value};

/// The largest attribute value, in bytes.
pub const MAX_VALUE: usize = 1024;
/// The most bytes the keys and values of all attributes may take together.
pub const MAX_TOTAL: usize = 25 * 1024;
/// How many removals that are already in the file are remembered for a later start
/// into another directory. A host that sets and removes ever new keys would
/// otherwise grow the record without end. Removals not written yet all stay.
const MAX_WRITTEN_REMOVALS: usize = 1024;
/// A saved file larger than this is not one this module wrote.
const MAX_FILE: u64 = 16 << 20;
/// How long a write waits for another process to finish its own.
const LOCK_WAIT: Duration = Duration::from_millis(500);
/// A temporary file this old was left by a process that died while writing it.
const STALE_TEMPORARY: Duration = Duration::from_secs(60);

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

/// One thing the host did, and whether the armed directory's file has it.
#[derive(Clone)]
struct Change<T> {
    value: T,
    /// Not in the armed directory's file yet.
    pending: bool,
    number: u64,
}

impl<T> Change<T> {
    fn new(value: T, number: u64) -> Change<T> {
        Change {
            value,
            pending: true,
            number,
        }
    }
}

/// A key and what became of it; `None` is a removal.
type Attribute = (String, Change<Option<Value>>);

/// What a data directory's file holds: the user and the attributes.
type Saved = (Option<String>, Vec<(String, Value)>);

/// A store that is armed: where what the host sets is written at once.
struct Armed {
    /// The data directory; `None` in memory mode.
    dir: Option<PathBuf>,
    /// The scope file of an early start's session, which no recorder writes.
    early_scope: Option<PathBuf>,
    saved_user: Option<String>,
    /// Saved by earlier runs and not replaced or removed since, oldest first.
    saved: Vec<(String, Value)>,
    /// The number of this arming: a write that outlives it marks nothing.
    number: u64,
}

struct Record {
    /// `None` while the host has neither set nor cleared the identifier.
    user: Option<Change<Option<String>>>,
    /// What the host set or removed, oldest first.
    attributes: Vec<Attribute>,
    /// A clear of all attributes was made: saved ones are not taken up again.
    cleared: Option<Change<()>>,
    armed: Option<Armed>,
    /// The number of the latest change.
    number: u64,
    /// The process this record was last used in.
    epoch: u64,
    /// In a forked child: the changes up to `inherited.0` were made by a parent
    /// that had the directory `inherited.1` armed, and writes them there itself.
    inherited: Option<(u64, PathBuf)>,
    /// What a directory's file should hold, when a failed write had to remove
    /// it: the next write or start there goes on from this. It outlives a stop.
    lost: Option<(PathBuf, Saved)>,
}

impl Record {
    const fn new() -> Record {
        Record {
            user: None,
            attributes: Vec::new(),
            cleared: None,
            armed: None,
            number: 0,
            epoch: 0,
            inherited: None,
            lost: None,
        }
    }

    fn next(&mut self) -> u64 {
        self.number += 1;
        self.number
    }

    /// Notice a fork. Where the parent had a directory armed, writing its changes
    /// into that directory is the parent's business. Anywhere else, and where it
    /// had none, the child's start writes them.
    fn inherit(&mut self, epoch: u64) {
        if self.epoch == epoch {
            return;
        }
        self.epoch = epoch;
        let Some(dir) = self.armed.as_ref().and_then(|a| a.dir.clone()) else {
            return;
        };
        self.inherited = Some((self.number, dir));
        self.lost = None;
        if let Some(user) = &mut self.user {
            user.pending = false;
        }
        if let Some(cleared) = &mut self.cleared {
            cleared.pending = false;
        }
        self.attributes
            .iter_mut()
            .for_each(|(_, c)| c.pending = false);
    }

    fn user(&self) -> Option<&str> {
        match &self.user {
            Some(user) => user.value.as_deref(),
            None => self.armed.as_ref().and_then(|a| a.saved_user.as_deref()),
        }
    }

    /// Everything in effect, oldest first.
    fn effective(&self) -> impl Iterator<Item = (&str, &Value)> {
        let saved = self.armed.as_ref().map_or(&[][..], |a| a.saved.as_slice());
        saved.iter().map(|(k, v)| (k.as_str(), v)).chain(
            self.attributes
                .iter()
                .filter_map(|(k, c)| c.value.as_ref().map(|v| (k.as_str(), v))),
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

    fn set(&mut self, key: &str, value: Option<Value>) {
        self.forget(key);
        let number = self.next();
        self.attributes
            .push((key.to_owned(), Change::new(value, number)));
        self.bound_removals();
    }

    fn bound_removals(&mut self) {
        let written = |c: &Change<Option<Value>>| c.value.is_none() && !c.pending;
        let mut excess = self
            .attributes
            .iter()
            .filter(|(_, c)| written(c))
            .count()
            .saturating_sub(MAX_WRITTEN_REMOVALS);
        if excess > 0 {
            self.attributes.retain(|(_, c)| {
                let drop = excess > 0 && written(c);
                excess -= usize::from(drop);
                !drop
            });
        }
    }

    /// A store is armed anew: what this process has to put into its directory.
    fn pend(&mut self) {
        let dir = self.armed.as_ref().and_then(|a| a.dir.as_ref());
        let parents = match &self.inherited {
            Some((number, parents)) if Some(parents) == dir => *number,
            _ => 0,
        };
        if let Some(user) = &mut self.user {
            user.pending = user.number > parents;
        }
        if let Some(cleared) = &mut self.cleared {
            cleared.pending = cleared.number > parents;
        }
        self.attributes
            .iter_mut()
            .for_each(|(_, c)| c.pending = c.number > parents);
    }

    /// There is no file to write (memory mode): nothing waits.
    fn nothing_to_write(&mut self) {
        if let Some(user) = &mut self.user {
            user.pending = false;
        }
        if let Some(cleared) = &mut self.cleared {
            cleared.pending = false;
        }
        self.attributes
            .iter_mut()
            .for_each(|(_, c)| c.pending = false);
        self.bound_removals();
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
        let mut kept = Vec::new();
        if self.cleared.is_none() {
            kept = saved;
            kept.retain(|(key, _)| !self.attributes.iter().any(|(k, _)| k == key));
            let host: usize = self
                .attributes
                .iter()
                .filter_map(|(k, c)| c.value.as_ref().map(|v| k.len() + stored_len(v)))
                .sum();
            fit(&mut kept, MAX_TOTAL.saturating_sub(host));
        }
        (user, kept)
    }

    /// What is not in the file yet, if anything is not.
    fn pending(&self) -> Option<Pending> {
        let armed = self.armed.as_ref()?;
        let user = self.user.as_ref().filter(|u| u.pending).cloned();
        let cleared = self.cleared.as_ref().filter(|c| c.pending).cloned();
        let attributes: Vec<Attribute> = self
            .attributes
            .iter()
            .filter(|(_, c)| c.pending)
            .cloned()
            .collect();
        if user.is_none() && cleared.is_none() && attributes.is_empty() {
            return None;
        }
        Some(Pending {
            dir: armed.dir.clone()?,
            arming: armed.number,
            user,
            cleared,
            attributes,
            lost: self.lost_in(armed.dir.as_ref()?),
            memory: (
                self.user().map(str::to_owned),
                self.effective()
                    .map(|(k, v)| (k.to_owned(), v.clone()))
                    .collect(),
            ),
            host: self
                .attributes
                .iter()
                .filter(|(_, c)| c.value.is_some())
                .map(|(k, _)| k.clone())
                .collect(),
        })
    }

    /// The file had to be removed; `lost` is what it should hold.
    fn lose(&mut self, pending: &Pending, lost: Saved) {
        self.lost = Some((pending.dir.clone(), lost));
    }

    fn lost_in(&self, dir: &Path) -> Option<Saved> {
        let (at, saved) = self.lost.as_ref()?;
        (at == dir).then(|| saved.clone())
    }

    /// `done` is in the file.
    fn written(&mut self, done: &Pending) {
        if self.armed.as_ref().map(|a| a.number) != Some(done.arming) {
            return;
        }
        fn mark<T>(change: &mut Option<Change<T>>, done: &Option<Change<T>>) {
            if let (Some(change), Some(done)) = (change, done) {
                if change.number == done.number {
                    change.pending = false;
                }
            }
        }
        if self.lost_in(&done.dir).is_some() {
            self.lost = None;
        }
        mark(&mut self.user, &done.user);
        mark(&mut self.cleared, &done.cleared);
        for (key, change) in &mut self.attributes {
            if done
                .attributes
                .iter()
                .any(|(k, d)| k == key && d.number == change.number)
            {
                change.pending = false;
            }
        }
        self.bound_removals();
    }
}

/// Drop the oldest of `entries`, and any value that is too long by itself, until
/// the rest take at most `room` bytes.
fn fit(entries: &mut Vec<(String, Value)>, room: usize) {
    let mut total = 0usize;
    let mut kept = Vec::with_capacity(entries.len());
    // Newest first, so that what is dropped is the oldest.
    for (key, value) in std::mem::take(entries).into_iter().rev() {
        if stored_len(&value) > MAX_VALUE {
            continue;
        }
        total = total.saturating_add(key.len() + stored_len(&value));
        if total > room {
            break;
        }
        kept.push((key, value));
    }
    kept.reverse();
    *entries = kept;
}

/// The changes one write takes into the file.
struct Pending {
    dir: PathBuf,
    arming: u64,
    user: Option<Change<Option<String>>>,
    cleared: Option<Change<()>>,
    attributes: Vec<Attribute>,
    /// The keys the host holds a value for: they are not what makes way.
    host: Vec<String>,
    lost: Option<Saved>,
    /// What is in effect here, for when the file cannot be read.
    memory: Saved,
}

impl Pending {
    /// Whether leaving the file as it is would keep something the host replaced
    /// or removed: the file holds a value that the changes do not leave in place.
    fn supersedes(&self, user: &Option<String>, attributes: &[(String, Value)]) -> bool {
        let (mut new_user, mut new_attributes) = (user.clone(), attributes.to_vec());
        self.apply(&mut new_user, &mut new_attributes);
        (user.is_some() && new_user != *user)
            || attributes
                .iter()
                .any(|entry| !new_attributes.contains(entry))
    }

    /// Whether a change is to the identity or removes something, whatever the
    /// file holds.
    fn takes_away(&self) -> bool {
        self.user.is_some()
            || self.cleared.is_some()
            || self.attributes.iter().any(|(_, c)| c.value.is_none())
    }

    fn apply(&self, user: &mut Option<String>, attributes: &mut Vec<(String, Value)>) {
        if let Some(change) = &self.user {
            user.clone_from(&change.value);
        }
        if self.cleared.is_some() {
            attributes.clear();
        }
        for (key, change) in &self.attributes {
            attributes.retain(|(k, _)| k != key);
            if let Some(value) = &change.value {
                attributes.push((key.clone(), value.clone()));
            }
        }
        // Another process's may have to make way, oldest first, and so may what
        // it saved under a key the host holds here.
        let size = |(k, v): &(String, Value)| k.len() + stored_len(v);
        if attributes.iter().map(size).sum::<usize>() > MAX_TOTAL {
            for (key, value) in attributes.iter_mut() {
                if !self.host.contains(key) {
                    continue;
                }
                if let Some((_, own)) = self.memory.1.iter().find(|(k, _)| k == key) {
                    value.clone_from(own);
                }
            }
        }
        let mut total: usize = attributes.iter().map(size).sum();
        attributes.retain(|entry| {
            let keep = total <= MAX_TOTAL || self.host.contains(&entry.0);
            if !keep {
                total -= size(entry);
            }
            keep
        });
    }
}

static RECORD: ForkMutex<Record> = ForkMutex::new(Record::new);
static ENABLED: AtomicBool = AtomicBool::new(false);

fn record() -> ForkMutexGuard<Record> {
    let mut record = RECORD.lock();
    record.inherit(bugsee_core::fork::fork_epoch());
    record
}

pub(crate) fn register() {
    RECORD.ensure_registered();
}

/// From now on a start that arms a store reads and applies the host's scope.
pub fn enable() {
    bugsee_core::fork::install_fork_hook();
    register();
    ENABLED.store(true, Ordering::SeqCst);
}

fn enabled() -> bool {
    ENABLED.load(Ordering::SeqCst)
}

/// What `dir` has saved; `None` where there is no file. An error is a file that
/// is there and cannot be read now; one this module did not write holds nothing.
fn read(dir: &Path) -> std::io::Result<Option<Saved>> {
    use std::io::Read;
    let path = dir.join(bugsee_core::layout::HOST_SCOPE_NAME);
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
    let parsed = (bytes.len() as u64 <= MAX_FILE)
        .then(|| serde_json::from_slice::<Value>(&bytes).ok())
        .flatten();
    let Some(file) = parsed else {
        return Ok(Some(Saved::default()));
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
    Ok(Some((user, attributes)))
}

/// What a start takes up from `dir`.
fn load(dir: &Path) -> Saved {
    read(dir).ok().flatten().unwrap_or_default()
}

/// One writer at a time in this process. A forked child takes it over from a
/// thread that did not survive: the holder is written with the fork it belongs to.
static WRITER: AtomicU64 = AtomicU64::new(0);

struct Gate;

impl Gate {
    fn take(deadline: Instant) -> Option<Gate> {
        let mine = bugsee_core::fork::fork_epoch() + 1;
        loop {
            let holder = WRITER.load(Ordering::SeqCst);
            if holder != mine
                && WRITER
                    .compare_exchange(holder, mine, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                return Some(Gate);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        WRITER.store(0, Ordering::SeqCst);
    }
}

/// The right to write a data directory's file, held until dropped: this
/// process's gate and the directory's lock file. Where the lock file cannot be
/// opened or the file system has no locks, the gate alone.
struct DirLock {
    locked: Option<std::fs::File>,
    _gate: Gate,
}

impl DirLock {
    /// `None` if another writer holds it for longer than the wait.
    fn take(dir: &Path) -> Option<DirLock> {
        let deadline = Instant::now() + LOCK_WAIT;
        let gate = Gate::take(deadline)?;
        let path = dir.join(format!("{}.lock", bugsee_core::layout::HOST_SCOPE_NAME));
        // A lock file another user made may only be readable, which is enough to
        // lock it on Unix.
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .or_else(|_| std::fs::File::open(&path))
            .ok();
        let mut lock = DirLock {
            locked: None,
            _gate: gate,
        };
        let Some(file) = file else {
            return Some(lock);
        };
        loop {
            match file.try_lock() {
                Ok(()) => {
                    lock.locked = Some(file);
                    return Some(lock);
                }
                Err(std::fs::TryLockError::Error(_)) => return Some(lock),
                Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(std::fs::TryLockError::WouldBlock) => return None,
            }
        }
    }
}

impl Drop for DirLock {
    fn drop(&mut self) {
        // By name, not by closing: a child forked meanwhile holds the file too.
        if let Some(file) = &self.locked {
            let _ = file.unlock();
        }
    }
}

#[derive(Debug, PartialEq)]
enum Written {
    Done,
    /// Not written; the file is as it was.
    Failed,
    /// Not written, and the file is gone, because it may have held what the host
    /// replaced. What it should hold instead.
    Removed(Saved),
}

/// Replace the file with the two together. Call with the directory's lock.
fn write(dir: &Path, pending: &Pending) -> Written {
    let path = dir.join(bugsee_core::layout::HOST_SCOPE_NAME);
    let found = match read(dir) {
        Ok(found) => found,
        // Nothing is written over what cannot be read. A change that takes
        // something away must not wait for it to be readable.
        Err(_) => {
            return if pending.takes_away() && std::fs::remove_file(&path).is_ok() {
                Written::Removed(pending.memory.clone())
            } else {
                Written::Failed
            };
        }
    };
    let there = found.is_some();
    let before = found.or_else(|| pending.lost.clone()).unwrap_or_default();
    let stale = there && pending.supersedes(&before.0, &before.1);
    let (mut user, mut attributes) = before.clone();
    pending.apply(&mut user, &mut attributes);
    let empty = user.is_none() && attributes.is_empty();
    // A host that sets what is there already costs no write.
    if (there && before == (user.clone(), attributes.clone())) || (!there && empty) {
        return Written::Done;
    }
    let done = if empty {
        std::fs::remove_file(&path).is_ok()
    } else {
        let temporary = dir.join(format!(
            "{}.{}.tmp",
            bugsee_core::layout::HOST_SCOPE_NAME,
            std::process::id()
        ));
        let bytes = json!({ "v": 1, "user": user, "attributes": attributes }).to_string();
        let done = std::fs::write(&temporary, bytes)
            .and_then(|()| std::fs::rename(&temporary, &path))
            .is_ok();
        if !done {
            let _ = std::fs::remove_file(&temporary);
        }
        done
    };
    // A disk that takes no new file may still let one go: an identity or a value
    // that the host replaced must not be the one a later run reports.
    if done {
        Written::Done
    } else if stale && std::fs::remove_file(&path).is_ok() {
        Written::Removed((user, attributes))
    } else {
        Written::Failed
    }
}

/// Write what is pending into the data directory.
fn save_file() {
    let dir = {
        let mut record = record();
        let Some(armed) = &record.armed else {
            return;
        };
        match armed.dir.clone() {
            Some(dir) => dir,
            None => {
                record.nothing_to_write();
                return;
            }
        }
    };
    if record().pending().is_none() {
        return;
    }
    // Another writer that does not let go: the changes stay pending, for the next
    // change, the stop or the shutdown. The file is not touched without the lock.
    let Some(_lock) = DirLock::take(&dir) else {
        return;
    };
    // Looked at under the lock, so that of two writers the later one has the
    // later changes.
    let Some(pending) = record().pending() else {
        return;
    };
    if pending.dir != dir {
        return;
    }
    match write(&dir, &pending) {
        Written::Done => record().written(&pending),
        Written::Failed => {}
        Written::Removed(lost) => record().lose(&pending, lost),
    }
}

/// [`load`], or what the file should hold where a failed write removed it.
fn load_or_lost(dir: &Path) -> Saved {
    let found = load(dir);
    if found != Saved::default() {
        return found;
    }
    record().lost_in(dir).unwrap_or(found)
}

/// A store was armed: read what `dir` saved and apply the record to it.
/// `early_generation` is an early start's session; `recorder` the recorder of a
/// launch. The directory's file is not written here: an early start holds its
/// lock across this and writes with [`retry`] once it has let go.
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
    let (user, saved) = dir.map(load_or_lost).unwrap_or_default();
    let early_scope = dir.zip(early_generation).map(|(dir, generation)| {
        bugsee_core::layout::generation_dir(dir, generation).join(SCOPE_FILE)
    });
    {
        let mut record = record();
        let (saved_user, saved) = record.merge(user, saved);
        let number = record.next();
        record.armed = Some(Armed {
            dir: dir.map(Path::to_path_buf),
            early_scope,
            saved_user,
            saved,
            number,
        });
        record.pend();
    }
    publish_memory(recorder.cloned());
    save_early_scope();
}

/// A forked child has a session of its own: it takes the scope it inherited, not
/// what the directory holds by now, which may be another process's.
pub(crate) fn revived(dir: Option<&Path>, recorder: Option<&RecorderHandle>) {
    if !enabled() {
        return;
    }
    {
        let mut record = record();
        let number = record.next();
        if let Some(armed) = &mut record.armed {
            armed.dir = dir.map(Path::to_path_buf);
            armed.early_scope = None;
            armed.number = number;
        }
    }
    publish(recorder.cloned());
}

/// What a recorder that is about to be launched over `dir` starts with, so that
/// there is no moment at which a crash finds its session without it.
pub(crate) fn preview(dir: Option<&Path>) -> Scope {
    if !enabled() {
        return Scope::default();
    }
    let (user, saved) = dir.map(load_or_lost).unwrap_or_default();
    let record = record();
    let (saved_user, saved) = record.merge(user, saved);
    let user = match &record.user {
        Some(user) => user.value.clone(),
        None => saved_user,
    };
    let attributes = saved
        .into_iter()
        .chain(
            record
                .attributes
                .iter()
                .filter_map(|(k, c)| c.value.clone().map(|v| (k.clone(), v))),
        )
        .collect();
    Scope {
        email: user,
        attributes,
        ..Scope::default()
    }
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

/// The early start's session ended and the store stays armed: its scope file is
/// no longer written.
pub(crate) fn end_early_session() {
    if enabled() {
        if let Some(armed) = &mut record().armed {
            armed.early_scope = None;
        }
    }
}

/// The store was disarmed: what was saved for its directory is forgotten, and
/// changes wait in memory for the next start.
pub(crate) fn disarm() {
    if enabled() {
        record().armed = None;
    }
}

/// Try once more to write what a failed write left pending.
pub(crate) fn retry() {
    if enabled() {
        save();
    }
}

/// Give the recorder what is in effect now.
fn publish_memory(recorder: Option<RecorderHandle>) {
    if let Some(recorder) = recorder {
        // Read inside the recorder's scope lock, so that of two writers the later
        // one always applies the newer record.
        recorder.with_scope(|scope| {
            let record = record();
            scope.email = record.user().map(str::to_owned);
            scope.attributes = record
                .effective()
                .map(|(k, v)| (k.to_owned(), v.clone()))
                .collect::<Map<_, _>>();
        });
    }
}

/// Write what is in effect to wherever it is kept now: the recorder's session, the
/// early start's session, and the data directory.
fn publish(recorder: Option<RecorderHandle>) {
    publish_memory(recorder);
    save();
}

/// Write the early session's scope file and the data directory's saved file.
fn save() {
    // In a forked child that has not revived the SDK the armed store is the
    // parent's: the change waits in the record until the child's own is armed.
    if crate::api::unrevived_child() {
        return;
    }
    save_early_scope();
    save_file();
}

fn save_early_scope() {
    if record()
        .armed
        .as_ref()
        .and_then(|a| a.early_scope.as_ref())
        .is_none()
    {
        return;
    }
    let Some(_gate) = Gate::take(Instant::now() + LOCK_WAIT) else {
        return;
    };
    let (path, number, scope) = {
        let record = record();
        let Some(path) = record.armed.as_ref().and_then(|a| a.early_scope.clone()) else {
            return;
        };
        let scope = Scope {
            email: record.user().map(str::to_owned),
            attributes: record
                .effective()
                .map(|(k, v)| (k.to_owned(), v.clone()))
                .collect(),
            ..Scope::default()
        };
        (path, record.number, scope)
    };
    // The way the recorder writes this file, so that recovery reads a write that
    // a crash cut short: the later version wins. A recorder that takes the
    // session over writes what is here, and then writes over it.
    let old = Scope::load(&path);
    let keep_stale = old.is_some_and(|old| scope.extends(&old));
    let staged = scope.stage(&path, number);
    let record = record();
    // Not if a launch has taken the session over, or the values have changed,
    // meanwhile: whoever did that writes the file.
    let current = record.number == number
        && record.armed.as_ref().and_then(|a| a.early_scope.as_ref()) == Some(&path);
    if !current {
        drop(record);
        staged.discard();
        return;
    }
    // A rename, under the record's lock.
    let failed = staged.commit(&path, number, keep_stale).is_err();
    drop(record);
    if failed {
        // A temporary left here would outrank what the recorder writes later.
        let mut temporary = path.into_os_string();
        temporary.push(format!(".{number}.tmp"));
        let _ = std::fs::remove_file(temporary);
    } else {
        // Temporaries that earlier processes of this generation left.
        Scope::sweep_older(&path, number);
    }
}

/// Set or clear the user identifier.
pub(crate) fn set_user(user: Option<String>) {
    {
        let mut record = record();
        let number = record.next();
        record.user = Some(Change::new(user, number));
    }
    // The recorder is looked up after the change is recorded: a launch that
    // publishes its recorder meanwhile then carries the change either way.
    publish(crate::__host::recorder());
}

/// The user identifier in effect.
pub(crate) fn user() -> Option<String> {
    record().user().map(str::to_owned)
}

pub(crate) fn set_attribute(key: &str, value: Value) -> Result<(), OverLimit> {
    {
        let mut record = record();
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
        record.set(key, Some(value));
    }
    publish(crate::__host::recorder());
    Ok(())
}

/// Remove one attribute. `true` where a store is armed and there was no such key.
pub(crate) fn clear_attribute(key: &str) -> bool {
    // Longer than anything that can have been set or saved: there is nothing to
    // remove, now or at a later start.
    if key.len() > MAX_TOTAL {
        return record().armed.is_some();
    }
    let missing = {
        let mut record = record();
        let missing = record.armed.is_some() && !record.effective().any(|(k, _)| k == key);
        record.set(key, None);
        missing
    };
    publish(crate::__host::recorder());
    missing
}

pub(crate) fn clear_attributes() {
    {
        let mut record = record();
        record.attributes.clear();
        let number = record.next();
        record.cleared = Some(Change::new((), number));
        if let Some(armed) = &mut record.armed {
            armed.saved.clear();
        }
    }
    publish(crate::__host::recorder());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record_of(attributes: &[(&str, Option<&str>)]) -> Record {
        let mut r = Record::new();
        for (key, value) in attributes {
            r.set(key, value.map(Value::from));
        }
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

    fn arm_with(record: &mut Record, dir: &Path) {
        let number = record.next();
        record.armed = Some(Armed {
            dir: Some(dir.to_owned()),
            early_scope: None,
            saved_user: None,
            saved: Vec::new(),
            number,
        });
        record.pend();
    }

    fn temp(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("bugsee-hostscope-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// One write of `record`'s pending changes, as `save_file` makes it.
    fn flush(record: &mut Record) -> bool {
        let Some(pending) = record.pending() else {
            return true;
        };
        let _lock = DirLock::take(&pending.dir).unwrap();
        match write(&pending.dir, &pending) {
            Written::Done => record.written(&pending),
            Written::Failed => return false,
            Written::Removed(lost) => {
                record.lose(&pending, lost);
                return false;
            }
        }
        true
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
        let r = record_of(&[("hh", Some(&value))]);
        let (_, kept) = r.merge(None, saved(&entries));
        assert_eq!(kept.len(), 24);
        assert_eq!(kept[0].0, "11", "the oldest went");
        assert_eq!(kept[23].0, "34");
        // With room for all of them none is dropped.
        let (_, kept) = record_of(&[]).merge(None, saved(&entries));
        assert_eq!(kept.len(), 25);
    }

    #[test]
    fn what_the_host_did_wins_over_what_was_saved() {
        let r = record_of(&[("set", Some("new")), ("removed", None)]);
        let (user, kept) = r.merge(
            Some("old".into()),
            saved(&[("set", 1), ("removed", 1), ("other", 1), ("big", 1025)]),
        );
        assert_eq!(user.as_deref(), Some("old"));
        assert_eq!(keys(&kept), ["other"]);

        let mut r = record_of(&[]);
        r.cleared = Some(Change::new((), 1));
        r.user = Some(Change::new(None, 2));
        let (user, kept) = r.merge(Some("old".into()), saved(&[("a", 1)]));
        assert_eq!((user, kept.len()), (None, 0));
    }

    #[test]
    fn only_removals_that_are_written_are_forgotten() {
        let mut r = Record::new();
        for i in 0..MAX_WRITTEN_REMOVALS + 10 {
            r.set(&i.to_string(), None);
        }
        assert_eq!(r.attributes.len(), MAX_WRITTEN_REMOVALS + 10);
        r.attributes.iter_mut().for_each(|(_, c)| c.pending = false);
        r.bound_removals();
        assert_eq!(r.attributes.len(), MAX_WRITTEN_REMOVALS);
        assert_eq!(r.attributes[0].0, "10");
    }

    #[test]
    fn a_write_does_not_bring_back_what_another_process_removed() {
        let dir = temp("two");
        let mut a = Record::new();
        a.user = Some(Change::new(Some("alice".into()), 1));
        a.set("shared", Some("1".into()));
        arm_with(&mut a, &dir);
        assert!(flush(&mut a));

        // Another process loads what is there, and the first then clears it.
        let mut b = Record::new();
        arm_with(&mut b, &dir);
        let number = a.next();
        a.user = Some(Change::new(None, number));
        a.set("shared", None);
        assert!(flush(&mut a));

        b.set("own", Some("2".into()));
        assert!(flush(&mut b));
        let (user, attributes) = load(&dir);
        assert_eq!(user, None);
        assert_eq!(keys(&attributes), ["own"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_forked_child_does_not_write_what_it_inherited() {
        let dir = temp("fork");
        let mut r = Record::new();
        r.user = Some(Change::new(Some("parent".into()), 1));
        r.set("a", Some("1".into()));
        arm_with(&mut r, &dir);
        r.inherit(r.epoch + 1);
        // The child arms the same directory and changes one thing of its own.
        arm_with(&mut r, &dir);
        assert!(r.pending().is_none());
        r.set("b", Some("2".into()));
        assert!(flush(&mut r));
        let (user, attributes) = load(&dir);
        assert_eq!(user, None);
        assert_eq!(keys(&attributes), ["b"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_forked_child_writes_what_its_parent_had_nowhere_to_write() {
        let dir = temp("daemon");
        let mut r = Record::new();
        r.user = Some(Change::new(None, 1));
        r.set("a", Some("1".into()));
        r.inherit(r.epoch + 1);
        arm_with(&mut r, &dir);
        let pending = r.pending().expect("the child's to write");
        assert!(pending.user.is_some());
        assert_eq!(pending.attributes.len(), 1);
        // The same where the parent had another directory armed, and not where
        // it had this one.
        let other = temp("other");
        arm_with(&mut r, &other);
        r.inherit(r.epoch + 1);
        arm_with(&mut r, &other);
        assert!(r.pending().is_none());
        arm_with(&mut r, &dir);
        assert_eq!(r.pending().expect("another directory").attributes.len(), 1);
        std::fs::remove_dir_all(&other).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_read_is_not_written_over() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp("unreadable");
        let path = dir.join(bugsee_core::layout::HOST_SCOPE_NAME);
        let mode = |m| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m));
        let mut r = Record::new();
        r.user = Some(Change::new(Some("old".into()), 1));
        arm_with(&mut r, &dir);
        assert!(flush(&mut r));
        mode(0o000).unwrap();
        // Root reads it all the same; then there is nothing to show.
        if std::fs::File::open(&path).is_err() {
            let mut add = Record::new();
            arm_with(&mut add, &dir);
            let number = add.next();
            add.user = Some(Change::new(None, number));
            assert!(!flush(&mut add), "a logout is not taken for done");
            assert!(!path.exists(), "and the identity does not stay");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_bigger_value_saved_by_another_process_does_not_take_the_file_over_the_limit() {
        let dir = temp("over");
        let value = |n: usize| Some(Value::from("x".repeat(n)));
        let mut r = Record::new();
        arm_with(&mut r, &dir);
        for i in 0..25 {
            r.set(&format!("k{i:02}"), value(1000));
        }
        assert!(flush(&mut r));
        let mut other = Record::new();
        arm_with(&mut other, &dir);
        other.set("k00", value(1024));
        other.set("k01", value(1024));
        assert!(flush(&mut other));
        // 25 600 bytes in all for this process, so its next key is what it refuses
        // or accepts by what it holds itself.
        r.set("y", value(1));
        assert!(flush(&mut r));
        let total: usize = load(&dir)
            .1
            .iter()
            .map(|(k, v)| k.len() + stored_len(v))
            .sum();
        assert!(total <= MAX_TOTAL, "{total}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_write_that_failed_stays_pending_and_is_made_later() {
        let dir = temp("retry");
        let mut r = Record::new();
        r.user = Some(Change::new(Some("alice".into()), 1));
        r.set("kept", Some("1".into()));
        arm_with(&mut r, &dir);
        assert!(flush(&mut r));
        // Another process's value, which this one never held.
        let mut other = Record::new();
        arm_with(&mut other, &dir);
        other.set("theirs", Some("2".into()));
        assert!(flush(&mut other));
        // The temporary file cannot be made: a directory is in the way.
        let temporary = dir.join(format!(
            "{}.{}.tmp",
            bugsee_core::layout::HOST_SCOPE_NAME,
            std::process::id()
        ));
        std::fs::create_dir(&temporary).unwrap();
        let number = r.next();
        r.user = Some(Change::new(Some("bob".into()), number));
        assert!(!flush(&mut r));
        assert_eq!(load(&dir).0, None, "the identity that was replaced is gone");
        std::fs::remove_dir(&temporary).unwrap();
        assert!(flush(&mut r));
        assert_eq!(load(&dir).0.as_deref(), Some("bob"));
        assert_eq!(keys(&load(&dir).1), ["kept", "theirs"], "nothing is lost");
        assert!(r.pending().is_none());
        // Set again as it is: nothing to lose and nothing to write.
        std::fs::create_dir(&temporary).unwrap();
        let number = r.next();
        r.user = Some(Change::new(Some("bob".into()), number));
        assert!(flush(&mut r));
        assert_eq!(load(&dir).0.as_deref(), Some("bob"));
        std::fs::remove_dir(&temporary).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
