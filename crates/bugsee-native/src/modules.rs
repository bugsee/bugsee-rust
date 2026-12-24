//
//  modules.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The loaded-module table the crash handler writes out when it fires.
//!
//! A native frame is a bare PC; recovery turns it into `module + offset` by
//! joining it with the module list in `crash_modules.bgsfile`. That list used to
//! be written once, at install, so every library loaded later (`dlopen`,
//! `LoadLibrary`, a plugin, a language runtime's extension module) was missing
//! and its frames could not be symbolicated.
//!
//! # Design
//!
//! The list cannot be enumerated at crash time: `dl_iterate_phdr`, the dyld image
//! calls and the Windows module APIs take the loader lock, which the crashing
//! thread may hold (a crash in a constructor, or in `DllMain`, is exactly the case
//! this feature is for). So the list is kept in a **preallocated, bounded table**
//! that is refreshed in normal context, and the handler only *reads* it:
//!
//! * Writers (install, the load and unload notifications, the Linux poller) run in
//!   ordinary context, serialised by a tiny spin lock that no handler ever takes.
//!   A writer allocates nothing and calls nothing while holding it (what it will
//!   write is prepared beforehand). A list that
//!   has to be read from the loader (Linux) is read before the lock is taken and
//!   applied only if no other writer changed the table meanwhile, because reading
//!   it can wait on the loader lock that a thread inside a library constructor
//!   holds while it waits for the table.
//! * Each slot is a seqlock of relaxed atomics: a reader that races a writer, or
//!   finds a slot a dead writer left half-written, skips that slot. No lock, no
//!   allocation, no waiting, so the handler cannot deadlock on it.
//! * At crash time the handler streams the table to the module file through a
//!   static buffer and raw `write`, into a temporary file that is renamed over the
//!   old one (a handler killed halfway leaves the previous complete list).
//!
//! The table is a static (zero-initialised, so the pages cost nothing until a slot
//! is used) rather than an allocation: it must exist, and not move, for as long as
//! a handler might run, in a host that may have a custom allocator.
//!
//! # Bounds
//!
//! [`CAPACITY`] slots; a name is cut to [`NAME_MAX`] bytes (the module's file
//! name, not its path); a code id longer than [`ID_MAX`] is stored as absent
//! (a truncated id would match no symbol file, an absent one just skips the id).
//! When the table is full a new module is not recorded and [`dropped`] counts it;
//! recovery then cannot place a frame inside that module, exactly as before this
//! table existed. Nothing already recorded is evicted for it.
//!
//! # Unloads
//!
//! A module that goes away is removed (Apple and Windows tell us; on Linux/Android
//! the poller diffs the set). A new module that lands on a recorded one's base
//! evicts it (the old one must be gone), and where a module's range is exact
//! ([`OVERLAP_EVICTS`]) so does one that overlaps its range, so a stale entry never
//! claims the address space of a library loaded in its place, even if the unload
//! notice is late. Apple's range is not exact (it spans a dyld shared-cache
//! image's segments, which are scattered through the cache), and there the notices
//! are exact instead.

use core::fmt;
use core::sync::atomic::{
    fence, AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering,
};

/// Slots in the table. A large interpreter process maps a few hundred libraries,
/// a GUI process on macOS a thousand or more; 4096 leaves room for all of them.
pub(crate) const CAPACITY: usize = 4096;
/// Longest module file name kept, in bytes.
pub(crate) const NAME_MAX: usize = 128;
/// Longest code id kept, in bytes (64 hex digits: a 32-byte GNU build id).
pub(crate) const ID_MAX: usize = 64;

/// Whether a module's `[base, base + size)` is the memory it really occupies, so
/// that a new module inside it proves the old one is gone. True for an ELF or PE
/// image (one contiguous mapping); false on Apple, where the extent of an image in
/// the dyld shared cache covers other images' memory.
const OVERLAP_EVICTS: bool = !cfg!(target_vendor = "apple");

/// The widest line the writer formats: two 16-digit hex numbers, the id, the name,
/// three tabs and the newline.
const LINE_MAX: usize = 2 * 16 + ID_MAX + NAME_MAX + 4;

struct Slot {
    /// Odd while a writer is changing the slot, even otherwise; bumped twice per
    /// change, so a reader can tell it saw one consistent version.
    seq: AtomicU32,
    /// Load address. Not a free marker: a non-PIE executable loads at `0`.
    base: AtomicUsize,
    /// Extent of the module; `0` marks a free slot (a module is never empty).
    size: AtomicUsize,
    name_len: AtomicU8,
    id_len: AtomicU8,
    name: [AtomicU8; NAME_MAX],
    id: [AtomicU8; ID_MAX],
}

impl Slot {
    const fn new() -> Slot {
        Slot {
            seq: AtomicU32::new(0),
            base: AtomicUsize::new(0),
            size: AtomicUsize::new(0),
            name_len: AtomicU8::new(0),
            id_len: AtomicU8::new(0),
            name: [const { AtomicU8::new(0) }; NAME_MAX],
            id: [const { AtomicU8::new(0) }; ID_MAX],
        }
    }
}

struct Table {
    slots: [Slot; CAPACITY],
    /// One past the highest slot ever used: scans stop here.
    high: AtomicUsize,
    /// Modules that did not fit.
    dropped: AtomicUsize,
    /// The writers' lock (see the module docs).
    lock: AtomicBool,
    /// Whether changes are accepted: off until `open`, off again after `clear`,
    /// so a notification that was already running when the tracking stopped cannot
    /// put an entry back.
    open: AtomicBool,
    /// Bumped by every change to a slot.
    generation: AtomicU64,
    /// One more than the `generation` the module file on disk was last written
    /// from; `0` until a file is written. (Stored this way so the table stays all
    /// zeroes and lands in `.bss`, not in the binary's data.)
    written: AtomicU64,
}

static TABLE: Table = Table {
    slots: [const { Slot::new() }; CAPACITY],
    high: AtomicUsize::new(0),
    dropped: AtomicUsize::new(0),
    lock: AtomicBool::new(false),
    open: AtomicBool::new(false),
    generation: AtomicU64::new(0),
    written: AtomicU64::new(0),
};

/// One module as recorded: everything borrowed from the caller's strings and
/// already cut to the table's bounds.
struct Entry<'a> {
    base: usize,
    size: usize,
    id: &'a [u8],
    name: &'a [u8],
}

/// `s` cut to at most `max` bytes at a character boundary.
fn cut(s: &str, max: usize) -> &[u8] {
    if s.len() <= max {
        return s.as_bytes();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s.as_bytes()[..end]
}

fn bound<'a>(base: usize, size: usize, id: &'a str, name: &'a str) -> Entry<'a> {
    Entry {
        base,
        size,
        // A cut id is a wrong id: leave it out instead.
        id: if id.len() <= ID_MAX {
            id.as_bytes()
        } else {
            b""
        },
        name: cut(name, NAME_MAX),
    }
}

/// Take a spin lock. The critical sections it guards are a few dozen stores, so
/// this is rarely more than one turn; yielding keeps a preempted holder from being
/// starved.
fn spin(flag: &AtomicBool) {
    while flag
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        std::thread::yield_now();
    }
}

impl Table {
    fn lock(&self) {
        spin(&self.lock);
    }

    fn unlock(&self) {
        self.lock.store(false, Ordering::Release);
    }

    fn used(&self) -> usize {
        self.high.load(Ordering::Acquire).min(CAPACITY)
    }

    /// Whether `slot` holds exactly `e`. Writers only (they are alone).
    fn same(slot: &Slot, e: &Entry<'_>) -> bool {
        slot.base.load(Ordering::Relaxed) == e.base
            && slot.size.load(Ordering::Relaxed) == e.size
            && slot.name_len.load(Ordering::Relaxed) as usize == e.name.len()
            && slot.id_len.load(Ordering::Relaxed) as usize == e.id.len()
            && e.name
                .iter()
                .zip(&slot.name)
                .all(|(b, s)| s.load(Ordering::Relaxed) == *b)
            && e.id
                .iter()
                .zip(&slot.id)
                .all(|(b, s)| s.load(Ordering::Relaxed) == *b)
    }

    /// Writers only: start changing `slot`. Its sequence becomes odd, and the
    /// fence keeps the data stores that follow from becoming visible before that
    /// (a release store alone orders only what came BEFORE it). A slot a dead
    /// writer left odd stays odd, so parity is never inverted. Returns the even
    /// value [`Table::publish`] ends with.
    fn begin(slot: &Slot) -> u32 {
        TABLE.generation.fetch_add(1, Ordering::Relaxed);
        let s = slot.seq.load(Ordering::Relaxed);
        let odd = if s & 1 == 1 {
            s.wrapping_add(2)
        } else {
            s.wrapping_add(1)
        };
        slot.seq.store(odd, Ordering::Relaxed);
        fence(Ordering::Release);
        odd.wrapping_add(1)
    }

    /// Writers only: the change is whole; readers may take the slot.
    fn publish(slot: &Slot, even: u32) {
        slot.seq.store(even, Ordering::Release);
        // After the slot is readable, not only before it changes: a file rendered
        // between the two bumps skipped this slot, and must count as stale.
        TABLE.generation.fetch_add(1, Ordering::Release);
    }

    /// Writers only: free `slot`.
    fn free(slot: &Slot) {
        let even = Self::begin(slot);
        slot.size.store(0, Ordering::Relaxed);
        Self::publish(slot, even);
    }

    /// Writers only: fill the free `slot` with `e`.
    fn fill(slot: &Slot, e: &Entry<'_>) {
        let even = Self::begin(slot);
        slot.base.store(e.base, Ordering::Relaxed);
        slot.name_len.store(e.name.len() as u8, Ordering::Relaxed);
        slot.id_len.store(e.id.len() as u8, Ordering::Relaxed);
        for (b, s) in e.name.iter().zip(&slot.name) {
            s.store(*b, Ordering::Relaxed);
        }
        for (b, s) in e.id.iter().zip(&slot.id) {
            s.store(*b, Ordering::Relaxed);
        }
        slot.size.store(e.size, Ordering::Relaxed);
        Self::publish(slot, even);
    }

    /// Whether `slot` holds a module. Writers only.
    fn live(slot: &Slot) -> bool {
        slot.size.load(Ordering::Relaxed) != 0
    }

    /// Writers only, lock held. Whether `e` is now recorded.
    fn insert_locked(&self, e: &Entry<'_>) -> bool {
        let used = self.used();
        let end = e.base.saturating_add(e.size);
        let mut free = None;
        for (i, slot) in self.slots[..used].iter().enumerate() {
            if !Self::live(slot) {
                free.get_or_insert(i);
                continue;
            }
            let base = slot.base.load(Ordering::Relaxed);
            if Self::same(slot, e) {
                return true;
            }
            // A recorded module at the same address, or (where ranges are exact)
            // one whose range meets the new one, is gone: two libraries cannot be
            // mapped over each other.
            let other_end = base.saturating_add(slot.size.load(Ordering::Relaxed));
            if base == e.base || (OVERLAP_EVICTS && base < end && e.base < other_end) {
                Self::free(slot);
                free.get_or_insert(i);
            }
        }
        let index = match free {
            Some(i) => i,
            None if used < CAPACITY => {
                self.high.store(used + 1, Ordering::Release);
                used
            }
            None => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        };
        Self::fill(&self.slots[index], e);
        true
    }
}

#[cfg(any(target_vendor = "apple", windows, test))]
/// Record a loaded module. A repeat of one already recorded is a no-op, so an
/// install-time snapshot and the notifications that replay the same images agree.
/// Returns `false` when the module could not be recorded (no size, or a full
/// table).
pub(crate) fn insert(base: usize, size: usize, code_id: &str, name: &str) -> bool {
    if size == 0 {
        return false;
    }
    let e = bound(base, size, code_id, name);
    TABLE.lock();
    let ok = TABLE.open.load(Ordering::Acquire) && TABLE.insert_locked(&e);
    TABLE.unlock();
    ok
}

#[cfg(any(target_vendor = "apple", windows, test))]
/// Forget the module loaded at `base` (an unload notice).
pub(crate) fn remove(base: usize) {
    TABLE.lock();
    for slot in &TABLE.slots[..TABLE.used()] {
        if Table::live(slot) && slot.base.load(Ordering::Relaxed) == base {
            Table::free(slot);
        }
    }
    TABLE.unlock();
}

/// Start accepting changes (see [`clear`]).
pub(crate) fn open() {
    TABLE.lock();
    TABLE.open.store(true, Ordering::Release);
    TABLE.unlock();
}

/// Forget everything, and refuse changes until [`open`].
pub(crate) fn clear() {
    TABLE.lock();
    TABLE.open.store(false, Ordering::Release);
    for slot in &TABLE.slots[..TABLE.used()] {
        if Table::live(slot) {
            Table::free(slot);
        }
    }
    TABLE.unlock();
}

/// The modules to hold, bounded and sorted by base, each with a mark for "already
/// in the table". Built before the lock is taken: it allocates.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn prepare(modules: &[(usize, usize, String, String)]) -> Vec<(Entry<'_>, bool)> {
    let mut wanted: Vec<(Entry<'_>, bool)> = modules
        .iter()
        .filter(|(_, size, _, _)| *size != 0)
        .map(|(base, size, id, name)| (bound(*base, *size, id, name), false))
        .collect();
    wanted.sort_by_key(|(e, _)| e.base);
    wanted
}

/// Lock held. Make the table hold exactly `wanted`: what is no longer loaded is
/// dropped first, so its room and address range can be reused, then what is new is
/// added. Allocates nothing. Returns how many did not fit.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn replace_locked(wanted: &mut [(Entry<'_>, bool)]) -> usize {
    for slot in &TABLE.slots[..TABLE.used()] {
        if !Table::live(slot) {
            continue;
        }
        let base = slot.base.load(Ordering::Relaxed);
        let first = wanted.partition_point(|(e, _)| e.base < base);
        // Unchanged: keep it, and there is nothing to add for it.
        let kept = wanted[first..]
            .iter_mut()
            .take_while(|(e, _)| e.base == base)
            .find(|(e, _)| Table::same(slot, e));
        match kept {
            Some((_, present)) => *present = true,
            None => Table::free(slot),
        }
    }
    wanted
        .iter()
        .filter(|(e, present)| !present && !TABLE.insert_locked(e))
        .count()
}

/// The table's generation: it moves with every change to a slot.
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn generation() -> u64 {
    TABLE.generation.load(Ordering::Acquire)
}

/// Make the table hold exactly `modules`, provided nothing else changed it since
/// it was at `generation`, it is open and `live()` still holds (all checked under
/// the lock).
/// The caller reads the list OUTSIDE the lock, because reading it can wait on the
/// loader (which a thread inside a library constructor holds, and that thread may
/// itself be waiting for this lock); `None` means it must read again.
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn apply_if_unchanged(
    generation: u64,
    modules: &[(usize, usize, String, String)],
    live: impl FnOnce() -> bool,
) -> Option<usize> {
    let mut wanted = prepare(modules);
    TABLE.lock();
    let applied = (TABLE.generation.load(Ordering::Acquire) == generation
        && TABLE.open.load(Ordering::Acquire)
        && live())
    .then(|| replace_locked(&mut wanted));
    TABLE.unlock();
    applied
}

/// [`apply_if_unchanged`] with nothing to race, for tests.
#[cfg(test)]
pub(crate) fn replace_with(modules: &[(usize, usize, String, String)]) -> usize {
    apply_if_unchanged(generation(), modules, || true).unwrap()
}

/// In a `fork` child the lock may have been held by a thread that does not exist
/// there. Nothing else is shared with a thread that could be mid-write.
#[cfg(unix)]
pub(crate) fn fork_child() {
    TABLE.lock.store(false, Ordering::Release);
}

/// The generation to pass to [`mark_written`] once a file rendered from the table
/// as of now is on disk. Read BEFORE rendering: a change made meanwhile then
/// leaves the file marked stale, never fresh.
pub(crate) fn generation_now() -> u64 {
    TABLE.generation.load(Ordering::Acquire)
}

/// Note that the module file on disk holds the table as of `generation`.
pub(crate) fn mark_written(generation: u64) {
    TABLE
        .written
        .store(generation.wrapping_add(1), Ordering::Release);
}

/// Whether the table has changed since the module file was written, so that the
/// handler has something new to put in it. Async-signal-safe (two atomic loads):
/// it keeps a fault that the host then recovers from, or any fault in a process
/// that has loaded nothing since install, from rewriting the file.
pub(crate) fn changed_since_written() -> bool {
    TABLE.generation.load(Ordering::Acquire).wrapping_add(1)
        != TABLE.written.load(Ordering::Acquire)
}

/// How many modules did not fit since the process started.
#[allow(dead_code)]
pub(crate) fn dropped() -> usize {
    TABLE.dropped.load(Ordering::Relaxed)
}

/// The recorded modules, as `(base, size, code_id, name)`. Allocates: tests and
/// diagnostics, never the handler.
#[allow(dead_code)]
pub(crate) fn entries() -> Vec<(usize, usize, String, String)> {
    let mut out = Vec::new();
    read_all(|base, size, id, name| {
        out.push((
            base,
            size,
            String::from_utf8_lossy(id).into_owned(),
            String::from_utf8_lossy(name).into_owned(),
        ));
    });
    out
}

/// Call `f(base, size, id, name)` for every slot that reads back consistently.
/// Lock-free, allocation-free and bounded: safe in a signal handler.
fn read_all(mut f: impl FnMut(usize, usize, &[u8], &[u8])) {
    let mut name = [0u8; NAME_MAX];
    let mut id = [0u8; ID_MAX];
    for slot in &TABLE.slots[..TABLE.used()] {
        let before = slot.seq.load(Ordering::Acquire);
        if before & 1 == 1 {
            continue;
        }
        let size = slot.size.load(Ordering::Acquire);
        if size == 0 {
            continue;
        }
        let base = slot.base.load(Ordering::Relaxed);
        let name_len = (slot.name_len.load(Ordering::Relaxed) as usize).min(NAME_MAX);
        let id_len = (slot.id_len.load(Ordering::Relaxed) as usize).min(ID_MAX);
        for (d, s) in name[..name_len].iter_mut().zip(&slot.name) {
            *d = s.load(Ordering::Relaxed);
        }
        for (d, s) in id[..id_len].iter_mut().zip(&slot.id) {
            *d = s.load(Ordering::Relaxed);
        }
        core::sync::atomic::fence(Ordering::Acquire);
        if slot.seq.load(Ordering::Relaxed) != before {
            continue;
        }
        f(base, size, &id[..id_len], &name[..name_len]);
    }
}

/// A fixed buffer as a `fmt::Write`; an overflow is an error, never a panic.
struct Buf<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> fmt::Write for Buf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len.checked_add(s.len()).ok_or(fmt::Error)?;
        self.bytes
            .get_mut(self.len..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// Size of the piece [`render_with`] hands to its sink at most.
pub(crate) const CHUNK: usize = 2048;

/// Stream the table as the body of `crash_modules.bgsfile` through `out`, in
/// pieces of a few KiB, with a buffer of the caller's own (the handler passes a
/// static one: it can be on a signal stack with little room). Async-signal-safe:
/// atomics, a small stack line buffer, `chunk` and `out`.
///
/// Each line is the one [`bugsee_evidence::format::modules::line`] renders, the
/// format recovery reads. A name is always UTF-8 ([`cut`] keeps characters whole);
/// one that somehow is not is written as `?`, so a line is never lost to it.
pub(crate) fn render_with(chunk: &mut [u8; CHUNK], mut out: impl FnMut(&[u8])) {
    let mut filled = 0usize;
    read_all(|base, size, id, name| {
        let mut line = Buf::<LINE_MAX> {
            bytes: [0; LINE_MAX],
            len: 0,
        };
        let id = core::str::from_utf8(id).unwrap_or("");
        let name = core::str::from_utf8(name).unwrap_or("?");
        if bugsee_evidence::format::modules::line(&mut line, base, size, id, name).is_err() {
            return;
        }
        if filled + line.len > CHUNK {
            out(&chunk[..filled]);
            filled = 0;
        }
        chunk[filled..filled + line.len].copy_from_slice(&line.bytes[..line.len]);
        filled += line.len;
    });
    if filled > 0 {
        out(&chunk[..filled]);
    }
}

/// [`render_with`] on a buffer of its own, for ordinary context.
pub(crate) fn render(out: impl FnMut(&[u8])) {
    render_with(&mut [0; CHUNK], out);
}

/// Whether the table holds anything the handler would write.
#[cfg(test)]
pub(crate) fn is_empty() -> bool {
    let mut any = false;
    read_all(|_, _, _, _| any = true);
    !any
}

/// The path of a file next to the marker, as the handler builds it without
/// allocating: the marker's directory (up to and including the last separator),
/// then `name` and `suffix`. `path` is the NUL-terminated marker path. Returns
/// `false`, leaving `out` unusable, when it does not fit.
pub(crate) fn sibling_path<C: Copy + From<u8> + PartialEq>(
    path: &[C],
    separators: &[u8],
    name: &str,
    suffix: &str,
    out: &mut [C],
) -> bool {
    let nul = C::from(0);
    let len = path.iter().position(|c| *c == nul).unwrap_or(path.len());
    let dir = path[..len]
        .iter()
        .rposition(|c| separators.iter().any(|s| *c == C::from(*s)))
        .map_or(0, |i| i + 1);
    let total = dir + name.len() + suffix.len();
    if total + 1 > out.len() {
        return false;
    }
    out[..dir].copy_from_slice(&path[..dir]);
    for (o, b) in out[dir..total]
        .iter_mut()
        .zip(name.bytes().chain(suffix.bytes()))
    {
        *o = C::from(b);
    }
    out[total] = nul;
    true
}

/// Test support: the table is process-global, so tests that use it take this.
#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    fn guard() -> std::sync::MutexGuard<'static, ()> {
        let g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear();
        open();
        g
    }

    fn names() -> Vec<String> {
        let mut v: Vec<String> = entries().into_iter().map(|e| e.3).collect();
        v.sort();
        v
    }

    fn body() -> String {
        let mut s = Vec::new();
        render(|b| s.extend_from_slice(b));
        String::from_utf8(s).unwrap()
    }

    #[test]
    fn a_late_module_is_recorded_and_rendered_like_the_install_time_ones() {
        let _g = guard();
        assert!(insert(0x1000, 0x500, "aabb", "libearly.so"));
        assert!(insert(0x9000, 0x100, "", "liblate.so"));
        let text = body();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.sort();
        assert_eq!(
            lines,
            ["1000\t500\taabb\tlibearly.so", "9000\t100\t\tliblate.so"]
        );
        // Byte for byte what the install-time writer produces.
        let want =
            bugsee_evidence::store::render_modules_line(0x1000, 0x500, "aabb", "libearly.so");
        assert!(text.contains(&want));
    }

    #[test]
    fn inserting_the_same_module_twice_keeps_one() {
        let _g = guard();
        assert!(insert(0x1000, 0x500, "aa", "a.so"));
        assert!(insert(0x1000, 0x500, "aa", "a.so"));
        assert_eq!(entries().len(), 1);
    }

    #[test]
    fn an_unloaded_module_is_removed_and_its_room_reused() {
        let _g = guard();
        insert(0x1000, 0x500, "", "a.so");
        insert(0x9000, 0x500, "", "b.so");
        remove(0x1000);
        assert_eq!(names(), ["b.so"]);
        let used = TABLE.used();
        insert(0x20000, 0x500, "", "c.so");
        assert_eq!(names(), ["b.so", "c.so"]);
        // Reuse put it in the freed slot, not past the old end.
        assert_eq!(TABLE.used(), used);
    }

    #[test]
    fn a_module_loaded_over_a_stale_one_evicts_it() {
        let _g = guard();
        insert(0x1000, 0x500, "old", "old.so");
        // The same base, whatever its size.
        insert(0x1000, 0x300, "new", "new.so");
        assert_eq!(names(), ["new.so"]);
        // A neighbour that merely touches is kept.
        insert(0x1300, 0x100, "", "next.so");
        assert_eq!(names(), ["new.so", "next.so"]);
    }

    #[test]
    fn an_overlapping_module_evicts_only_where_ranges_are_exact() {
        let _g = guard();
        insert(0x1000, 0x500, "old", "old.so");
        insert(0x1200, 0x800, "new", "new.so");
        if OVERLAP_EVICTS {
            assert_eq!(names(), ["new.so"]);
        } else {
            assert_eq!(names(), ["new.so", "old.so"]);
        }
    }

    #[test]
    fn replace_with_drops_what_left_and_adds_what_arrived() {
        let _g = guard();
        insert(0x1000, 0x100, "", "gone.so");
        insert(0x2000, 0x100, "", "stays.so");
        let missed = replace_with(&[
            (0x2000, 0x100, String::new(), "stays.so".into()),
            (0x3000, 0x100, String::new(), "new.so".into()),
        ]);
        assert_eq!(missed, 0);
        assert_eq!(names(), ["new.so", "stays.so"]);
    }

    #[test]
    fn a_full_table_drops_the_newcomer_and_keeps_what_it_has() {
        let _g = guard();
        let before = dropped();
        for i in 0..CAPACITY {
            assert!(insert(0x1000 * (i + 1), 0x800, "", "m.so"));
        }
        assert!(!insert(0x1000 * (CAPACITY + 5), 0x800, "", "late.so"));
        assert_eq!(dropped(), before + 1);
        assert_eq!(entries().len(), CAPACITY);
        assert!(!names().contains(&"late.so".to_string()));
        // An unload makes room again.
        remove(0x1000);
        assert!(insert(0x1000 * (CAPACITY + 5), 0x800, "", "late.so"));
        // And a full replacement reports what did not fit.
        let many: Vec<_> = (0..CAPACITY + 3)
            .map(|i| (0x1000 * (i + 1), 0x800, String::new(), "n.so".to_string()))
            .collect();
        assert_eq!(replace_with(&many), 3);
    }

    #[test]
    fn bounds_cut_a_name_at_a_character_and_leave_out_an_oversize_id() {
        let _g = guard();
        let long = "é".repeat(NAME_MAX); // 2 bytes each
        insert(0x1000, 0x100, &"f".repeat(ID_MAX + 1), &long);
        let e = entries();
        assert_eq!(e[0].2, "");
        assert_eq!(e[0].3.len(), NAME_MAX);
        assert!(e[0].3.chars().all(|c| c == 'é'));
        let ok = "f".repeat(ID_MAX);
        insert(0x9000, 0x100, &ok, "x.so");
        assert!(entries().iter().any(|e| e.2 == ok));
    }

    #[test]
    fn a_slot_a_writer_left_half_written_is_skipped_not_waited_for() {
        let _g = guard();
        insert(0x1000, 0x100, "", "ok.so");
        insert(0x9000, 0x100, "", "torn.so");
        // Simulate a writer that died between its two sequence bumps.
        TABLE.slots[1].seq.fetch_add(1, Ordering::Release);
        assert_eq!(names(), ["ok.so"]);
        // The slot is reused later: it must come out readable (even), not with its
        // parity inverted.
        remove(0x9000);
        insert(0xa000, 0x100, "", "again.so");
        assert_eq!(names(), ["again.so", "ok.so"]);
        assert_eq!(TABLE.slots[1].seq.load(Ordering::Relaxed) & 1, 0);
    }

    #[test]
    fn nothing_without_a_size_but_a_base_of_zero_is_a_module() {
        let _g = guard();
        assert!(!insert(0x1000, 0, "", "a"));
        assert!(is_empty());
        // A non-PIE executable is loaded at 0.
        assert!(insert(0, 0x4000, "", "main"));
        assert_eq!(names(), ["main"]);
        remove(0);
        assert!(is_empty());
    }

    #[test]
    fn a_closed_table_refuses_changes_until_it_is_opened_again() {
        let _g = guard();
        insert(0x1000, 0x100, "", "a.so");
        clear();
        assert!(!insert(0x2000, 0x100, "", "late.so"));
        assert!(is_empty());
        open();
        assert!(insert(0x2000, 0x100, "", "late.so"));
    }

    #[test]
    fn a_list_read_before_another_writer_changed_the_table_is_not_applied() {
        let _g = guard();
        let seen = generation();
        insert(0x1000, 0x100, "", "a.so");
        let stale = [(0x9000, 0x100, String::new(), "stale.so".to_string())];
        assert_eq!(apply_if_unchanged(seen, &stale, || true), None);
        assert_eq!(names(), ["a.so"]);
        // Nor when it is no longer wanted.
        assert_eq!(apply_if_unchanged(generation(), &stale, || false), None);
        assert_eq!(apply_if_unchanged(generation(), &stale, || true), Some(0));
        assert_eq!(names(), ["stale.so"]);
    }

    #[test]
    fn the_written_file_goes_stale_with_any_change_including_one_half_done() {
        let _g = guard();
        insert(0x1000, 0x100, "", "a.so");
        mark_written(generation_now());
        assert!(!changed_since_written());
        insert(0x2000, 0x100, "", "b.so");
        assert!(changed_since_written());
        // A file rendered while a writer was between `begin` and `publish` is
        // marked with the generation read then; the publish moves it on.
        let slot = &TABLE.slots[TABLE.used() - 1];
        let during = {
            let even = Table::begin(slot);
            let g = generation_now();
            Table::publish(slot, even);
            g
        };
        mark_written(during);
        assert!(changed_since_written());
    }

    #[cfg(unix)]
    #[test]
    fn a_fork_child_can_write_though_the_lock_was_held_by_a_thread_it_does_not_have() {
        let _g = guard();
        TABLE.lock();
        fork_child();
        assert!(insert(0x1000, 0x100, "", "a.so"));
    }

    #[test]
    fn a_reader_racing_writers_never_sees_a_torn_entry() {
        let _g = guard();
        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|sc| {
            sc.spawn(|| {
                let mut i = 1usize;
                while !stop.load(Ordering::Relaxed) {
                    // The id and name are functions of the base, so a torn read
                    // shows as a mismatch.
                    let base = 0x1000 * (i % 64 + 1);
                    let tag = format!("{base:x}");
                    insert(base, 0x800, &tag.repeat(3), &tag.repeat(5));
                    remove(0x1000 * ((i + 7) % 64 + 1));
                    i += 1;
                }
            });
            for _ in 0..2000 {
                for (base, size, id, name) in entries() {
                    let tag = format!("{base:x}");
                    assert_eq!(size, 0x800);
                    assert_eq!(id, tag.repeat(3));
                    assert_eq!(name, tag.repeat(5));
                }
            }
            stop.store(true, Ordering::Relaxed);
        });
    }

    #[test]
    fn many_lines_are_split_into_whole_lines() {
        let _g = guard();
        for i in 0..200 {
            insert(
                0x10000 * (i + 1),
                0x8000,
                "00112233445566778899",
                "libsomething.so",
            );
        }
        let mut pieces = 0;
        let mut text = String::new();
        render(|b| {
            pieces += 1;
            let s = std::str::from_utf8(b).unwrap();
            assert!(s.ends_with('\n'));
            text.push_str(s);
        });
        assert!(pieces > 1);
        assert_eq!(text.lines().count(), 200);
    }

    #[test]
    fn the_sibling_path_replaces_the_file_name() {
        let mut out = [0u8; 64];
        assert!(sibling_path(
            b"/data/gen/crash/crash_info.bgsfile\0",
            b"/",
            "crash_modules.bgsfile",
            ".tmp",
            &mut out
        ));
        assert_eq!(
            &out[..out.iter().position(|b| *b == 0).unwrap()],
            b"/data/gen/crash/crash_modules.bgsfile.tmp"
        );
        // No directory: the bare name.
        assert!(sibling_path(b"marker\0", b"/", "m", "", &mut out));
        assert_eq!(&out[..2], b"m\0");
        // Too small to fit.
        let mut tiny = [0u8; 8];
        assert!(!sibling_path(
            b"/a/b\0",
            b"/",
            "crash_modules.bgsfile",
            "",
            &mut tiny
        ));
        // UTF-16, both separators.
        let w: Vec<u16> = "C:\\d\\crash_info.bgsfile\0".encode_utf16().collect();
        let mut out16 = [0u16; 64];
        assert!(sibling_path(&w, b"\\/", "m", ".tmp", &mut out16));
        let s: String =
            String::from_utf16(&out16[..out16.iter().position(|b| *b == 0).unwrap()]).unwrap();
        assert_eq!(s, "C:\\d\\m.tmp");
    }
}
