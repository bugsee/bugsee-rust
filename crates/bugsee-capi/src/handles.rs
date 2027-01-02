//! The handles the SDK validates on every use (reports, spans, entries and
//! transport requests). A handle is a token, never an address: a slot number and
//! the generation of the slot, looked up in one table for all four kinds, so that
//! a released handle and a handle of another kind are both recognised. Options
//! handles are plain memory and are not in it.
//!
//! The functions that hand these handles out are not built yet; what they will
//! stand on is here and tested.

// Used by the tests only until the first function that creates a handle lands.
#![cfg_attr(not(test), allow(dead_code))]

use std::any::Any;
use std::collections::VecDeque;

use bugsee_core::fork::{fork_epoch, install_fork_hook, ForkMutex};

/// What a handle stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Report,
    Span,
    Entry,
    Request,
}

/// How a slot and its generation are packed into a pointer-sized token.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Layout {
    /// Bits of the token that name the slot.
    index_bits: u32,
    /// Added to the slot number, so that no token is a small number.
    base: u64,
    /// Bits set in every token.
    tag: u64,
    /// Bits of the generation, which counts the releases of a slot.
    generation_bits: u32,
}

/// 64-bit targets: bit 62 set and bit 63 clear (the token is a positive `int64_t`
/// whose top 16 bits are not zero), a 32-bit generation and 24 bits of slot.
pub(crate) const WIDE: Layout = Layout {
    index_bits: 24,
    base: 0,
    tag: 1 << 62,
    generation_bits: 32,
};

/// 32-bit targets: a 16-bit generation above 16 bits of slot, which starts at
/// 4096 so that the token is at least that.
pub(crate) const NARROW: Layout = Layout {
    index_bits: 16,
    base: 4096,
    tag: 0,
    generation_bits: 16,
};

#[cfg(target_pointer_width = "64")]
pub(crate) const NATIVE: Layout = WIDE;
#[cfg(not(target_pointer_width = "64"))]
pub(crate) const NATIVE: Layout = NARROW;

impl Layout {
    const fn generation_mask(self) -> u64 {
        (1 << self.generation_bits) - 1
    }

    /// The most slots there can be.
    const fn capacity(self) -> u64 {
        (1 << self.index_bits) - self.base
    }

    fn encode(self, index: u32, generation: u32) -> u64 {
        self.tag | (u64::from(generation) << self.index_bits) | (u64::from(index) + self.base)
    }

    /// The slot and generation of `token`, `None` for a value this layout never
    /// produces.
    fn decode(self, token: u64) -> Option<(u32, u32)> {
        let index = (token & ((1 << self.index_bits) - 1)).checked_sub(self.base)?;
        let generation = (token >> self.index_bits) & self.generation_mask();
        let (index, generation) = (u32::try_from(index).ok()?, u32::try_from(generation).ok()?);
        (self.encode(index, generation) == token).then_some((index, generation))
    }
}

struct Slot<T> {
    generation: u32,
    value: Option<(Kind, T)>,
}

/// A table of live values named by tokens.
pub(crate) struct Table<T> {
    layout: Layout,
    slots: Vec<Slot<T>>,
    /// Released slots, reused oldest first, so that a slot rests as long as it can.
    free: VecDeque<u32>,
    epoch: u64,
}

impl<T> Table<T> {
    pub(crate) const fn new(layout: Layout) -> Self {
        Table {
            layout,
            slots: Vec::new(),
            free: VecDeque::new(),
            epoch: 0,
        }
    }

    /// Takes the value in and returns its token; gives the value back if the
    /// table is full or there is no memory for it.
    pub(crate) fn insert(&mut self, kind: Kind, value: T) -> Result<u64, T> {
        let index = match self.free.pop_front() {
            Some(index) => index,
            None => {
                let index = self.slots.len() as u64;
                if index >= self.layout.capacity()
                    || self.slots.try_reserve(1).is_err()
                    // Room for every slot in the free list, so a release never allocates.
                    || self
                        .free
                        .try_reserve(self.slots.len() + 1)
                        .is_err()
                {
                    return Err(value);
                }
                self.slots.push(Slot {
                    generation: 0,
                    value: None,
                });
                index as u32
            }
        };
        let slot = &mut self.slots[index as usize];
        slot.value = Some((kind, value));
        Ok(self.layout.encode(index, slot.generation))
    }

    fn slot(&mut self, token: u64, kind: Kind) -> Option<(u32, &mut Slot<T>)> {
        let (index, generation) = self.layout.decode(token)?;
        let slot = self.slots.get_mut(index as usize)?;
        let live = slot.generation == generation && matches!(slot.value, Some((k, _)) if k == kind);
        live.then_some((index, slot))
    }

    /// The value `token` names, if it is live and of `kind`.
    pub(crate) fn get_mut(&mut self, token: u64, kind: Kind) -> Option<&mut T> {
        let (_, slot) = self.slot(token, kind)?;
        slot.value.as_mut().map(|(_, v)| v)
    }

    /// Releases `token` and returns its value.
    pub(crate) fn remove(&mut self, token: u64, kind: Kind) -> Option<T> {
        let mask = self.layout.generation_mask();
        let (index, slot) = self.slot(token, kind)?;
        let (_, value) = slot.value.take()?;
        slot.generation = (u64::from(slot.generation).wrapping_add(1) & mask) as u32;
        self.free.push_back(index);
        Some(value)
    }

    /// In a forked child every handle made in the parent is invalid. The values
    /// are left as they are: dropping one could wait for a thread of the parent's.
    fn forget_parent(&mut self, epoch: u64) {
        if self.epoch == epoch {
            return;
        }
        self.epoch = epoch;
        let mask = self.layout.generation_mask();
        for (index, slot) in self.slots.iter_mut().enumerate() {
            if let Some(value) = slot.value.take() {
                std::mem::forget(value);
                slot.generation = (u64::from(slot.generation).wrapping_add(1) & mask) as u32;
                self.free.push_back(index as u32);
            }
        }
    }
}

type Object = Box<dyn Any + Send>;

/// The table of the process. A leaf lock of the fork protocol: nothing else may
/// be locked while it is held.
static HANDLES: ForkMutex<Table<Object>> = ForkMutex::new(|| Table::new(NATIVE));

fn with_table<R>(body: impl FnOnce(&mut Table<Object>) -> R) -> R {
    install_fork_hook();
    let mut table = HANDLES.lock();
    table.forget_parent(fork_epoch());
    body(&mut table)
}

/// A new handle for `value`, `None` when no more can be made.
pub(crate) fn insert<T: Any + Send>(kind: Kind, value: T) -> Option<usize> {
    let value: Object = Box::new(value);
    // A refused value is dropped here, outside the lock.
    let token = with_table(|t| t.insert(kind, value)).ok()?;
    // The native layout never needs more bits than a pointer has.
    Some(token as usize)
}

/// Runs `body` on the value of `handle`, `None` if the handle is not a live one of
/// this kind. `body` runs under the table's lock: it copies or edits, and takes
/// no lock and calls no host.
pub(crate) fn with<T: Any + Send, R>(
    kind: Kind,
    handle: usize,
    body: impl FnOnce(&mut T) -> R,
) -> Option<R> {
    with_table(|t| {
        t.get_mut(handle as u64, kind)
            .and_then(|v| v.downcast_mut::<T>())
            .map(body)
    })
}

/// Releases `handle` and returns its value, which the caller drops.
pub(crate) fn remove<T: Any + Send>(kind: Kind, handle: usize) -> Option<Box<T>> {
    with_table(|t| {
        // The type is checked before the release, so a mix-up releases nothing.
        t.get_mut(handle as u64, kind)?.downcast_ref::<T>()?;
        t.remove(handle as u64, kind)
    })?
    .downcast::<T>()
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KINDS: [Kind; 4] = [Kind::Report, Kind::Span, Kind::Entry, Kind::Request];

    fn token_rules(layout: Layout, token: u64) {
        assert!(token >= 4096, "{token:#x}");
        if layout.tag != 0 {
            assert_ne!(token >> 48, 0, "{token:#x}");
            assert_eq!(token >> 63, 0, "{token:#x}");
        } else {
            assert!(token <= u64::from(u32::MAX), "{token:#x}");
        }
    }

    #[test]
    fn a_handle_is_good_until_it_is_released() {
        for layout in [WIDE, NARROW] {
            let mut t = Table::new(layout);
            let h = t.insert(Kind::Report, 1).unwrap();
            token_rules(layout, h);
            assert_eq!(t.get_mut(h, Kind::Report), Some(&mut 1));
            for other in [Kind::Span, Kind::Entry, Kind::Request] {
                assert_eq!(t.get_mut(h, other), None);
                assert_eq!(t.remove(h, other), None);
            }
            assert_eq!(t.remove(h, Kind::Report), Some(1));
            assert_eq!(t.get_mut(h, Kind::Report), None);
            assert_eq!(t.remove(h, Kind::Report), None);
            let next = t.insert(Kind::Report, 2).unwrap();
            assert_ne!(next, h);
            assert_eq!(t.get_mut(h, Kind::Report), None);
        }
    }

    #[test]
    fn made_up_values_name_nothing() {
        for layout in [WIDE, NARROW] {
            let mut t = Table::new(layout);
            let h = t.insert(Kind::Span, 7).unwrap();
            for bad in [
                0,
                1,
                4095,
                h + 1,
                h ^ (1 << layout.index_bits),
                h | (1 << 63),
                h ^ (1 << 62),
                h | (1 << 61),
                u64::MAX,
            ] {
                assert_eq!(t.get_mut(bad, Kind::Span), None, "{bad:#x}");
            }
            assert_eq!(t.get_mut(h, Kind::Span), Some(&mut 7));
        }
    }

    /// A stale handle is missed only once the slot has been reused as often as
    /// the generation counts: 65536 times on a 32-bit target.
    #[test]
    fn the_narrow_generation_reaches_65536() {
        let mut t = Table::new(NARROW);
        let stale = t.insert(Kind::Report, 0u32).unwrap();
        t.remove(stale, Kind::Report);
        for i in 1..65536u32 {
            let h = t.insert(Kind::Report, i).unwrap();
            token_rules(NARROW, h);
            assert_ne!(h, stale, "after {i} reuses");
            assert_eq!(t.get_mut(stale, Kind::Report), None);
            t.remove(h, Kind::Report);
        }
        let wrapped = t.insert(Kind::Report, 1).unwrap();
        assert_eq!(wrapped, stale);
    }

    #[test]
    fn a_released_slot_rests_while_others_are_free() {
        let mut t = Table::new(NARROW);
        let a = t.insert(Kind::Report, 1).unwrap();
        let b = t.insert(Kind::Report, 2).unwrap();
        t.remove(a, Kind::Report);
        t.remove(b, Kind::Report);
        let c = t.insert(Kind::Report, 3).unwrap();
        assert_eq!(NARROW.decode(c).unwrap().0, NARROW.decode(a).unwrap().0);
    }

    #[test]
    fn the_table_has_an_end() {
        let tiny = Layout {
            index_bits: 13,
            ..NARROW
        };
        let mut t = Table::new(tiny);
        let mut all = Vec::new();
        while let Ok(h) = t.insert(Kind::Entry, ()) {
            all.push(h);
        }
        assert_eq!(all.len() as u64, tiny.capacity());
        t.remove(all[0], Kind::Entry);
        assert!(t.insert(Kind::Entry, ()).is_ok());
    }

    #[test]
    fn a_forked_child_has_none_of_the_parents_handles() {
        let mut t = Table::new(WIDE);
        let h = t.insert(Kind::Request, 5).unwrap();
        t.forget_parent(0);
        assert_eq!(t.get_mut(h, Kind::Request), Some(&mut 5));
        t.forget_parent(1);
        assert_eq!(t.get_mut(h, Kind::Request), None);
        let own = t.insert(Kind::Request, 6).unwrap();
        t.forget_parent(1);
        assert_eq!(t.get_mut(own, Kind::Request), Some(&mut 6));
    }

    #[cfg(unix)]
    #[test]
    fn fork_makes_the_handles_invalid_in_the_child() {
        let h = insert(Kind::Span, 11u8).unwrap();
        // SAFETY: the child only calls the table, whose lock takes part in the
        // fork protocol, and `_exit`.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let gone = with(Kind::Span, h, |_: &mut u8| ()).is_none();
            // SAFETY: ends the child at once.
            unsafe { libc::_exit(if gone { 0 } else { 1 }) };
        }
        let mut status = 0;
        // SAFETY: waits for the child made above.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert_eq!(status, 0);
        assert_eq!(remove::<u8>(Kind::Span, h), Some(Box::new(11)));
    }

    /// A million create, use and release cycles over a changing set of live
    /// handles: every stale token is refused for every kind, every live one
    /// answers with its own value.
    #[test]
    fn stale_handle_fuzz() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut live: Vec<(usize, Kind, u64)> = Vec::new();
        let mut stale: VecDeque<(usize, Kind)> = VecDeque::new();
        for cycle in 0..1_000_000u64 {
            let kind = KINDS[(random() % 4) as usize];
            let h = insert(kind, cycle).expect("the table has room");
            assert!(h >= 4096);
            live.push((h, kind, cycle));

            let (h, kind, value) = live[(random() % live.len() as u64) as usize];
            assert_eq!(with(kind, h, |v: &mut u64| *v), Some(value));
            let wrong = KINDS[(kind as usize + 1 + (random() % 3) as usize) % 4];
            assert_eq!(with(wrong, h, |v: &mut u64| *v), None);
            if let Some(&(old, old_kind)) = stale.get((random() % 512) as usize) {
                assert_eq!(with(old_kind, old, |v: &mut u64| *v), None, "cycle {cycle}");
                assert_eq!(remove::<u64>(old_kind, old), None);
            }

            while live.len() > (random() % 64) as usize {
                let i = (random() % live.len() as u64) as usize;
                let (h, kind, value) = live.swap_remove(i);
                assert_eq!(remove::<u64>(kind, h), Some(Box::new(value)));
                stale.push_front((h, kind));
                stale.truncate(512);
            }
        }
        for (h, kind, value) in live {
            assert_eq!(remove::<u64>(kind, h), Some(Box::new(value)));
        }
    }

    #[test]
    fn a_value_of_another_type_is_not_released() {
        let h = insert(Kind::Entry, 1u16).unwrap();
        assert_eq!(remove::<String>(Kind::Entry, h), None);
        assert_eq!(remove::<u16>(Kind::Entry, h), Some(Box::new(1)));
    }
}
