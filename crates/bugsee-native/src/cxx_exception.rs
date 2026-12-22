//
//  cxx_exception.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The type and message of an uncaught MSVC C++ exception (`0xE06D7363`), read
//! from the exception record at crash time.
//!
//! `RaiseException` carries a thrown C++ object in the record's parameters:
//!
//! | index | meaning |
//! |---|---|
//! | 0 | magic (`0x19930520`, or a later revision of it) |
//! | 1 | the thrown object |
//! | 2 | its `ThrowInfo` |
//! | 3 | the image base (64-bit only: the `ThrowInfo` holds image-relative offsets) |
//!
//! `ThrowInfo` -> `CatchableTypeArray` -> `CatchableType` (the thrown type first,
//! then its bases) -> `TypeDescriptor`, whose name is the decorated type name.
//! The message is `what()` of a `std::exception`, found by naming that base among
//! the catchable types, or the string itself for a thrown C string.
//!
//! Class S: this runs in the exception filter, so it allocates nothing, takes no
//! lock and calls nothing the faulting thread could be holding. Every pointer
//! comes out of the host's own memory and is not trusted: every read goes through
//! [`Memory`], whose Windows implementation is `ReadProcessMemory` on the current
//! process (it reports an unreadable address instead of faulting), reads never
//! cross a page they do not need, the number of reads, the catchable types visited
//! and the bytes of each name are bounded, and nothing is indexed without `get`.
//! Anything that does not read back as the documented layout yields nothing.
//!
//! The layout parsing is generic over [`Memory`] and [`Layout`], so it is tested
//! with synthetic memory on every host, 32-bit layout included.

// Only Windows reads a live process; every host tests the parsing.
#![cfg_attr(not(windows), allow(dead_code))]

use core::cell::Cell;

/// `ExceptionCode` of an MSVC C++ exception.
pub(crate) const CXX_EXCEPTION_CODE: u32 = 0xE06D_7363;

/// Most bytes of the type name kept (the decorated spelling).
pub(crate) const TYPE_MAX: usize = 96;
/// Most bytes of the message kept.
pub(crate) const WHAT_MAX: usize = 128;
/// Most catchable types examined (a class hierarchy is a handful deep).
const MAX_CATCHABLE: u32 = 16;
/// Most reads of the host's memory for one exception, in total.
const MAX_READS: u32 = 96;
/// Reads of a string stop at page boundaries: the bytes after a boundary may not
/// be mapped, and the string need not extend into them.
const PAGE: u64 = 4096;

/// What the runtime's `std::exception` base is called in a type descriptor.
const STD_EXCEPTION: &[u8] = b".?AVexception@std@@";
/// A thrown C string: the object is the pointer to its characters.
const C_STRINGS: [&[u8]; 4] = [b".PEBD", b".PEAD", b".PBD", b".PAD"];

/// How a process lays the structures out.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Layout {
    /// 8 for a 64-bit process (image-relative offsets, the base in parameter 3),
    /// 4 for a 32-bit one (the offsets are addresses).
    pub pointer_size: u8,
}

impl Layout {
    /// The layout of this process.
    pub(crate) const NATIVE: Layout = Layout {
        pointer_size: if cfg!(target_pointer_width = "64") {
            8
        } else {
            4
        },
    };
}

/// Fault-safe reads of the process's own memory.
pub(crate) trait Memory {
    /// Fill `out` from `addr`; `false` when any of it is not readable.
    fn read(&self, addr: u64, out: &mut [u8]) -> bool;
}

/// What was read: the decorated type name and the message, each possibly absent.
pub(crate) struct CxxException {
    type_name: [u8; TYPE_MAX],
    type_len: usize,
    what: [u8; WHAT_MAX],
    what_len: usize,
}

impl CxxException {
    /// The thrown type's decorated name (e.g. `.?AVruntime_error@std@@`).
    pub(crate) fn type_name(&self) -> &[u8] {
        self.type_name.get(..self.type_len).unwrap_or(&[])
    }

    /// The `what()` text (or thrown C string), cut to [`WHAT_MAX`] bytes.
    pub(crate) fn what(&self) -> &[u8] {
        self.what.get(..self.what_len).unwrap_or(&[])
    }
}

/// [`Memory`] with the read budget applied.
struct Reader<'a, M: Memory> {
    mem: &'a M,
    left: Cell<u32>,
}

impl<M: Memory> Reader<'_, M> {
    fn read(&self, addr: u64, out: &mut [u8]) -> bool {
        match self.left.get() {
            0 => false,
            n => {
                self.left.set(n - 1);
                self.mem.read(addr, out)
            }
        }
    }

    fn u32_at(&self, addr: u64) -> Option<u32> {
        let mut b = [0u8; 4];
        self.read(addr, &mut b).then(|| u32::from_le_bytes(b))
    }

    fn pointer_at(&self, addr: u64, layout: Layout) -> Option<u64> {
        let mut b = [0u8; 8];
        let n = usize::from(layout.pointer_size);
        if !self.read(addr, b.get_mut(..n)?) {
            return None;
        }
        Some(u64::from_le_bytes(b))
    }

    /// The bytes of the NUL-terminated string at `addr`, up to `out.len()`;
    /// returns how many were read (the string cut where it could not be read).
    fn cstr(&self, mut addr: u64, out: &mut [u8]) -> usize {
        let mut n = 0;
        while n < out.len() {
            let to_page = (PAGE - addr % PAGE) as usize;
            let want = to_page.min(out.len() - n);
            let Some(dst) = out.get_mut(n..n + want) else {
                break;
            };
            if !self.read(addr, dst) {
                break;
            }
            if let Some(end) = dst.iter().position(|&b| b == 0) {
                return n + end;
            }
            n += want;
            addr = addr.wrapping_add(want as u64);
        }
        n
    }
}

fn le_u32(buf: &[u8], at: usize) -> Option<u32> {
    let b = buf.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([
        *b.first()?,
        *b.get(1)?,
        *b.get(2)?,
        *b.get(3)?,
    ]))
}

/// Read the exception whose record parameters are `params`
/// (`ExceptionInformation[..NumberParameters]`).
///
/// `None` when the record is not a C++ exception this understands, or when
/// neither the type nor a message could be read.
#[inline(never)]
pub(crate) fn read(mem: &impl Memory, layout: Layout, params: &[usize]) -> Option<CxxException> {
    const MAGICS: [u64; 4] = [0x1993_0520, 0x1993_0521, 0x1993_0522, 0x0199_4000];
    let r = Reader {
        mem,
        left: Cell::new(MAX_READS),
    };
    let param = |i: usize| params.get(i).map(|&p| p as u64);
    if !MAGICS.contains(&param(0)?) {
        return None;
    }
    let object = param(1)?;
    let throw_info = param(2)?;
    if throw_info == 0 {
        // A rethrow of nothing: there is no type to read.
        return None;
    }
    // The 64-bit structures hold offsets from the image base; the 32-bit ones,
    // addresses.
    let base = match layout.pointer_size {
        8 => match param(3)? {
            0 => return None,
            base => base,
        },
        _ => 0,
    };
    let resolve = |off: u32| base.wrapping_add(u64::from(off));
    let ptr = u64::from(layout.pointer_size);

    // ThrowInfo { attributes, unwind, forward_compat, catchable_type_array }.
    let mut throw = [0u8; 16];
    if !r.read(throw_info, &mut throw) {
        return None;
    }
    let array = resolve(le_u32(&throw, 12)?);
    if array == base {
        return None;
    }
    // CatchableTypeArray { count, types[] }.
    let count = r.u32_at(array)?.min(MAX_CATCHABLE);

    let mut out = CxxException {
        type_name: [0; TYPE_MAX],
        type_len: 0,
        what: [0; WHAT_MAX],
        what_len: 0,
    };
    for i in 0..count {
        let Some(entry) = r.u32_at(array.wrapping_add(4 + 4 * u64::from(i))) else {
            break;
        };
        // CatchableType { properties, type, this { mdisp, pdisp, vdisp }, size,
        // copy }: the type descriptor and the `this` adjustment are what matter.
        let mut ct = [0u8; 20];
        if !r.read(resolve(entry), &mut ct) {
            break;
        }
        let (Some(descriptor), Some(mdisp), Some(pdisp)) =
            (le_u32(&ct, 4), le_u32(&ct, 8), le_u32(&ct, 12))
        else {
            break;
        };
        // TypeDescriptor { vtable, spare, name[] }.
        let name_at = resolve(descriptor).wrapping_add(2 * ptr);

        let mut scratch = [0u8; 24];
        let name: &[u8] = if i == 0 {
            out.type_len = r.cstr(name_at, &mut out.type_name);
            out.type_name.get(..out.type_len).unwrap_or(&[])
        } else {
            let n = r.cstr(name_at, &mut scratch);
            scratch.get(..n).unwrap_or(&[])
        };
        if out.what_len != 0 {
            // Both are known: the type came with the first entry.
            break;
        }
        let source = if name == STD_EXCEPTION && pdisp as i32 == -1 {
            // `std::exception { vtable, what, free }`, at the base's offset in
            // the thrown object (a virtual base would need the object's vbtable;
            // none of the standard exceptions has one).
            let this = object.wrapping_add(i64::from(mdisp as i32) as u64);
            r.pointer_at(this.wrapping_add(ptr), layout)
        } else if i == 0 && C_STRINGS.contains(&name) {
            r.pointer_at(object, layout)
        } else {
            None
        };
        if let Some(text) = source.filter(|&p| p != 0) {
            out.what_len = r.cstr(text, &mut out.what);
        }
    }
    (out.type_len != 0 || out.what_len != 0).then_some(out)
}

#[cfg(windows)]
mod process {
    use super::Memory;
    use core::ffi::c_void;

    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn ReadProcessMemory(
            process: *mut c_void,
            address: *const c_void,
            buffer: *mut c_void,
            size: usize,
            read: *mut usize,
        ) -> i32;
    }

    /// The current process, read through `ReadProcessMemory`: the kernel checks
    /// the range and reports failure, where a plain load of a bad pointer would
    /// fault inside the handler. (`IsBadReadPtr` is not used: it is unreliable
    /// and swallows guard-page faults.)
    pub(crate) struct OwnProcess;

    impl Memory for OwnProcess {
        fn read(&self, addr: u64, out: &mut [u8]) -> bool {
            let Ok(addr) = usize::try_from(addr) else {
                return false;
            };
            let mut got = 0usize;
            // SAFETY: the pseudo-handle of the current process; `out` is a valid
            // buffer of `out.len()` bytes, and `ReadProcessMemory` reads only
            // from the source range it validates.
            let ok = unsafe {
                ReadProcessMemory(
                    GetCurrentProcess(),
                    addr as *const c_void,
                    out.as_mut_ptr().cast(),
                    out.len(),
                    &mut got,
                )
            };
            ok != 0 && got == out.len()
        }
    }
}

#[cfg(windows)]
pub(crate) use process::OwnProcess;

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthetic memory: a few regions, anything outside them unreadable.
    struct Fake(Vec<(u64, Vec<u8>)>);

    impl Memory for Fake {
        fn read(&self, addr: u64, out: &mut [u8]) -> bool {
            self.0.iter().any(|(start, bytes)| {
                let Some(off) = addr.checked_sub(*start) else {
                    return false;
                };
                let off = off as usize;
                match off
                    .checked_add(out.len())
                    .and_then(|end| bytes.get(off..end))
                {
                    Some(src) => {
                        out.copy_from_slice(src);
                        true
                    }
                    None => false,
                }
            })
        }
    }

    const L64: Layout = Layout { pointer_size: 8 };
    const L32: Layout = Layout { pointer_size: 4 };

    /// One thrown type of a hierarchy: its decorated name, and where its
    /// `std::exception` base sits in the object (`mdisp`, `pdisp`).
    struct Ty<'a>(&'a str, i32, i32);

    /// A whole throw, laid out the way the compiler lays it down, in one region
    /// at `at` (offsets are from `at`, the image base on 64-bit).
    struct Throw {
        mem: Fake,
        params: Vec<usize>,
        layout: Layout,
    }

    fn put(buf: &mut Vec<u8>, at: usize, bytes: &[u8]) {
        if buf.len() < at + bytes.len() {
            buf.resize(at + bytes.len(), 0);
        }
        buf[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// Where the test image sits, an address a process of that width has.
    fn image(layout: Layout) -> u64 {
        if layout.pointer_size == 8 {
            0x1_4000_0000
        } else {
            0x4000_0000
        }
    }

    /// Where the thrown object sits, outside the image.
    fn heap(layout: Layout) -> u64 {
        if layout.pointer_size == 8 {
            0x2_0000_0000
        } else {
            0x2000_0000
        }
    }

    /// `object` is the thrown object's bytes; `what` the text its `what` pointer
    /// leads to (None: a null pointer).
    fn throw(layout: Layout, types: &[Ty], object: Option<(&[u8], Option<&str>)>) -> Throw {
        let ptr = layout.pointer_size as usize;
        let at = image(layout);
        let abs = |off: usize| -> u32 {
            if ptr == 8 {
                off as u32
            } else {
                (at + off as u64) as u32
            }
        };
        let mut buf = vec![0u8; 0x1000];
        // ThrowInfo at 0x100, array at 0x200, catchable types from 0x300 (32
        // bytes each), descriptors from 0x600 (128 each), text at 0x900.
        put(&mut buf, 0x100 + 12, &abs(0x200).to_le_bytes());
        put(&mut buf, 0x200, &(types.len() as u32).to_le_bytes());
        for (i, Ty(name, mdisp, pdisp)) in types.iter().enumerate() {
            put(&mut buf, 0x204 + 4 * i, &abs(0x300 + 32 * i).to_le_bytes());
            let ct = 0x300 + 32 * i;
            put(&mut buf, ct + 4, &abs(0x600 + 128 * i).to_le_bytes());
            put(&mut buf, ct + 8, &mdisp.to_le_bytes());
            put(&mut buf, ct + 12, &pdisp.to_le_bytes());
            let mut n = name.as_bytes().to_vec();
            n.push(0);
            put(&mut buf, 0x600 + 128 * i + 2 * ptr, &n);
        }
        let mut regions = vec![];
        let mut object_at = 0;
        if let Some((bytes, what)) = object {
            let mut obj = bytes.to_vec();
            if let Some(text) = what {
                let mut t = text.as_bytes().to_vec();
                t.push(0);
                put(&mut buf, 0x900, &t);
                let p = at + 0x900;
                // The pointer to the text goes after the vtable, in the base.
                put(&mut obj, ptr, &p.to_le_bytes()[..ptr]);
            }
            object_at = heap(layout);
            regions.push((object_at, obj));
        }
        regions.push((at, buf));
        let mut params = vec![0x1993_0520, object_at as usize, (at + 0x100) as usize];
        if ptr == 8 {
            params.push(at as usize);
        }
        Throw {
            mem: Fake(regions),
            params,
            layout,
        }
    }

    fn read_throw(t: &Throw) -> Option<CxxException> {
        read(&t.mem, t.layout, &t.params)
    }

    fn texts(e: &CxxException) -> (String, String) {
        (
            String::from_utf8_lossy(e.type_name()).into_owned(),
            String::from_utf8_lossy(e.what()).into_owned(),
        )
    }

    const RUNTIME_ERROR: &str = ".?AVruntime_error@std@@";
    const EXCEPTION: &str = ".?AVexception@std@@";

    #[test]
    fn a_runtime_error_reads_back_in_both_layouts() {
        for layout in [L64, L32] {
            let ty = [Ty(RUNTIME_ERROR, 0, -1), Ty(EXCEPTION, 0, -1)];
            let t = throw(layout, &ty, Some((&[0; 24], Some("disk on fire"))));
            let e = read_throw(&t).unwrap_or_else(|| panic!("{layout:?}"));
            assert_eq!(texts(&e), (RUNTIME_ERROR.into(), "disk on fire".into()));
        }
    }

    #[test]
    fn the_base_is_found_wherever_it_sits_in_the_object() {
        // A class that derives from another base first: std::exception at +8.
        let object = {
            let mut o = vec![0u8; 32];
            let p = 0x1_4000_0000u64 + 0x900;
            o[16..24].copy_from_slice(&p.to_le_bytes());
            o
        };
        let ty = [Ty(".?AVMyError@app@@", 0, -1), Ty(EXCEPTION, 8, -1)];
        let mut t = throw(L64, &ty, Some((&object, None)));
        // Put the text where the pointer says.
        let mut text = b"from the second base\0".to_vec();
        text.resize(32, 0);
        t.mem.0[1].1[0x900..0x900 + text.len()].copy_from_slice(&text);
        let e = read_throw(&t).unwrap();
        assert_eq!(
            texts(&e),
            (".?AVMyError@app@@".into(), "from the second base".into())
        );
    }

    #[test]
    fn a_virtual_base_or_no_std_base_gives_the_type_alone() {
        let virtual_base = throw(
            L64,
            &[Ty(".?AVMyError@@", 0, -1), Ty(EXCEPTION, 0, 4)],
            Some((&[0; 24], Some("not read"))),
        );
        assert_eq!(
            texts(&read_throw(&virtual_base).unwrap()),
            (".?AVMyError@@".into(), "".into())
        );
        let unrelated = throw(
            L64,
            &[Ty(".?AVMyError@@", 0, -1)],
            Some((&[0; 24], Some("x"))),
        );
        assert_eq!(
            texts(&read_throw(&unrelated).unwrap()),
            (".?AVMyError@@".into(), "".into())
        );
    }

    #[test]
    fn a_thrown_c_string_is_its_own_message() {
        for (layout, name) in [(L64, ".PEBD"), (L32, ".PBD")] {
            let ptr = layout.pointer_size as usize;
            // The object is the pointer itself, so its first `ptr` bytes lead to
            // the text: build it with the pointer at offset 0.
            let mut t = throw(layout, &[Ty(name, 0, -1)], None);
            t.mem.0[0].1[0x900..0x907].copy_from_slice(b"oops!!\0");
            let p = (image(layout) + 0x900).to_le_bytes();
            t.mem.0.push((heap(layout), p[..ptr].to_vec()));
            t.params[1] = heap(layout) as usize;
            let e = read_throw(&t).unwrap();
            assert_eq!(texts(&e), (name.into(), "oops!!".into()));
        }
    }

    #[test]
    fn a_null_what_or_no_object_gives_the_type_alone() {
        let ty = [Ty(RUNTIME_ERROR, 0, -1), Ty(EXCEPTION, 0, -1)];
        let t = throw(L64, &ty, Some((&[0; 24], None)));
        assert_eq!(
            texts(&read_throw(&t).unwrap()),
            (RUNTIME_ERROR.into(), "".into())
        );
        let t = throw(L64, &ty, None);
        assert_eq!(
            texts(&read_throw(&t).unwrap()),
            (RUNTIME_ERROR.into(), "".into())
        );
    }

    #[test]
    fn what_that_is_not_an_exception_record_reads_nothing() {
        let ty = [Ty(RUNTIME_ERROR, 0, -1)];
        let good = throw(L64, &ty, Some((&[0; 24], Some("x"))));
        // Wrong magic, too few parameters, no ThrowInfo, no image base.
        for params in [
            vec![0x1234, good.params[1], good.params[2], good.params[3]],
            vec![],
            vec![0x1993_0520],
            vec![0x1993_0520, good.params[1], 0, good.params[3]],
            vec![0x1993_0520, good.params[1], good.params[2]],
            vec![0x1993_0520, good.params[1], good.params[2], 0],
            // A ThrowInfo that is not mapped.
            vec![0x1993_0520, good.params[1], 0xdead_0000, good.params[3]],
        ] {
            assert!(read(&good.mem, L64, &params).is_none(), "{params:x?}");
        }
        // Nothing mapped at all.
        assert!(read(&Fake(vec![]), L64, &good.params).is_none());
    }

    #[test]
    fn garbage_in_every_structure_is_survived() {
        // Corrupt one 4-byte field of the throw at a time, and then the whole
        // region with each byte value: no panic, no unbounded read.
        let ty = [Ty(RUNTIME_ERROR, 0, -1), Ty(EXCEPTION, 0, -1)];
        let t = throw(L64, &ty, Some((&[0; 24], Some("text"))));
        for off in (0..0x700).step_by(4) {
            for v in [0u32, 0xffff_ffff, 0x8000_0000, 0x7fff_f000, 1] {
                let mut bad = throw(L64, &ty, Some((&[0; 24], Some("text"))));
                bad.mem.0[1].1[off..off + 4].copy_from_slice(&v.to_le_bytes());
                let _ = read_throw(&bad);
            }
        }
        for fill in [0u8, 0x41, 0xff] {
            let mut bad = throw(L64, &ty, Some((&[0; 24], Some("text"))));
            bad.mem.0[1].1.fill(fill);
            bad.mem.0[0].1.fill(fill);
            let _ = read_throw(&bad);
        }
        let _ = read_throw(&t);
    }

    #[test]
    fn a_huge_array_count_is_cut_and_reads_are_bounded() {
        struct Counting<'a>(&'a Fake, Cell<u32>);
        impl Memory for Counting<'_> {
            fn read(&self, addr: u64, out: &mut [u8]) -> bool {
                self.1.set(self.1.get() + 1);
                self.0.read(addr, out)
            }
        }
        let ty = [Ty(RUNTIME_ERROR, 0, -1), Ty(EXCEPTION, 0, -1)];
        let mut t = throw(L64, &ty, Some((&[0; 24], Some("text"))));
        t.mem.0[1].1[0x200..0x204].copy_from_slice(&u32::MAX.to_le_bytes());
        let counting = Counting(&t.mem, Cell::new(0));
        let e = read(&counting, L64, &t.params).unwrap();
        assert_eq!(texts(&e).0, RUNTIME_ERROR);
        assert!(counting.1.get() <= MAX_READS, "{}", counting.1.get());
    }

    #[test]
    fn long_names_and_messages_are_cut_to_their_caps() {
        let long_type = format!(".?AV{}@@", "x".repeat(500));
        let ty = [Ty(&long_type, 0, -1), Ty(EXCEPTION, 0, -1)];
        let text = "m".repeat(1000);
        let mut t = throw(L64, &ty, Some((&[0; 24], None)));
        // A message longer than the region's slack: put it in its own region.
        let mut obj = vec![0u8; 24];
        obj[8..16].copy_from_slice(&0x3_0000_0000u64.to_le_bytes());
        t.mem.0[0] = (0x2_0000_0000, obj);
        let mut bytes = text.into_bytes();
        bytes.push(0);
        t.mem.0.push((0x3_0000_0000, bytes));
        // The type name overruns its 128-byte slot into the next one; it is cut
        // at TYPE_MAX regardless.
        let e = read_throw(&t).unwrap();
        assert_eq!(e.type_name().len(), TYPE_MAX);
        assert_eq!(e.what().len(), WHAT_MAX);
    }

    #[test]
    fn a_message_at_the_end_of_a_mapped_page_is_read_without_the_next_page() {
        // The text ends exactly at a page boundary with its NUL in the last
        // byte; the page after is unmapped, so a read that ignored the boundary
        // would fail the whole string.
        let ty = [Ty(RUNTIME_ERROR, 0, -1), Ty(EXCEPTION, 0, -1)];
        let mut t = throw(L64, &ty, Some((&[0; 24], None)));
        let text_at = 0x3_0000_0000u64 + PAGE - 6;
        let mut obj = vec![0u8; 24];
        obj[8..16].copy_from_slice(&text_at.to_le_bytes());
        t.mem.0[0] = (0x2_0000_0000, obj);
        t.mem.0.push((text_at, b"abcde\0".to_vec()));
        assert_eq!(texts(&read_throw(&t).unwrap()).1, "abcde");
    }
}
