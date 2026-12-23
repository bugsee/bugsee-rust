//! Byte renderers of the crash evidence files: the writing counterpart of
//! [`parse`](crate::parse), defined once.
//!
//! Class S (crash time): everything here is `core`-only and allocation-free, so
//! the in-process handler can format into a fixed stack buffer
//! ([`ByteWriter`]) and then write it with its own raw syscall. The renderers
//! never panic: every access is bounds-checked with a non-panicking form and
//! output that does not fit the buffer is truncated, never an error.
//!
//! The exception is [`modules::line`], which is class N (install time) and
//! writes to any [`core::fmt::Write`]; it still uses `core` only.

#![forbid(unsafe_code)]

/// Capacity of a [`ByteWriter`]. The crash-info header (signal, code, address,
/// time and one frame) is well under this; sized as the handler's stack budget
/// requires, so it must not grow.
pub const CAPACITY: usize = 160;

/// A small stack-only formatter: no heap, no locks, async-signal-safe.
///
/// Bytes past [`CAPACITY`] are dropped.
pub struct ByteWriter {
    buf: [u8; CAPACITY],
    len: usize,
}

impl Default for ByteWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl ByteWriter {
    pub const fn new() -> Self {
        ByteWriter {
            buf: [0; CAPACITY],
            len: 0,
        }
    }

    /// The bytes written so far.
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    /// Append one byte (dropped when the buffer is full).
    pub fn byte(&mut self, b: u8) {
        if let Some(slot) = self.buf.get_mut(self.len) {
            *slot = b;
            self.len += 1;
        }
    }

    /// Append raw bytes.
    pub fn s(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.byte(b);
        }
    }

    /// Append a signed decimal.
    #[inline(never)]
    pub fn dec(&mut self, v: i64) {
        // Work in unsigned magnitude so `i64::MIN` (whose negation overflows) is
        // handled correctly: `(v as u64).wrapping_neg()` is the two's-complement
        // magnitude for any negative `v`, including `i64::MIN`.
        let mut m: u64 = if v < 0 {
            self.byte(b'-');
            (v as u64).wrapping_neg()
        } else {
            v as u64
        };
        if m == 0 {
            self.byte(b'0');
            return;
        }
        let mut tmp = [0u8; 20];
        let mut n = 0;
        while m > 0 {
            if let Some(slot) = tmp.get_mut(n) {
                *slot = b'0' + (m % 10) as u8;
            }
            m /= 10;
            n += 1;
        }
        while n > 0 {
            n -= 1;
            self.byte(tmp.get(n).copied().unwrap_or(b'0'));
        }
    }

    /// Append lowercase hex with no prefix and no leading zeros (`0` for zero).
    #[inline(never)]
    pub fn hex(&mut self, mut v: usize) {
        if v == 0 {
            self.byte(b'0');
            return;
        }
        let mut tmp = [0u8; 16];
        let mut n = 0;
        while v > 0 {
            let d = (v & 0xf) as u8;
            if let Some(slot) = tmp.get_mut(n) {
                *slot = if d < 10 { b'0' + d } else { b'a' + d - 10 };
            }
            v >>= 4;
            n += 1;
        }
        while n > 0 {
            n -= 1;
            self.byte(tmp.get(n).copied().unwrap_or(b'0'));
        }
    }
}

/// `crash_info.bgsfile`: the `key=value` crash-info marker.
pub mod crash_info {
    use super::ByteWriter;

    // `header` and `frame` are `inline(always)` and `dec`/`hex` are
    // `inline(never)` on purpose: that reproduces the stack frames the handler
    // had when this code lived in `bugsee-native`, so in optimised builds the
    // formatter adds nothing to the small-alternate-stack budget (an unoptimised
    // build keeps a few tens of bytes more for the inlined arguments).

    /// The guaranteed header: signal, code, fault address and crash time
    /// (epoch ms), then, when `pc` is non-zero, the interrupted instruction as
    /// the first `frame=` line.
    #[inline(always)]
    pub fn header(w: &mut ByteWriter, signo: i32, code: i32, addr: usize, time_ms: i64, pc: usize) {
        w.s(b"signal=");
        w.dec(signo as i64);
        w.s(b"\ncode=");
        w.dec(code as i64);
        w.s(b"\naddress=0x");
        w.hex(addr);
        w.s(b"\ntime=");
        w.dec(time_ms);
        w.byte(b'\n');
        if pc != 0 {
            frame(w, pc);
        }
    }

    /// One `frame=0x<pc>` line.
    #[inline(always)]
    pub fn frame(w: &mut ByteWriter, pc: usize) {
        w.s(b"frame=0x");
        w.hex(pc);
        w.byte(b'\n');
    }

    /// `cxx_type=<name>\n`: the thrown type of an uncaught C++ exception, as the
    /// runtime spells it (MSVC's decorated form, e.g. `.?AVruntime_error@std@@`).
    /// See [`text_line`].
    pub fn cxx_type(w: &mut ByteWriter, name: &[u8]) {
        text_line(w, b"cxx_type=", name);
    }

    /// `cxx_what=<text>\n`: the message of an uncaught C++ exception (its
    /// `what()` text). See [`text_line`].
    pub fn cxx_what(w: &mut ByteWriter, text: &[u8]) {
        text_line(w, b"cxx_what=", text);
    }

    /// One `key=value\n` line whose value is text of the host's making.
    ///
    /// What is written is always valid UTF-8 on a single line, whatever the host
    /// put in memory: control bytes (newlines included) become spaces, so a value
    /// can never end its line early or start another one; a byte sequence that is
    /// not UTF-8 (text in an ANSI code page, a name cut by a stale pointer) becomes
    /// `?` for each invalid piece; and a value that does not fit is cut at a character
    /// boundary, never inside a character, so the line always fits the buffer
    /// **with its newline**. A value stops at its first NUL.
    pub fn text_line(w: &mut ByteWriter, key: &[u8], value: &[u8]) {
        w.s(key);
        let mut room = super::CAPACITY
            .saturating_sub(w.as_bytes().len())
            .saturating_sub(1);
        let mut rest = value;
        'value: while !rest.is_empty() {
            let (valid, bad) = match core::str::from_utf8(rest) {
                Ok(text) => (text, None),
                Err(e) => {
                    let upto = e.valid_up_to();
                    let text = core::str::from_utf8(rest.get(..upto).unwrap_or(&[])).unwrap_or("");
                    (text, Some((upto, e.error_len())))
                }
            };
            for c in valid.chars() {
                let n = c.len_utf8();
                if c == '\0' || n > room {
                    break 'value;
                }
                room -= n;
                if c.is_ascii_control() {
                    w.byte(b' ');
                } else {
                    let mut buf = [0u8; 4];
                    w.s(c.encode_utf8(&mut buf).as_bytes());
                }
            }
            match bad {
                // An incomplete character at the very end: dropped.
                None | Some((_, None)) => break,
                Some((upto, Some(len))) => {
                    if room == 0 {
                        break;
                    }
                    room -= 1;
                    w.byte(b'?');
                    rest = rest.get(upto.saturating_add(len)..).unwrap_or(&[]);
                }
            }
        }
        w.byte(b'\n');
    }
}

/// The dump levels (#17-D6), as recorded in `crash_done.bgsmeta` and as the
/// recovering process's own setting. The on-disk spelling (`level=`) is defined
/// here once; [`parse`](crate::parse) reads it back through [`DumpLevel::from_name`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DumpLevel {
    /// No dump of any kind.
    Off,
    /// Frames, thread names, exception record and module list; nothing from
    /// memory is uploaded. The default.
    #[default]
    Minimal,
    /// The small minidump with stack memory, uploaded.
    Stacks,
}

impl DumpLevel {
    /// The value after `level=`.
    pub const fn as_str(self) -> &'static str {
        match self {
            DumpLevel::Off => "off",
            DumpLevel::Minimal => "minimal",
            DumpLevel::Stacks => "stacks",
        }
    }

    /// The level spelled `name`, `None` if it is not one.
    pub fn from_name(name: &str) -> Option<DumpLevel> {
        match name {
            "off" => Some(DumpLevel::Off),
            "minimal" => Some(DumpLevel::Minimal),
            "stacks" => Some(DumpLevel::Stacks),
            _ => None,
        }
    }
}

/// `crash_done.bgsmeta`: names the writer of a dump directory and the level it
/// actually used.
pub mod crash_done {
    use super::{ByteWriter, DumpLevel};

    /// `claimant=<name>\nlevel=<level>\n`. A claimant longer than
    /// [`crate::layout::CLAIMANT_MAX_LEN`] is truncated by the buffer (callers
    /// validate it with [`crate::layout::is_claimant`]).
    pub fn render(w: &mut ByteWriter, claimant: &str, level: DumpLevel) {
        w.s(b"claimant=");
        w.s(claimant.as_bytes());
        w.s(b"\nlevel=");
        w.s(level.as_str().as_bytes());
        w.byte(b'\n');
    }
}

/// The record a dump writer keeps in `dump_claim.bgsmeta`, **after** the locked
/// byte: the lock is on byte 0, and on Windows a byte-range lock is mandatory, so
/// a record at offset 0 could not be read by recovery while the writer holds it.
pub mod claimant {
    use super::ByteWriter;

    /// Offset of the record in `dump_claim.bgsmeta`. Everything before it is
    /// reserved (it holds the lock byte).
    pub const RECORD_OFFSET: u64 = 64;

    /// `claimant=<name>\ntime=<epoch ms>\n`.
    pub fn render(w: &mut ByteWriter, claimant: &str, time_ms: i64) {
        w.s(b"claimant=");
        w.s(claimant.as_bytes());
        w.s(b"\ntime=");
        w.dec(time_ms);
        w.byte(b'\n');
    }
}

/// `crash_modules.bgsfile`: the install-time module map.
pub mod modules {
    use core::fmt::{self, Write};

    /// One `<base_hex>\t<size_hex>\t<code_id>\t<name>\n` line. Class N: it takes
    /// any [`core::fmt::Write`], since a module name has no fixed bound.
    pub fn line(
        out: &mut impl Write,
        base: usize,
        size: usize,
        code_id: &str,
        name: &str,
    ) -> fmt::Result {
        writeln!(out, "{base:x}\t{size:x}\t{code_id}\t{name}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::{parse_crash_info, parse_modules};
    use proptest::prelude::*;

    fn text(w: &ByteWriter) -> &str {
        core::str::from_utf8(w.as_bytes()).unwrap()
    }

    #[test]
    fn crash_done_and_claimant_records() {
        let mut w = ByteWriter::new();
        crash_done::render(&mut w, "monitor", DumpLevel::Stacks);
        assert_eq!(text(&w), "claimant=monitor\nlevel=stacks\n");
        let mut w = ByteWriter::new();
        claimant::render(&mut w, "wer", 1_700_000_000_123);
        assert_eq!(text(&w), "claimant=wer\ntime=1700000000123\n");
        // The longest claimant still fits the buffer whole.
        let long = "x".repeat(crate::layout::CLAIMANT_MAX_LEN);
        let mut w = ByteWriter::new();
        crash_done::render(&mut w, &long, DumpLevel::Minimal);
        assert!(text(&w).ends_with("level=minimal\n"));
        assert!(text(&w).contains(&long));
    }

    #[test]
    fn dump_levels_round_trip_and_default_to_minimal() {
        for l in [DumpLevel::Off, DumpLevel::Minimal, DumpLevel::Stacks] {
            assert_eq!(DumpLevel::from_name(l.as_str()), Some(l));
        }
        assert_eq!(DumpLevel::from_name("full"), None);
        assert_eq!(DumpLevel::from_name("Stacks"), None);
        assert_eq!(DumpLevel::default(), DumpLevel::Minimal);
    }

    #[test]
    fn header_matches_the_wire_format() {
        let mut w = ByteWriter::new();
        crash_info::header(&mut w, 11, 1, 0xdead_beef, 1_700_000_000_123, 0x1000);
        assert_eq!(
            text(&w),
            "signal=11\ncode=1\naddress=0xdeadbeef\ntime=1700000000123\nframe=0x1000\n"
        );
    }

    #[test]
    fn text_lines_cannot_forge_lines_and_always_end_in_a_newline() {
        let mut w = ByteWriter::new();
        crash_info::cxx_what(&mut w, b"a\nsignal=9\r\x01b\x7f");
        assert_eq!(text(&w), "cxx_what=a signal=9  b \n");
        let mut w = ByteWriter::new();
        crash_info::cxx_type(&mut w, b"ab\0cd");
        assert_eq!(text(&w), "cxx_type=ab\n");
        // The longest value is cut to fit with its terminator.
        let mut w = ByteWriter::new();
        crash_info::cxx_what(&mut w, &[b'x'; 400]);
        assert_eq!(w.as_bytes().len(), CAPACITY);
        assert!(text(&w).ends_with("x\n"));
        // Valid UTF-8 passes through.
        let mut w = ByteWriter::new();
        crash_info::cxx_what(&mut w, "café".as_bytes());
        assert_eq!(text(&w), "cxx_what=café\n");
    }

    #[test]
    fn text_lines_are_always_valid_utf8_cut_at_a_character() {
        // A value that overruns the buffer in the middle of a 3-byte character.
        let long = "日本語".repeat(60);
        let mut w = ByteWriter::new();
        crash_info::cxx_what(&mut w, long.as_bytes());
        let line = text(&w);
        assert!(line.ends_with("本\n") && line.len() <= CAPACITY, "{line:?}");
        assert!(line.len() > CAPACITY - 4, "{}", line.len());
        // Text in an ANSI code page, a stray continuation byte, a truncated
        // sequence at the end, and the bytes of a surrogate.
        for (value, want) in [
            (&b"\xe9chec"[..], "cxx_what=?chec\n"),
            (&b"a\x80b"[..], "cxx_what=a?b\n"),
            (&b"ab\xe6\x97"[..], "cxx_what=ab\n"),
            (&b"a\xed\xa0\x80b"[..], "cxx_what=a???b\n"),
            (&b"\xff\xff"[..], "cxx_what=??\n"),
        ] {
            let mut w = ByteWriter::new();
            crash_info::cxx_what(&mut w, value);
            assert_eq!(text(&w), want, "{value:x?}");
        }
        // Whatever the bytes, the line is text and ends in its newline.
        for seed in 0u32..200 {
            let mut x = seed.wrapping_mul(2654435761);
            let value: Vec<u8> = (0..300)
                .map(|_| {
                    x = x.wrapping_mul(1664525).wrapping_add(1013904223);
                    (x >> 24) as u8
                })
                .collect();
            let mut w = ByteWriter::new();
            crash_info::cxx_what(&mut w, &value);
            let line = text(&w);
            assert!(
                line.ends_with('\n') && line.matches('\n').count() == 1,
                "{seed}"
            );
        }
        // A writer that already holds text keeps its newline.
        let mut w = ByteWriter::new();
        w.s(&[b'x'; 100]);
        crash_info::cxx_type(&mut w, &[b'y'; 200]);
        assert_eq!(w.as_bytes().len(), CAPACITY);
        assert!(text(&w).ends_with("y\n"));
    }

    #[test]
    fn header_without_pc_has_no_frame() {
        let mut w = ByteWriter::new();
        crash_info::header(&mut w, 6, 0, 0, 0, 0);
        assert_eq!(text(&w), "signal=6\ncode=0\naddress=0x0\ntime=0\n");
    }

    #[test]
    fn the_longest_header_fits_without_truncation() {
        let mut w = ByteWriter::new();
        crash_info::header(&mut w, i32::MIN, i32::MIN, usize::MAX, i64::MIN, usize::MAX);
        assert!(w.as_bytes().len() < CAPACITY);
        assert!(text(&w).ends_with(&format!("frame=0x{:x}\n", usize::MAX)));
    }

    #[test]
    fn extremes_and_truncation() {
        let mut w = ByteWriter::new();
        w.dec(i64::MIN);
        w.byte(b' ');
        w.dec(i64::MAX);
        w.byte(b' ');
        w.hex(usize::MAX);
        assert_eq!(
            text(&w),
            format!("{} {} {:x}", i64::MIN, i64::MAX, usize::MAX)
        );
        let mut w = ByteWriter::new();
        w.s(&[b'x'; CAPACITY + 10]);
        assert_eq!(w.as_bytes().len(), CAPACITY);
    }

    #[test]
    fn a_number_cut_off_by_a_full_buffer_is_a_prefix() {
        let mut w = ByteWriter::default();
        w.s(&[b'x'; CAPACITY - 3]);
        w.dec(1_234_567);
        assert_eq!(w.as_bytes().len(), CAPACITY);
        assert!(text(&w).ends_with("123"));
    }

    proptest! {
        #[test]
        fn crash_info_roundtrip(
            signo in any::<i32>(),
            code in any::<i32>(),
            addr in any::<usize>(),
            time in any::<i64>(),
            pc in any::<usize>(),
            frames in proptest::collection::vec(any::<usize>(), 0..8),
        ) {
            let mut out = std::string::String::new();
            let mut w = ByteWriter::new();
            crash_info::header(&mut w, signo, code, addr, time, pc);
            out.push_str(text(&w));
            let mut expected = std::vec::Vec::new();
            if pc != 0 {
                expected.push(pc);
            }
            for &f in &frames {
                let mut w = ByteWriter::new();
                crash_info::frame(&mut w, f);
                out.push_str(text(&w));
                expected.push(f);
            }
            let info = parse_crash_info(&out);
            prop_assert_eq!(info.number, signo);
            prop_assert_eq!(info.code, code);
            prop_assert_eq!(info.addr, format!("0x{addr:x}"));
            prop_assert_eq!(info.time, time);
            prop_assert_eq!(info.frames, expected);
        }

        #[test]
        fn modules_roundtrip(
            base in any::<usize>(),
            size in any::<usize>(),
            code_id in "[0-9a-f]{0,40}",
            name in "[A-Za-z0-9_. :\\\\/-]{1,200}",
        ) {
            let mut out = std::string::String::new();
            modules::line(&mut out, base, size, &code_id, &name).unwrap();
            let parsed = parse_modules(&out);
            prop_assert_eq!(parsed.len(), 1);
            prop_assert_eq!(parsed[0].base, base);
            prop_assert_eq!(parsed[0].size, size);
            prop_assert_eq!(&parsed[0].code_id, &code_id);
            prop_assert_eq!(&parsed[0].name, &name);
        }
    }
}
