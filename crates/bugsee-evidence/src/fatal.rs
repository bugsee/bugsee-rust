//! The stored evidence of a fatal report a host made: an error it caught that
//! is about to end its process, kept as bytes until the report can be built.
//!
//! One file holds one call: a fixed header of [`HEADER_LEN`] bytes, then the
//! document as the host gave it (or, for a document over [`MAX_DOCUMENT`] bytes,
//! its first [`MAX_CUT_TEXT`] bytes). Integers are little-endian.
//!
//! | offset | size | field |
//! |---|---|---|
//! | 0 | 8 | magic `BGSFATAL` |
//! | 8 | 2 | version, [`VERSION`] |
//! | 10 | 2 | header length; the payload starts here |
//! | 12 | 4 | FNV-1a of the header, this field read as zero |
//! | 16 | 4 | flags: 1 the document was cut, 2 written by a fork child |
//! | 20 | 4 | pid |
//! | 24 | 8 | id of the calling thread |
//! | 32 | 8 | wall-clock time, epoch milliseconds |
//! | 40 | 8 | time on the clock named at 48, milliseconds |
//! | 48 | 1 | clock kind: 1 boot, 2 tick, 3 wall |
//! | 49 | 1 | length of the boot id |
//! | 50 | 2 | zero |
//! | 52 | 4 | parent pid (fork child) |
//! | 56 | 8 | wall-clock time of the fork (fork child) |
//! | 64 | 8 | payload length |
//! | 72 | 8 | length of the document the host gave |
//! | 80 | 64 | boot id, zero padded |
//! | 144 | 16 | zero |
//!
//! The magic, the two fields at 8 and 10 and the checksum keep their places in
//! every version, and no version's header is longer than [`MAX_HEADER_LEN`], so
//! that damage is told from a newer format.
//!
//! The payload has no checksum and the file is not synced: it survives the death
//! of the process, not of the machine. After a power loss a whole-looking file
//! may hold zeros, which the reader files as text.
//!
//! A write cut off at any byte is visible: before the end of the header there is
//! no evidence ([`Invalid::Incomplete`]), after it [`Record::complete`] is
//! `false`. A header length damaged to point past the end of the file cannot be
//! told from such a cut, and reads as one.
//!
//! Fields may be appended to the header within one version: a reader skips to the
//! payload by the stored header length.
//!
//! [`encode_header`] and [`looks_like_object`] are for the dying thread: `core`
//! only, no allocation, no lock, no thread-local storage, no panic.

#![forbid(unsafe_code)]

use crate::bootclock::ClockKind;

/// The first bytes of an evidence file.
pub const MAGIC: [u8; 8] = *b"BGSFATAL";
/// The format version written.
pub const VERSION: u16 = 1;
/// Bytes of the header written.
pub const HEADER_LEN: usize = 160;
/// The largest header a reader accepts.
pub const MAX_HEADER_LEN: usize = 4096;
/// The largest document stored whole.
pub const MAX_DOCUMENT: usize = 8 * 1024 * 1024;
/// Bytes kept of a document over [`MAX_DOCUMENT`].
pub const MAX_CUT_TEXT: usize = 64 * 1024;
/// The most a reader ever needs of one evidence file.
pub const MAX_FILE: usize = MAX_HEADER_LEN + MAX_DOCUMENT;

const BOOT_ID_MAX: usize = 64;
const FLAG_CUT: u32 = 1;
const FLAG_FORKED: u32 = 2;
const CHECKSUM_AT: usize = 12;

/// What the writer knows about the call, apart from the document.
#[derive(Clone, Copy, Debug)]
pub struct Stamp<'a> {
    pub pid: u32,
    pub thread_id: u64,
    /// Epoch milliseconds: the report's time when the document has none.
    pub wall_ms: i64,
    /// The clock `clock_ms` was read on.
    pub clock: ClockKind,
    /// Of this boot, for [`ClockKind::Boot`]; empty otherwise. At most 64 bytes
    /// are stored.
    pub boot_id: &'a [u8],
    pub clock_ms: u64,
    /// In a fork child: the parent's pid and the wall-clock time of the fork.
    pub fork: Option<(u32, i64)>,
}

/// The header for `document`, and the part of `document` to write after it.
pub fn encode_header<'d>(stamp: &Stamp<'_>, document: &'d [u8]) -> ([u8; HEADER_LEN], &'d [u8]) {
    let cut = document.len() > MAX_DOCUMENT;
    let payload = match document.get(..MAX_CUT_TEXT) {
        Some(head) if cut => head,
        _ => document,
    };
    let mut flags = if cut { FLAG_CUT } else { 0 };
    let (parent_pid, fork_wall_ms) = match stamp.fork {
        Some(fork) => {
            flags |= FLAG_FORKED;
            fork
        }
        None => (0, 0),
    };
    let clock: u8 = match stamp.clock {
        ClockKind::Boot => 1,
        ClockKind::Tick => 2,
        ClockKind::Wall => 3,
    };
    let boot_len = stamp.boot_id.len().min(BOOT_ID_MAX);

    let mut h = [0u8; HEADER_LEN];
    put(&mut h, 0, &MAGIC);
    put(&mut h, 8, &VERSION.to_le_bytes());
    put(&mut h, 10, &(HEADER_LEN as u16).to_le_bytes());
    put(&mut h, 16, &flags.to_le_bytes());
    put(&mut h, 20, &stamp.pid.to_le_bytes());
    put(&mut h, 24, &stamp.thread_id.to_le_bytes());
    put(&mut h, 32, &stamp.wall_ms.to_le_bytes());
    put(&mut h, 40, &stamp.clock_ms.to_le_bytes());
    put(&mut h, 48, &[clock, boot_len as u8]);
    put(&mut h, 52, &parent_pid.to_le_bytes());
    put(&mut h, 56, &fork_wall_ms.to_le_bytes());
    put(&mut h, 64, &(payload.len() as u64).to_le_bytes());
    put(&mut h, 72, &(document.len() as u64).to_le_bytes());
    put(&mut h, 80, stamp.boot_id.get(..boot_len).unwrap_or(&[]));
    let sum = checksum(&h);
    put(&mut h, CHECKSUM_AT, &sum.to_le_bytes());
    (h, payload)
}

/// Copy `bytes` to `at`, dropping what does not fit: no panicking path.
fn put(buf: &mut [u8], at: usize, bytes: &[u8]) {
    for (slot, b) in buf.iter_mut().skip(at).zip(bytes) {
        *slot = *b;
    }
}

/// FNV-1a over the header with the checksum field read as zero.
fn checksum(header: &[u8]) -> u32 {
    header
        .iter()
        .enumerate()
        .fold(0x811c_9dc5u32, |sum, (i, b)| {
            let b = if (CHECKSUM_AT..CHECKSUM_AT + 4).contains(&i) {
                0
            } else {
                *b
            };
            (sum ^ u32::from(b)).wrapping_mul(0x0100_0193)
        })
}

/// Whether the first byte that is not JSON white space is `{`: all the fatal
/// call can say about a document without parsing it.
pub fn looks_like_object(document: &[u8]) -> bool {
    document
        .iter()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        == Some(&b'{')
}

/// Why bytes are not an evidence file this reader can read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Invalid {
    /// Cut off before the end of the header.
    Incomplete,
    /// Not an evidence file, or a damaged header.
    NotEvidence,
    /// Written by a version this reader does not know.
    UnknownVersion(u16),
}

/// A parsed evidence file.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Record<'a> {
    pub stamp: Stamp<'a>,
    /// What is stored of the document.
    pub payload: &'a [u8],
    /// Bytes of the document the host gave.
    pub document_len: u64,
    /// The document was over [`MAX_DOCUMENT`]: `payload` is only its head.
    pub cut: bool,
    /// `payload` is everything the header declares. `false` for a write that did
    /// not finish.
    pub complete: bool,
}

/// Read an evidence file. Never panics, whatever the bytes.
pub fn parse(file: &[u8]) -> Result<Record<'_>, Invalid> {
    let magic_len = file.len().min(MAGIC.len());
    if file.get(..magic_len) != MAGIC.get(..magic_len) {
        return Err(Invalid::NotEvidence);
    }
    let version = u16::from_le_bytes(take(file, 8)?);
    let header_len = usize::from(u16::from_le_bytes(take(file, 10)?));
    if !(CHECKSUM_AT + 4..=MAX_HEADER_LEN).contains(&header_len) {
        return Err(Invalid::NotEvidence);
    }
    let header = file.get(..header_len).ok_or(Invalid::Incomplete)?;
    if u32::from_le_bytes(take(header, CHECKSUM_AT)?) != checksum(header) {
        return Err(Invalid::NotEvidence);
    }
    if version != VERSION {
        return Err(Invalid::UnknownVersion(version));
    }
    if header_len < HEADER_LEN {
        return Err(Invalid::NotEvidence);
    }
    let flags = u32::from_le_bytes(take(header, 16)?);
    let [clock, boot_len] = take(header, 48)?;
    let clock = match clock {
        1 => ClockKind::Boot,
        2 => ClockKind::Tick,
        3 => ClockKind::Wall,
        _ => return Err(Invalid::NotEvidence),
    };
    let boot_len = usize::from(boot_len).min(BOOT_ID_MAX);
    let fork = if flags & FLAG_FORKED != 0 {
        Some((
            u32::from_le_bytes(take(header, 52)?),
            i64::from_le_bytes(take(header, 56)?),
        ))
    } else {
        None
    };
    let declared = u64::from_le_bytes(take(header, 64)?);
    // No writer declares more than it may store.
    if declared > MAX_DOCUMENT as u64 {
        return Err(Invalid::NotEvidence);
    }
    let declared = declared as usize;
    let rest = file.get(header_len..).unwrap_or(&[]);
    let payload = rest.get(..declared).unwrap_or(rest);
    Ok(Record {
        stamp: Stamp {
            pid: u32::from_le_bytes(take(header, 20)?),
            thread_id: u64::from_le_bytes(take(header, 24)?),
            wall_ms: i64::from_le_bytes(take(header, 32)?),
            clock,
            boot_id: header.get(80..80 + boot_len).unwrap_or(&[]),
            clock_ms: u64::from_le_bytes(take(header, 40)?),
            fork,
        },
        payload,
        document_len: u64::from_le_bytes(take(header, 72)?),
        cut: flags & FLAG_CUT != 0,
        complete: payload.len() == declared,
    })
}

fn take<const N: usize>(bytes: &[u8], at: usize) -> Result<[u8; N], Invalid> {
    bytes
        .get(at..)
        .and_then(|b| b.first_chunk::<N>())
        .copied()
        .ok_or(Invalid::Incomplete)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp() -> Stamp<'static> {
        Stamp {
            pid: 42,
            thread_id: 0x1122_3344_5566,
            wall_ms: 1_766_400_412_345,
            clock: ClockKind::Boot,
            boot_id: b"0a1b-2c3d",
            clock_ms: 99,
            fork: None,
        }
    }

    fn file(stamp: &Stamp<'_>, document: &[u8]) -> Vec<u8> {
        let (header, payload) = encode_header(stamp, document);
        [&header[..], payload].concat()
    }

    #[test]
    fn round_trips() {
        for fork in [None, Some((7, -3))] {
            let mut s = stamp();
            s.fork = fork;
            let bytes = file(&s, b"{\"a\":1}");
            let r = parse(&bytes).unwrap();
            assert_eq!(r.payload, b"{\"a\":1}");
            assert_eq!(r.document_len, 7);
            assert!(r.complete && !r.cut);
            assert_eq!(r.stamp.pid, 42);
            assert_eq!(r.stamp.thread_id, 0x1122_3344_5566);
            assert_eq!(r.stamp.wall_ms, 1_766_400_412_345);
            assert_eq!(r.stamp.clock, ClockKind::Boot);
            assert_eq!(r.stamp.boot_id, b"0a1b-2c3d");
            assert_eq!(r.stamp.clock_ms, 99);
            assert_eq!(r.stamp.fork, fork);
        }
    }

    /// The layout is a contract between two runs of possibly different builds.
    #[test]
    fn layout_is_fixed() {
        let mut s = stamp();
        s.fork = Some((0x0a0b_0c0d, 0x1112_1314_1516_1718));
        s.thread_id = 0x2122_2324_2526_2728;
        s.wall_ms = 0x3132_3334_3536_3738;
        s.clock_ms = 0x4142_4344_4546_4748;
        let (h, _) = encode_header(&s, b"{}");
        let mut expected = [0u8; HEADER_LEN];
        expected[..12].copy_from_slice(b"BGSFATAL\x01\x00\xa0\x00");
        expected[16] = 2;
        expected[20] = 42;
        expected[24..32].copy_from_slice(&[0x28, 0x27, 0x26, 0x25, 0x24, 0x23, 0x22, 0x21]);
        expected[32..40].copy_from_slice(&[0x38, 0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31]);
        expected[40..48].copy_from_slice(&[0x48, 0x47, 0x46, 0x45, 0x44, 0x43, 0x42, 0x41]);
        expected[48] = 1;
        expected[49] = 9;
        expected[52..56].copy_from_slice(&[0x0d, 0x0c, 0x0b, 0x0a]);
        expected[56..64].copy_from_slice(&[0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11]);
        expected[64] = 2;
        expected[72] = 2;
        expected[80..89].copy_from_slice(b"0a1b-2c3d");
        let sum = checksum(&expected);
        expected[12..16].copy_from_slice(&sum.to_le_bytes());
        assert_eq!(h, expected);
    }

    #[test]
    fn every_cut_is_visible() {
        let bytes = file(&stamp(), b"{\"exception\":{}}");
        for len in 0..bytes.len() {
            match parse(&bytes[..len]) {
                Err(e) => {
                    assert!(len < HEADER_LEN, "{len}: {e:?}");
                    assert_eq!(e, Invalid::Incomplete, "{len}");
                }
                Ok(r) => {
                    assert!(len >= HEADER_LEN);
                    assert!(!r.complete, "{len}");
                    assert_eq!(r.payload, &bytes[HEADER_LEN..len]);
                }
            }
        }
        assert!(parse(&bytes).unwrap().complete);
    }

    #[test]
    fn damaged_headers_are_refused() {
        let good = file(&stamp(), b"{}");
        for at in 0..HEADER_LEN {
            let mut bad = good.clone();
            bad[at] ^= 0x40;
            // A length past the end of this short file is all a reader can see.
            let expected = if at == 10 {
                Invalid::Incomplete
            } else {
                Invalid::NotEvidence
            };
            assert_eq!(parse(&bad).unwrap_err(), expected, "byte {at}");
        }
        assert_eq!(parse(b"{}").unwrap_err(), Invalid::NotEvidence);
        // A version byte damaged, not a newer format.
        let mut damaged = good.clone();
        damaged[8] = 2;
        assert_eq!(parse(&damaged).unwrap_err(), Invalid::NotEvidence);
        let mut newer = damaged;
        let sum = checksum(&newer[..HEADER_LEN]);
        newer[CHECKSUM_AT..CHECKSUM_AT + 4].copy_from_slice(&sum.to_le_bytes());
        assert_eq!(parse(&newer).unwrap_err(), Invalid::UnknownVersion(2));
    }

    /// A header a later build extended: skipped by its length.
    #[test]
    fn a_longer_header_is_read() {
        let (h, payload) = encode_header(&stamp(), b"{}");
        let mut longer = h.to_vec();
        longer.extend_from_slice(&[7; 16]);
        longer[10..12].copy_from_slice(&((HEADER_LEN + 16) as u16).to_le_bytes());
        let sum = checksum(&longer);
        longer[CHECKSUM_AT..CHECKSUM_AT + 4].copy_from_slice(&sum.to_le_bytes());
        longer.extend_from_slice(payload);
        let r = parse(&longer).unwrap();
        assert_eq!(r.payload, b"{}");
        assert!(r.complete);
    }

    #[test]
    fn trailing_bytes_are_ignored() {
        let mut bytes = file(&stamp(), b"{}");
        bytes.extend_from_slice(b"junk");
        assert_eq!(parse(&bytes).unwrap().payload, b"{}");
    }

    #[test]
    fn an_oversize_document_is_cut() {
        let document = vec![b'x'; MAX_DOCUMENT + 1];
        let bytes = file(&stamp(), &document);
        let r = parse(&bytes).unwrap();
        assert!(r.cut && r.complete);
        assert_eq!(r.payload.len(), MAX_CUT_TEXT);
        assert_eq!(r.document_len, MAX_DOCUMENT as u64 + 1);
        let whole = vec![b'x'; MAX_DOCUMENT];
        let (_, payload) = encode_header(&stamp(), &whole);
        assert_eq!(payload.len(), MAX_DOCUMENT);
    }

    #[test]
    fn a_long_boot_id_is_cut() {
        let mut s = stamp();
        s.boot_id = &[b'a'; 100];
        assert_eq!(parse(&file(&s, b"")).unwrap().stamp.boot_id.len(), 64);
    }

    #[test]
    fn object_test_looks_past_white_space_only() {
        assert!(looks_like_object(b" \t\r\n{ broken"));
        for not in [&b""[..], b"  ", b"[1]", b"\"{\"", b"\xef\xbb\xbf{}", b"x{"] {
            assert!(!looks_like_object(not), "{not:?}");
        }
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..600)) {
            let _ = parse(&bytes);
            let mut magic = MAGIC.to_vec();
            magic.extend_from_slice(&[1, 0]);
            magic.extend_from_slice(&bytes);
            let _ = parse(&magic);
        }
    }
}
