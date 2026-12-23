//
//  proto.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The context channel: small, versioned, length-prefixed messages between the host
//! and its monitor.
//!
//! The host is, by definition, a process that may be damaged, so the decoder treats
//! every byte as hostile: lengths are bounded before anything is buffered, every
//! message kind has one exact payload length, text fields are fixed-width hex, an
//! unknown version or kind ends the connection, and nothing here allocates more
//! than one bounded frame. Messages carry no paths, and nothing the receiver dereferences (the fault address and registers are plain numbers).
//!
//! Frame: `version: u8 | kind: u8 | payload_len: u16 (little endian) | payload`.
//! All integers are little endian.
//!
//! The encoders for the two messages the crash path uses ([`CrashRecord`] and
//! [`Ack`]) write into a caller's stack buffer and allocate nothing.

#![forbid(unsafe_code)]

/// The protocol version carried in every frame.
pub const VERSION: u8 = 1;
/// The frame header length.
pub const HEADER_LEN: usize = 4;
/// The largest payload any message has. A frame that declares more is refused
/// before it is read.
pub const MAX_PAYLOAD: usize = 128;
/// The largest whole frame.
pub const MAX_FRAME: usize = HEADER_LEN + MAX_PAYLOAD;

const K_HELLO: u8 = 1;
const K_HELLO_ACK: u8 = 2;
const K_HEARTBEAT: u8 = 3;
const K_GOODBYE: u8 = 4;
const K_CRASH: u8 = 5;
const K_ACK: u8 = 6;

const ID_LEN: usize = 32;
const HELLO_LEN: usize = ID_LEN * 2 + 4 + 1;
const HELLO_ACK_LEN: usize = 4;
const HEARTBEAT_LEN: usize = 4 + 8 + 8 + 4 + 1;
const GOODBYE_LEN: usize = 4;
const CRASH_LEN: usize = 4 + 4 + 8 + 1 + 1 + 4 + 4 + 4 + 8 * 5;
const ACK_LEN: usize = 8 + 4 + 1;

/// The length of an encoded [`CrashRecord`] frame.
pub const CRASH_FRAME_LEN: usize = HEADER_LEN + CRASH_LEN;
/// The length of an encoded [`Ack`] frame.
pub const ACK_FRAME_LEN: usize = HEADER_LEN + ACK_LEN;

/// Why a frame was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtoError {
    /// An unsupported version.
    Version,
    /// An unknown message kind.
    Kind,
    /// A declared length that is too large, or not the length the kind has.
    Length,
    /// A field that is not valid for its type (a text field that is not hex).
    Field,
}

/// The first message of a connection: who is calling and the proof.
#[derive(Clone, PartialEq, Eq)]
pub struct Hello {
    /// The session id (32 hex digits).
    pub session: String,
    /// The session's secret (32 hex digits).
    pub token: String,
    /// The host's process id.
    pub pid: u32,
    /// Which of the two connections this is.
    pub channel: Channel,
}

/// The two connections a host opens. They are separate so a heartbeat can never
/// interleave with the crash record on one byte stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Channel {
    /// Heartbeats and the goodbye. Fire and forget.
    Context = 0,
    /// The one fatal crash record and its acknowledgement.
    Crash = 1,
}

impl Channel {
    fn from_u8(b: u8) -> Option<Channel> {
        match b {
            0 => Some(Channel::Context),
            1 => Some(Channel::Crash),
            _ => None,
        }
    }
}

impl std::fmt::Debug for Hello {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hello")
            .field("session", &self.session)
            .field("token", &"..")
            .field("pid", &self.pid)
            .field("channel", &self.channel)
            .finish()
    }
}

/// A periodic sample of the host, for the exit and out-of-memory evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Heartbeat {
    /// The sender's process id.
    pub pid: u32,
    /// A counter that increases with every heartbeat.
    pub seq: u64,
    /// Resident set size in KiB; 0 means unknown.
    pub rss_kb: u64,
    /// Thread count; 0 means unknown.
    pub threads: u32,
    /// The application state (a small code the facade defines).
    pub app_state: u8,
}

/// The one fatal fault a host reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrashRecord {
    /// The sender's process id (a forked child that kept the descriptor is not the
    /// session's host, and the monitor refuses its records).
    pub pid: u32,
    /// The faulting thread.
    pub tid: u32,
    /// The per-process fault sequence number: with `tid`, the identity of the
    /// request.
    pub fault_seq: u64,
    /// The front-end's event kind.
    pub kind: u8,
    /// How the event reached the front-end.
    pub origin: u8,
    /// The recorded signal number.
    pub signo: i32,
    /// `si_code`; 0 on Windows.
    pub code: i32,
    /// The native code (an exception code on Windows).
    pub native_code: i32,
    /// The fault address.
    pub address: u64,
    /// Program counter.
    pub pc: u64,
    /// Frame pointer.
    pub fp: u64,
    /// Stack pointer.
    pub sp: u64,
    /// Milliseconds since the Unix epoch; 0 when the sender did not stamp it.
    pub time_ms: i64,
}

/// What the monitor did with a crash record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AckStatus {
    /// The dump is finished (the ack means "dump finished", never "received").
    Dumped = 0,
    /// The monitor wrote no dump; the host's own evidence stands.
    NoDump = 1,
    /// The record was refused (wrong pid, a repeat, or no such session).
    Rejected = 2,
    /// The monitor tried and failed.
    Failed = 3,
}

impl AckStatus {
    fn from_u8(b: u8) -> Option<AckStatus> {
        Some(match b {
            0 => AckStatus::Dumped,
            1 => AckStatus::NoDump,
            2 => AckStatus::Rejected,
            3 => AckStatus::Failed,
            _ => return None,
        })
    }
}

/// The reply to a crash record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ack {
    /// The record's fault sequence number.
    pub fault_seq: u64,
    /// The record's thread.
    pub tid: u32,
    /// The outcome.
    pub status: AckStatus,
}

/// A decoded message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// Host to monitor: the first message.
    Hello(Hello),
    /// Monitor to host: the connection is accepted; carries the monitor's pid.
    HelloAck {
        /// The monitor's process id.
        monitor_pid: u32,
    },
    /// Host to monitor.
    Heartbeat(Heartbeat),
    /// Host to monitor: the host is done and exits normally.
    Goodbye {
        /// The sender's process id.
        pid: u32,
    },
    /// Host to monitor: the host is dying of this fault.
    Crash(CrashRecord),
    /// Monitor to host.
    Ack(Ack),
}

struct W<'a> {
    buf: &'a mut [u8],
    at: usize,
}

impl W<'_> {
    fn put(&mut self, bytes: &[u8]) {
        self.buf[self.at..self.at + bytes.len()].copy_from_slice(bytes);
        self.at += bytes.len();
    }
    fn u8(&mut self, v: u8) {
        self.put(&[v]);
    }
    fn u32(&mut self, v: u32) {
        self.put(&v.to_le_bytes());
    }
    fn i32(&mut self, v: i32) {
        self.put(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.put(&v.to_le_bytes());
    }
    fn i64(&mut self, v: i64) {
        self.put(&v.to_le_bytes());
    }
}

struct R<'a> {
    buf: &'a [u8],
    at: usize,
}

impl R<'_> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        a.copy_from_slice(&self.buf[self.at..self.at + N]);
        self.at += N;
        a
    }
    fn u8(&mut self) -> u8 {
        self.take::<1>()[0]
    }
    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.take())
    }
    fn i32(&mut self) -> i32 {
        i32::from_le_bytes(self.take())
    }
    fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.take())
    }
    fn i64(&mut self) -> i64 {
        i64::from_le_bytes(self.take())
    }
}

fn header(w: &mut W<'_>, kind: u8, payload: usize) {
    w.u8(VERSION);
    w.u8(kind);
    w.put(&(payload as u16).to_le_bytes());
}

/// Encode a crash record into `out`, which is exactly [`CRASH_FRAME_LEN`] bytes.
/// Allocation-free: this runs in a signal handler or an exception filter.
pub fn encode_crash(rec: &CrashRecord, out: &mut [u8; CRASH_FRAME_LEN]) {
    let mut w = W { buf: out, at: 0 };
    header(&mut w, K_CRASH, CRASH_LEN);
    w.u32(rec.pid);
    w.u32(rec.tid);
    w.u64(rec.fault_seq);
    w.u8(rec.kind);
    w.u8(rec.origin);
    w.i32(rec.signo);
    w.i32(rec.code);
    w.i32(rec.native_code);
    w.u64(rec.address);
    w.u64(rec.pc);
    w.u64(rec.fp);
    w.u64(rec.sp);
    w.i64(rec.time_ms);
}

/// Encode an acknowledgement into `out`.
pub fn encode_ack(ack: &Ack, out: &mut [u8; ACK_FRAME_LEN]) {
    let mut w = W { buf: out, at: 0 };
    header(&mut w, K_ACK, ACK_LEN);
    w.u64(ack.fault_seq);
    w.u32(ack.tid);
    w.u8(ack.status as u8);
}

/// Decode only an acknowledgement frame (the crash path's one read), without
/// allocating. `None` for anything else.
pub fn decode_ack(frame: &[u8; ACK_FRAME_LEN]) -> Option<Ack> {
    if frame[0] != VERSION || frame[1] != K_ACK {
        return None;
    }
    if u16::from_le_bytes([frame[2], frame[3]]) as usize != ACK_LEN {
        return None;
    }
    let mut r = R {
        buf: frame,
        at: HEADER_LEN,
    };
    let fault_seq = r.u64();
    let tid = r.u32();
    let status = AckStatus::from_u8(r.u8())?;
    Some(Ack {
        fault_seq,
        tid,
        status,
    })
}

/// Encode any message. Allocates one frame.
pub fn encode(msg: &Message) -> Vec<u8> {
    let mut out = vec![0u8; MAX_FRAME];
    let n = match msg {
        Message::Hello(h) => {
            let mut w = W {
                buf: &mut out,
                at: 0,
            };
            header(&mut w, K_HELLO, HELLO_LEN);
            let mut id = [b'0'; ID_LEN];
            let s = h.session.as_bytes();
            id[..s.len().min(ID_LEN)].copy_from_slice(&s[..s.len().min(ID_LEN)]);
            w.put(&id);
            let mut tk = [b'0'; ID_LEN];
            let t = h.token.as_bytes();
            tk[..t.len().min(ID_LEN)].copy_from_slice(&t[..t.len().min(ID_LEN)]);
            w.put(&tk);
            w.u32(h.pid);
            w.u8(h.channel as u8);
            w.at
        }
        Message::HelloAck { monitor_pid } => {
            let mut w = W {
                buf: &mut out,
                at: 0,
            };
            header(&mut w, K_HELLO_ACK, HELLO_ACK_LEN);
            w.u32(*monitor_pid);
            w.at
        }
        Message::Heartbeat(h) => {
            let mut w = W {
                buf: &mut out,
                at: 0,
            };
            header(&mut w, K_HEARTBEAT, HEARTBEAT_LEN);
            w.u32(h.pid);
            w.u64(h.seq);
            w.u64(h.rss_kb);
            w.u32(h.threads);
            w.u8(h.app_state);
            w.at
        }
        Message::Goodbye { pid } => {
            let mut w = W {
                buf: &mut out,
                at: 0,
            };
            header(&mut w, K_GOODBYE, GOODBYE_LEN);
            w.u32(*pid);
            w.at
        }
        Message::Crash(c) => {
            let mut b = [0u8; CRASH_FRAME_LEN];
            encode_crash(c, &mut b);
            out[..b.len()].copy_from_slice(&b);
            b.len()
        }
        Message::Ack(a) => {
            let mut b = [0u8; ACK_FRAME_LEN];
            encode_ack(a, &mut b);
            out[..b.len()].copy_from_slice(&b);
            b.len()
        }
    };
    out.truncate(n);
    out
}

fn is_hex(b: &[u8]) -> bool {
    b.iter().all(u8::is_ascii_hexdigit)
}

/// Decode one frame from the front of `buf`.
///
/// `Ok(None)` means more bytes are needed; `Ok(Some((message, used)))` is one
/// message and the number of bytes it took. An error is final for the connection.
/// The length is checked as soon as the header is in, so a hostile peer cannot make
/// the caller buffer more than [`MAX_FRAME`].
pub fn decode(buf: &[u8]) -> Result<Option<(Message, usize)>, ProtoError> {
    if buf.len() < HEADER_LEN {
        // Refuse a wrong version as early as the first byte shows it.
        if buf.first().is_some_and(|v| *v != VERSION) {
            return Err(ProtoError::Version);
        }
        return Ok(None);
    }
    if buf[0] != VERSION {
        return Err(ProtoError::Version);
    }
    let kind = buf[1];
    let len = u16::from_le_bytes([buf[2], buf[3]]) as usize;
    if len > MAX_PAYLOAD {
        return Err(ProtoError::Length);
    }
    let want = match kind {
        K_HELLO => HELLO_LEN,
        K_HELLO_ACK => HELLO_ACK_LEN,
        K_HEARTBEAT => HEARTBEAT_LEN,
        K_GOODBYE => GOODBYE_LEN,
        K_CRASH => CRASH_LEN,
        K_ACK => ACK_LEN,
        _ => return Err(ProtoError::Kind),
    };
    if len != want {
        return Err(ProtoError::Length);
    }
    if buf.len() < HEADER_LEN + len {
        return Ok(None);
    }
    let payload = &buf[HEADER_LEN..HEADER_LEN + len];
    let mut r = R {
        buf: payload,
        at: 0,
    };
    let msg = match kind {
        K_HELLO => {
            let session: [u8; ID_LEN] = r.take();
            let token: [u8; ID_LEN] = r.take();
            if !is_hex(&session) || !is_hex(&token) {
                return Err(ProtoError::Field);
            }
            let pid = r.u32();
            let channel = Channel::from_u8(r.u8()).ok_or(ProtoError::Field)?;
            Message::Hello(Hello {
                session: String::from_utf8_lossy(&session).into_owned(),
                token: String::from_utf8_lossy(&token).into_owned(),
                pid,
                channel,
            })
        }
        K_HELLO_ACK => Message::HelloAck {
            monitor_pid: r.u32(),
        },
        K_HEARTBEAT => Message::Heartbeat(Heartbeat {
            pid: r.u32(),
            seq: r.u64(),
            rss_kb: r.u64(),
            threads: r.u32(),
            app_state: r.u8(),
        }),
        K_GOODBYE => Message::Goodbye { pid: r.u32() },
        K_CRASH => Message::Crash(CrashRecord {
            pid: r.u32(),
            tid: r.u32(),
            fault_seq: r.u64(),
            kind: r.u8(),
            origin: r.u8(),
            signo: r.i32(),
            code: r.i32(),
            native_code: r.i32(),
            address: r.u64(),
            pc: r.u64(),
            fp: r.u64(),
            sp: r.u64(),
            time_ms: r.i64(),
        }),
        K_ACK => {
            let fault_seq = r.u64();
            let tid = r.u32();
            let status = AckStatus::from_u8(r.u8()).ok_or(ProtoError::Field)?;
            Message::Ack(Ack {
                fault_seq,
                tid,
                status,
            })
        }
        _ => return Err(ProtoError::Kind),
    };
    Ok(Some((msg, HEADER_LEN + len)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: &str = "0123456789abcdef0123456789abcdef";
    const T: &str = "fedcba9876543210fedcba9876543210";

    fn samples() -> Vec<Message> {
        vec![
            Message::Hello(Hello {
                session: S.into(),
                token: T.into(),
                pid: 4242,
                channel: Channel::Crash,
            }),
            Message::HelloAck { monitor_pid: 7 },
            Message::Heartbeat(Heartbeat {
                pid: 1,
                seq: 2,
                rss_kb: 3,
                threads: 4,
                app_state: 5,
            }),
            Message::Goodbye { pid: 9 },
            Message::Crash(CrashRecord {
                pid: 1,
                tid: 2,
                fault_seq: 3,
                kind: 0,
                origin: 2,
                signo: 11,
                code: 1,
                native_code: -1,
                address: u64::MAX,
                pc: 5,
                fp: 6,
                sp: 7,
                time_ms: -8,
            }),
            Message::Ack(Ack {
                fault_seq: 99,
                tid: 3,
                status: AckStatus::NoDump,
            }),
        ]
    }

    #[test]
    fn every_message_round_trips() {
        for m in samples() {
            let bytes = encode(&m);
            assert!(bytes.len() <= MAX_FRAME);
            assert_eq!(decode(&bytes), Ok(Some((m.clone(), bytes.len()))), "{m:?}");
        }
    }

    #[test]
    fn a_prefix_is_incomplete_never_an_error() {
        for m in samples() {
            let bytes = encode(&m);
            for n in 0..bytes.len() {
                assert_eq!(decode(&bytes[..n]), Ok(None), "{m:?} at {n}");
            }
        }
    }

    #[test]
    fn two_frames_decode_one_at_a_time() {
        let mut both = encode(&Message::Goodbye { pid: 1 });
        both.extend(encode(&Message::HelloAck { monitor_pid: 2 }));
        let (m, used) = decode(&both).unwrap().unwrap();
        assert_eq!(m, Message::Goodbye { pid: 1 });
        let (m2, _) = decode(&both[used..]).unwrap().unwrap();
        assert_eq!(m2, Message::HelloAck { monitor_pid: 2 });
    }

    #[test]
    fn the_crash_path_encoders_match_the_general_one() {
        let Message::Crash(c) = samples()[4].clone() else {
            unreachable!()
        };
        let mut b = [0u8; CRASH_FRAME_LEN];
        encode_crash(&c, &mut b);
        assert_eq!(&b[..], &encode(&Message::Crash(c))[..]);
        let a = Ack {
            fault_seq: 1,
            tid: 2,
            status: AckStatus::Dumped,
        };
        let mut ab = [0u8; ACK_FRAME_LEN];
        encode_ack(&a, &mut ab);
        assert_eq!(decode_ack(&ab), Some(a));
        ab[1] = 3;
        assert_eq!(decode_ack(&ab), None);
    }

    #[test]
    fn hostile_headers_are_refused_before_anything_is_buffered() {
        // Wrong version, as soon as the first byte shows it.
        assert_eq!(decode(&[2]), Err(ProtoError::Version));
        assert_eq!(decode(&[0, 1, 0, 0]), Err(ProtoError::Version));
        // Unknown kind.
        assert_eq!(decode(&[VERSION, 0, 0, 0]), Err(ProtoError::Kind));
        assert_eq!(decode(&[VERSION, 200, 4, 0]), Err(ProtoError::Kind));
        // An oversized declared length, however small the buffer.
        assert_eq!(
            decode(&[VERSION, K_HELLO, 0xff, 0xff]),
            Err(ProtoError::Length)
        );
        assert_eq!(
            decode(&[VERSION, K_HELLO, (MAX_PAYLOAD + 1) as u8, 0]),
            Err(ProtoError::Length)
        );
        // A length that is not the kind's own.
        assert_eq!(decode(&[VERSION, K_GOODBYE, 5, 0]), Err(ProtoError::Length));
        assert_eq!(decode(&[VERSION, K_GOODBYE, 0, 0]), Err(ProtoError::Length));
    }

    #[test]
    fn text_fields_must_be_hex_and_an_ack_status_must_exist() {
        let mut hello = encode(&samples()[0]);
        hello[HEADER_LEN] = b'z';
        assert_eq!(decode(&hello), Err(ProtoError::Field));
        let mut bad_channel = encode(&samples()[0]);
        let last = bad_channel.len() - 1;
        bad_channel[last] = 9;
        assert_eq!(decode(&bad_channel), Err(ProtoError::Field));
        let mut ack = encode(&samples()[5]);
        let last = ack.len() - 1;
        ack[last] = 77;
        assert_eq!(decode(&ack), Err(ProtoError::Field));
    }

    #[test]
    fn a_token_is_never_printed() {
        let h = Hello {
            session: S.into(),
            token: T.into(),
            pid: 1,
            channel: Channel::Context,
        };
        assert!(!format!("{h:?}").contains(T));
    }

    /// A deterministic stand-in for a fuzzer: arbitrary bytes, and valid frames with
    /// bytes flipped, never panic, never claim more than they were given.
    #[test]
    fn the_decoder_survives_noise_and_mutations() {
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..20_000 {
            let len = (next() % 200) as usize;
            let buf: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if let Ok(Some((_, used))) = decode(&buf) {
                assert!(used <= buf.len());
            }
        }
        for m in samples() {
            let base = encode(&m);
            for _ in 0..5_000 {
                let mut b = base.clone();
                for _ in 0..1 + next() % 3 {
                    let i = (next() as usize) % b.len();
                    b[i] = next() as u8;
                }
                if let Ok(Some((_, used))) = decode(&b) {
                    assert!(used <= b.len());
                }
            }
        }
    }
}
