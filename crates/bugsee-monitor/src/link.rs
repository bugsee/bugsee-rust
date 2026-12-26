//
//  link.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The host's side of the endpoint: two authenticated connections to one monitor
//! (a [`Link`]), and the evidence sink that sends the fatal crash record through
//! the crash connection.
//!
//! # The crash path
//!
//! The `commit` of [`MonitorSink`] runs in a signal handler or an exception filter, on the
//! fatal branch only (the design expects it is not called for a fault the host
//! recovers, but a handler that returns after `commit` is possible, which is what
//! [`LinkOptions::survived_grace`] is for). It reads the current link from a fixed table of write-once slots
//! (no lock, no allocation), checks it is still the process that opened the link,
//! encodes the record into a stack buffer, writes it, and waits for the
//! acknowledgement against one absolute deadline. Whatever happens, it returns: a
//! monitor that is gone, wedged or refusing costs the host the ack timeout and then
//! the host's own marker evidence stands, as it does without a monitor.
//!
//! # Guards
//!
//! * One fatal record per link: the first call claims it, every other thread that
//!   dies at the same moment gets [`Outcome::Failed`] and writes its own evidence.
//! * The link belongs to the process that opened it. After a `fork` the child holds
//!   the same descriptors but is another process; the fork hook makes them useless
//!   to it ([`bugsee_native_api::EvidenceSink::after_fork_child`]), and `commit` also compares the
//!   process id, because a fork that races the hook's publication is not covered
//!   by it.

#![forbid(unsafe_code)]

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use bugsee_native_api::{CrashEvent, Outcome};

use crate::budget::LIFETIME_STARTS;
use crate::ipc::{self, Reader};
use crate::proto::{
    self, Ack, AckStatus, Channel, CrashRecord, Heartbeat, Hello, Message, ACK_FRAME_LEN,
    CRASH_FRAME_LEN,
};
use crate::role::Token;
use crate::sys;

/// The longest handler phase that waits for the monitor (the handler's own
/// watchdog is five seconds and the marker write needs the rest).
pub const MAX_ACK_TIMEOUT: Duration = Duration::from_secs(3);
/// The default wait for the acknowledgement.
pub const DEFAULT_ACK_TIMEOUT: Duration = Duration::from_secs(2);
/// The default for [`LinkOptions::survived_grace`]: longer than the ack wait and a
/// typical handler. The value is clamped to the ack wait plus one second at least.
pub const DEFAULT_SURVIVED_GRACE: Duration = Duration::from_secs(15);
/// The longest [`LinkOptions::survived_grace`] that is honoured.
pub const MAX_SURVIVED_GRACE: Duration = Duration::from_secs(3600);
/// The shortest wait that is worth having.
pub const MIN_ACK_TIMEOUT: Duration = Duration::from_millis(50);

/// Options for a link.
#[derive(Clone, Copy, Debug)]
pub struct LinkOptions {
    /// How long to wait for the endpoint to accept and greet.
    pub connect_timeout: Duration,
    /// How long the crash path waits for the monitor's acknowledgement. Clamped to
    /// [`MIN_ACK_TIMEOUT`]..=[`MAX_ACK_TIMEOUT`].
    pub ack_timeout: Duration,
    /// How long after the link's one fatal record was claimed the link is still
    /// reported healthy. A record that was claimed is in flight (the host's other
    /// threads keep running through the ack wait) or the host is dying; only a host
    /// that is still running after this long evidently survived the fault, and its
    /// monitor is then replaced so that the next fault can be sent. Clamped to the
    /// ack wait plus one second at least, and to [`MAX_SURVIVED_GRACE`] at most.
    pub survived_grace: Duration,
}

impl Default for LinkOptions {
    fn default() -> Self {
        LinkOptions {
            connect_timeout: Duration::from_secs(2),
            ack_timeout: DEFAULT_ACK_TIMEOUT,
            survived_grace: DEFAULT_SURVIVED_GRACE,
        }
    }
}

/// The longest wait for the endpoint to accept and greet, whatever a caller asks
/// for (an absurd value must not overflow a clock).
pub const MAX_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

impl LinkOptions {
    pub(crate) fn clamped_ack(&self) -> Duration {
        self.ack_timeout.clamp(MIN_ACK_TIMEOUT, MAX_ACK_TIMEOUT)
    }
}

/// Two connections to one monitor, owned by the process that opened them.
pub struct Link {
    ctx: Conn2,
    crash: sys::Conn,
    owner_pid: u32,
    monitor_pid: u32,
    /// The fork hook ran in this process: the descriptors are not ours.
    forked: AtomicBool,
    /// The one fatal record was claimed.
    sent: AtomicBool,
    /// Milliseconds since `born` plus one, when the record was claimed; 0 before.
    claimed_ms: AtomicU64,
    born: Instant,
    survived_grace: Duration,
    /// A write failed: the monitor is gone or stuck.
    ctx_broken: AtomicBool,
    /// A crash-channel write failed.
    crash_broken: AtomicBool,
}

impl Drop for Link {
    fn drop(&mut self) {
        // In a fork child the descriptor numbers may have been reused by the
        // application: dropping the link there must not close them.
        if !self.ours() {
            self.ctx.conn.leak();
            self.crash.leak();
        }
    }
}

/// The context connection with its write serialiser (only ordinary threads use it).
struct Conn2 {
    conn: sys::Conn,
    write: Mutex<u64>,
}

/// Connect, and refuse the connection unless the other end is the process the host
/// started, running as this user (where the system says so).
fn connect_verified(
    endpoint: &std::path::Path,
    monitor_pid: u32,
    deadline: Instant,
) -> io::Result<sys::Conn> {
    let conn = sys::Conn::connect(endpoint, deadline)?;
    let peer = conn.peer();
    if !peer.same_user || !crate::ipc::peer_pid_is(peer.pid, monitor_pid) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the endpoint is not served by the monitor that was started",
        ));
    }
    Ok(conn)
}

fn greet(
    conn: &sys::Conn,
    session: &str,
    token: &Token,
    channel: Channel,
    monitor_pid: u32,
    deadline: Instant,
) -> io::Result<()> {
    let hello = Message::Hello(Hello {
        session: session.to_owned(),
        token: token.as_str().to_owned(),
        pid: std::process::id(),
        channel,
    });
    ipc::send(conn, &hello, deadline)?;
    match Reader::new().next(conn, deadline) {
        Ok(Message::HelloAck { monitor_pid: told }) if told == monitor_pid => Ok(()),
        Ok(Message::HelloAck { .. }) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the monitor named another process id",
        )),
        _ => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "monitor refused the connection",
        )),
    }
}

impl Link {
    /// Connect both channels to the monitor of `session`, whose endpoint the host
    /// prepared at `endpoint`, and which the host started as process
    /// `monitor_pid`.
    ///
    /// Before it says a word (the first message carries the secret), the host
    /// checks that the directory is private to this user (Unix; on Windows the
    /// directory's access list is set by the host and is not re-read) and that the
    /// process at the other end is that monitor and runs as this user. A system that
    /// cannot say who is at the other end is refused too. Anything else at the path
    /// is refused.
    pub fn open(
        session: &str,
        token: &Token,
        endpoint: &std::path::Path,
        monitor_pid: u32,
        opts: &LinkOptions,
    ) -> io::Result<Link> {
        sys::check_endpoint_dir(endpoint)?;
        let deadline = Instant::now() + opts.connect_timeout.min(MAX_CONNECT_TIMEOUT);
        let ctx = connect_verified(endpoint, monitor_pid, deadline)?;
        greet(
            &ctx,
            session,
            token,
            Channel::Context,
            monitor_pid,
            deadline,
        )?;
        let crash = connect_verified(endpoint, monitor_pid, deadline)?;
        greet(
            &crash,
            session,
            token,
            Channel::Crash,
            monitor_pid,
            deadline,
        )?;
        Ok(Link {
            ctx: Conn2 {
                conn: ctx,
                write: Mutex::new(0),
            },
            crash,
            owner_pid: std::process::id(),
            monitor_pid,
            forked: AtomicBool::new(false),
            sent: AtomicBool::new(false),
            claimed_ms: AtomicU64::new(0),
            born: Instant::now(),
            // Never shorter than the ack wait plus a second (the record would count
            // as used while still in flight), never longer than an hour; an absurd
            // value must not overflow the arithmetic.
            survived_grace: opts.survived_grace.clamp(
                opts.clamped_ack() + Duration::from_secs(1),
                MAX_SURVIVED_GRACE,
            ),
            ctx_broken: AtomicBool::new(false),
            crash_broken: AtomicBool::new(false),
        })
    }

    /// The two descriptor numbers (context, crash), for the fork test.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[doc(hidden)]
    pub fn raw_fds(&self) -> [i32; 2] {
        [self.ctx.conn.raw_fd(), self.crash.raw_fd()]
    }

    /// The monitor's process id, as it told the host.
    pub fn monitor_pid(&self) -> u32 {
        self.monitor_pid
    }

    fn ours(&self) -> bool {
        !self.forked.load(Ordering::Acquire) && std::process::id() == self.owner_pid
    }

    /// Whether the link is usable: nothing failed, and it is this process's.
    pub fn is_healthy(&self) -> bool {
        // The one record was claimed long ago and the host is still here (a fault
        // that was survived): this link cannot carry another, so the host replaces
        // the monitor.
        if !self.ours() || self.crash_broken.load(Ordering::Acquire) || self.record_outlived() {
            return false;
        }
        // Not before the grace: while the record may be in flight the monitor
        // must not be killed, so a heartbeat that failed half way (or a closed
        // context connection) does not condemn the link until the grace is over.
        if self.record_in_flight() {
            return true;
        }
        // Only the context connection is probed: reading the crash connection
        // could take the acknowledgement from the crash path, and the monitor ends
        // both together.
        !self.ctx_broken.load(Ordering::Acquire) && !Self::closed(&self.ctx.conn)
    }

    /// The record was claimed and the grace has not passed. The claim itself counts
    /// (not only its time stamp, which is stored a moment later).
    fn record_in_flight(&self) -> bool {
        self.sent.load(Ordering::Acquire) && !self.record_outlived()
    }

    fn record_outlived(&self) -> bool {
        let c = self.claimed_ms.load(Ordering::Acquire);
        c != 0
            && (self.born.elapsed().as_millis() as u64) + 1
                >= c.saturating_add(
                    u64::try_from(self.survived_grace.as_millis()).unwrap_or(u64::MAX),
                )
    }

    /// Whether the monitor closed the context connection (it ended). Only an end of
    /// file or an error counts; anything the monitor might one day send on this
    /// channel is read and ignored.
    fn closed(conn: &sys::Conn) -> bool {
        let mut b = [0u8; 64];
        // Bounded: a peer that keeps writing is alive, not closed.
        for _ in 0..16 {
            match conn.try_recv(&mut b) {
                Ok(Some(0)) | Err(_) => return true,
                Ok(Some(_)) => {}
                Ok(None) => return false,
            }
        }
        false
    }

    /// Send one heartbeat, waiting at most 200 ms. `false` when it was not sent:
    /// the link is not this process's, or the monitor did not take it in that time.
    /// A message that could not be started in that time is dropped and the link
    /// stays as it was; a failed write that left half a frame on the stream marks
    /// the link broken and the host restarts the monitor. Heartbeats are best
    /// effort.
    pub fn heartbeat(&self, hb: &Heartbeat) -> bool {
        self.send_ctx(&Message::Heartbeat(*hb))
    }

    /// Tell the monitor this host is ending normally.
    pub fn goodbye(&self) -> bool {
        self.send_ctx(&Message::Goodbye {
            pid: std::process::id(),
        })
    }

    fn send_ctx(&self, msg: &Message) -> bool {
        if !self.ours() || self.ctx_broken.load(Ordering::Acquire) {
            return false;
        }
        // A heartbeat that finds the stream busy is dropped (it is best effort and
        // must not queue behind another sender for more than its own wait); the
        // goodbye waits its turn, which is at most one 200 ms write.
        let mut seq = if matches!(msg, Message::Heartbeat(_)) {
            match self.ctx.write.try_lock() {
                Ok(g) => g,
                Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => return false,
            }
        } else {
            self.ctx.write.lock().unwrap_or_else(|e| e.into_inner())
        };
        let mut msg = msg.clone();
        if let Message::Heartbeat(h) = &mut msg {
            *seq += 1;
            h.seq = *seq;
            h.pid = std::process::id();
        }
        let mut written = 0;
        match ipc::write_all_counting(
            &self.ctx.conn,
            &proto::encode(&msg),
            Instant::now() + Duration::from_millis(200),
            &mut written,
        ) {
            Ok(()) => true,
            // Nothing went out (the monitor is slow to read): the message is
            // dropped, the stream is still at a frame boundary, and the link is
            // fine. A half-written frame is not recoverable.
            Err(_) if written == 0 => false,
            Err(_) => {
                self.ctx_broken.store(true, Ordering::Release);
                false
            }
        }
    }

    /// Fork child only; async-signal-safe and idempotent.
    fn after_fork_child(&self) {
        // Once per process: in a grandchild the numbers may already be the
        // application's again, and a second `dup2` would replace its files.
        if self.forked.swap(true, Ordering::AcqRel) {
            return;
        }
        self.crash.neuter();
        self.ctx.conn.neuter();
    }
}

/// The evidence sink that hands the fatal fault to the monitor.
///
/// It is installed once, through `BackendConfig::with_sink`, and outlives the
/// monitor it first talks to: a restarted monitor gets a new [`Link`] published
/// into the next of a fixed table of slots, so the crash path never takes a lock
/// to find the current one and an old link stays valid for as long as the sink.
/// A replaced monitor's link is therefore not closed until the sink is dropped: up
/// to two descriptors for each of the at most seven restarts stay open for the
/// life of the sink (14 at most), which a host that counts descriptors should
/// know.
pub struct MonitorSink {
    slots: [OnceLock<Link>; LIFETIME_STARTS],
    count: AtomicUsize,
    ack_timeout: Duration,
}

impl MonitorSink {
    /// An empty sink. [`MonitorHost`](crate::MonitorHost) builds the real one.
    #[doc(hidden)]
    pub fn new(ack_timeout: Duration) -> MonitorSink {
        MonitorSink {
            slots: std::array::from_fn(|_| OnceLock::new()),
            count: AtomicUsize::new(0),
            ack_timeout: ack_timeout.clamp(MIN_ACK_TIMEOUT, MAX_ACK_TIMEOUT),
        }
    }

    /// Make `link` current. `Err` gives it back when every slot is used.
    #[doc(hidden)]
    pub fn publish(&self, link: Link) -> Result<(), Link> {
        let n = self.count.load(Ordering::Acquire);
        let Some(slot) = self.slots.get(n) else {
            return Err(link);
        };
        match slot.set(link) {
            Ok(()) => {
                self.count.store(n + 1, Ordering::Release);
                Ok(())
            }
            Err(link) => Err(link),
        }
    }

    /// The current link, if any.
    pub fn current(&self) -> Option<&Link> {
        let n = self.count.load(Ordering::Acquire);
        self.slots.get(n.checked_sub(1)?)?.get()
    }

    fn record_of(ev: &CrashEvent) -> CrashRecord {
        CrashRecord {
            pid: std::process::id(),
            tid: ev.tid,
            fault_seq: ev.fault_seq,
            kind: ev.kind as u8,
            origin: ev.origin as u8,
            signo: ev.signo,
            code: ev.code,
            native_code: ev.native_code,
            address: ev.address as u64,
            pc: ev.pc as u64,
            fp: ev.fp as u64,
            sp: ev.sp as u64,
            time_ms: ev.time_ms,
        }
    }
}

impl MonitorSink {
    /// The fork child's step (see [`bugsee_native_api::EvidenceSink::after_fork_child`]): every link's
    /// descriptors are made useless to this process. Async-signal-safe, idempotent.
    pub(crate) fn fork_child(&self) {
        // Every slot, not only the counted ones: a link published a moment before
        // the fork is in a slot before it is counted.
        for slot in &self.slots {
            if let Some(link) = slot.get() {
                link.after_fork_child();
            }
        }
        // The lifeline write end the host holds is inherited too: this child must
        // not keep the monitor from seeing the host go.
        #[cfg(unix)]
        crate::sys::neuter_lifeline_in_fork_child();
    }

    /// The fatal branch (see [`bugsee_native_api::EvidenceSink::commit`]). Async-signal-safe: no
    /// allocation, no lock.
    pub(crate) fn send_fatal(&self, ev: &CrashEvent) -> Outcome {
        let Some(link) = self.current() else {
            return Outcome::Failed;
        };
        // Not this process's link (a fork the hook did not reach), or broken.
        if !link.ours() || link.crash_broken.load(Ordering::Acquire) {
            return Outcome::Failed;
        }
        // One fatal record per link.
        if link.sent.swap(true, Ordering::AcqRel) {
            return Outcome::Failed;
        }
        link.claimed_ms.store(
            link.born.elapsed().as_millis() as u64 + 1,
            Ordering::Release,
        );
        let rec = MonitorSink::record_of(ev);
        let mut frame = [0u8; CRASH_FRAME_LEN];
        proto::encode_crash(&rec, &mut frame);
        let deadline = Instant::now() + self.ack_timeout;
        if ipc::write_all(&link.crash, &frame, deadline).is_err() {
            link.crash_broken.store(true, Ordering::Release);
            return Outcome::Failed;
        }
        let mut reply = [0u8; ACK_FRAME_LEN];
        match ipc::read_exact(&link.crash, &mut reply, deadline) {
            Ok(()) => match proto::decode_ack(&reply) {
                Some(Ack {
                    fault_seq,
                    tid,
                    status,
                }) if fault_seq == rec.fault_seq && tid == rec.tid => match status {
                    AckStatus::Dumped | AckStatus::NoDump => Outcome::Done,
                    AckStatus::Rejected | AckStatus::Failed => Outcome::Failed,
                },
                _ => Outcome::Failed,
            },
            Err(e) if e.kind() == io::ErrorKind::TimedOut => Outcome::TimedOut,
            Err(_) => Outcome::Failed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::Message;
    use crate::sys;
    use bugsee_native_api::{EventKind, FrameDemand, Origin};

    fn event() -> CrashEvent {
        CrashEvent {
            kind: EventKind::Signal,
            origin: Origin::Fault,
            may_recover: false,
            frames: FrameDemand::Full,
            signo: 11,
            code: 0,
            native_code: 0,
            address: 0,
            pc: 0,
            fp: 0,
            sp: 0,
            tid: 1,
            fault_seq: 1,
            time_ms: 0,
            saved: std::ptr::null(),
            ctx: std::ptr::null(),
        }
    }

    /// A monitor that greets both connections and then says nothing on the crash
    /// one: the host must give up at its own deadline, not wait on it.
    #[test]
    fn a_silent_monitor_costs_the_host_its_ack_timeout_and_no_more() {
        let session = crate::role::random_hex().unwrap();
        let token = Token::generate().unwrap();
        let path = sys::prepare_endpoint(&session).unwrap();
        let listener = sys::bind(&path).unwrap();
        let path2 = path.clone();
        let t = std::thread::spawn(move || {
            let mut held = Vec::new();
            for _ in 0..2 {
                let conn = listener
                    .accept(Instant::now() + Duration::from_secs(5))
                    .unwrap()
                    .unwrap();
                let mut r = Reader::new();
                let _hello = r.next(&conn, Instant::now() + Duration::from_secs(5));
                ipc::send(
                    &conn,
                    &Message::HelloAck {
                        monitor_pid: std::process::id(),
                    },
                    Instant::now() + Duration::from_secs(2),
                )
                .unwrap();
                held.push(conn); // kept open, never answered
            }
            std::thread::sleep(Duration::from_millis(1500));
            drop(held);
            // The stub listener of mobile targets has nothing to close.
            #[allow(clippy::drop_non_drop)]
            drop(listener);
            sys::remove_endpoint(&path);
        });
        let _ = &path2;
        let link = Link::open(
            &session,
            &token,
            &path2,
            std::process::id(),
            &LinkOptions::default(),
        )
        .unwrap();
        let sink = MonitorSink::new(Duration::from_millis(300));
        assert!(sink.publish(link).is_ok());
        let started = Instant::now();
        assert_eq!(sink.send_fatal(&event()), Outcome::TimedOut);
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(250), "{took:?}");
        assert!(took < Duration::from_millis(1200), "{took:?}");
        t.join().unwrap();
    }

    #[test]
    fn a_broken_context_connection_does_not_condemn_a_link_while_its_record_is_in_flight() {
        let session = crate::role::random_hex().unwrap();
        let token = Token::generate().unwrap();
        let path = sys::prepare_endpoint(&session).unwrap();
        let listener = sys::bind(&path).unwrap();
        let path2 = path.clone();
        let t = std::thread::spawn(move || {
            let mut held = Vec::new();
            for _ in 0..2 {
                let conn = listener
                    .accept(Instant::now() + Duration::from_secs(5))
                    .unwrap()
                    .unwrap();
                let mut r = Reader::new();
                let _hello = r.next(&conn, Instant::now() + Duration::from_secs(5));
                ipc::send(
                    &conn,
                    &Message::HelloAck {
                        monitor_pid: std::process::id(),
                    },
                    Instant::now() + Duration::from_secs(2),
                )
                .unwrap();
                held.push(conn);
            }
            std::thread::sleep(Duration::from_millis(2500));
            drop(held);
            #[allow(clippy::drop_non_drop)]
            drop(listener);
            sys::remove_endpoint(&path);
        });
        let opts = LinkOptions {
            ack_timeout: MIN_ACK_TIMEOUT,
            survived_grace: Duration::from_millis(1),
            ..LinkOptions::default()
        };
        let link = Link::open(&session, &token, &path2, std::process::id(), &opts).unwrap();
        assert!(link.is_healthy());
        // A half-written heartbeat marks the context connection broken.
        link.ctx_broken.store(true, Ordering::Release);
        assert!(!link.is_healthy(), "no record: the link is condemned");
        // The record is claimed: the monitor may be serving it, so it is not killed.
        link.sent.store(true, Ordering::Release);
        assert!(link.is_healthy(), "claimed, not yet stamped");
        link.claimed_ms.store(
            link.born.elapsed().as_millis() as u64 + 1,
            Ordering::Release,
        );
        assert!(link.is_healthy(), "record in flight");
        // After the grace the record counts as used and the link is replaced.
        std::thread::sleep(link.survived_grace + Duration::from_millis(100));
        assert!(!link.is_healthy(), "grace over");
        t.join().unwrap();
    }

    #[test]
    fn a_sink_with_no_link_fails() {
        let sink = MonitorSink::new(Duration::from_millis(100));
        assert_eq!(sink.send_fatal(&event()), Outcome::Failed);
        assert!(sink.current().is_none());
    }

    #[test]
    fn the_ack_timeout_is_clamped_into_the_handler_budget() {
        let o = |ms| LinkOptions {
            ack_timeout: Duration::from_millis(ms),
            ..LinkOptions::default()
        };
        assert_eq!(o(0).clamped_ack(), MIN_ACK_TIMEOUT);
        assert_eq!(o(2000).clamped_ack(), Duration::from_secs(2));
        assert_eq!(o(60_000).clamped_ack(), MAX_ACK_TIMEOUT);
        // The rule of the design: wait plus the marker write fits the 5 s budget.
        assert!(MAX_ACK_TIMEOUT + Duration::from_secs(1) <= Duration::from_secs(5));
    }
}
