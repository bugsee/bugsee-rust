//
//  server.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The monitor's endpoint: accepts the host's two connections, authenticates them,
//! and serves the context and crash channels.
//!
//! Everything a connection sends is untrusted bytes from a possibly damaged
//! process, or from another process of the machine that found the socket. A
//! connection becomes a host connection only after a first message that proves all
//! of: the session id, the per-session secret (compared in constant time), the
//! host's process id as the kernel reports it for the connecting process, and the
//! same user. Until then it has two seconds, one frame and no effect.
//!
//! There is one host per monitor, so there are at most two live connections (one
//! per channel). A third, or a repeat of a channel that is still open, is closed.

#![forbid(unsafe_code)]

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::ipc::{self, ReadError, Reader};
use crate::proto::{Ack, AckStatus, Channel, CrashRecord, Heartbeat, Hello, Message};
use crate::sys;

/// How long a new connection has to present a valid first message.
pub const HELLO_DEADLINE: Duration = Duration::from_secs(2);
/// How often the accept loop looks at its own stop conditions (the host is gone, or
/// said goodbye): a clean stop of the host waits for this at most once, so it is also
/// what a short-lived host pays at exit.
const POLL: Duration = Duration::from_millis(100);
/// How often an idle connection's thread looks at its stop conditions. Longer than
/// [`POLL`] (an idle monitor should wake little, and a connection that ends does so
/// by its peer closing, not by this), and the accept loop's wake is what a stop
/// waits for.
const CONN_POLL: Duration = Duration::from_millis(250);
/// The most admitted connections: one per channel. Threads of connections that are
/// still waiting for their first message are bounded separately.
const MAX_CONNECTIONS: usize = 2;
/// The most connections that may be waiting for their first message. When another
/// arrives, the one that has waited longest is dropped, so strangers that say
/// nothing can delay the host by no more than a moment, never lock it out.
const MAX_PENDING: usize = 4;

/// A connection that has not yet been admitted.
struct Pending {
    evict: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
}
/// After a goodbye the host is about to exit; the monitor waits this long for the
/// host to be gone before it ends anyway.
const GOODBYE_GRACE: Duration = Duration::from_secs(10);
/// The most messages taken from a connection after the server was told to stop.
const MAX_DRAIN: usize = 64;
/// The most a reply may take to send.
const REPLY_DEADLINE: Duration = Duration::from_secs(2);

/// What the monitor does with the one fatal record it accepts.
///
/// It runs on the connection's thread, outside every lock of the hub, while the host
/// waits for the acknowledgement: it may take as long as a dump takes, and what it
/// returns is the acknowledgement. A panic in it is the implementation's to catch.
///
/// The host does not wait for ever: it gives up after its acknowledgement timeout
/// (two seconds by default, three at most) and carries on with its in-process
/// evidence, so a dump that takes longer loses its acknowledgement, not its files
/// (the monitor finishes and publishes regardless, and recovery waits for it). An
/// engine is expected to suspend the faulting process for the dump (the dump
/// engines to come will), so that carrying on costs nothing.
pub trait CrashHandler: Send + Sync {
    /// Handle the record of the host's fatal fault and say what became of it.
    fn handle(&self, record: &CrashRecord) -> AckStatus;
}

/// What the monitor learned from the host.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Observed {
    /// The host said goodbye: it is ending normally.
    pub goodbye: bool,
    /// How many heartbeats were accepted.
    pub heartbeats: u64,
    /// The last accepted heartbeat.
    pub last_heartbeat: Option<Heartbeat>,
    /// The fatal crash record, if the host sent one the monitor accepted.
    pub crash: Option<CrashRecord>,
}

/// Compare two secrets without stopping at the first difference.
fn secret_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut diff = u8::from(a.len() != b.len());
    for i in 0..a.len().max(b.len()) {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    diff == 0
}

/// What an authenticated connection may do, and what it did. The decisions are here
/// (no I/O) so they can be tested without sockets.
pub(crate) struct Hub {
    session: String,
    token: String,
    host_pid: u32,
    state: Mutex<Observed>,
    open: Mutex<[bool; 2]>,
    handler: Option<Arc<dyn CrashHandler>>,
}

/// The result of the first message.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Admit {
    Yes(Channel),
    No,
}

impl Hub {
    #[cfg(test)]
    pub(crate) fn new(session: &str, token: &str, host_pid: u32) -> Hub {
        Hub::with_handler(session, token, host_pid, None)
    }

    pub(crate) fn with_handler(
        session: &str,
        token: &str,
        host_pid: u32,
        handler: Option<Arc<dyn CrashHandler>>,
    ) -> Hub {
        Hub {
            handler,
            session: session.to_owned(),
            token: token.to_owned(),
            host_pid,
            state: Mutex::new(Observed::default()),
            open: Mutex::new([false; 2]),
        }
    }

    pub(crate) fn observed(&self) -> Observed {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Decide on a connection's first message. `peer_pid` and `same_user` are what
    /// the kernel says about the connecting process.
    pub(crate) fn admit(&self, hello: &Hello, peer_pid: Option<u32>, same_user: bool) -> Admit {
        let proven = same_user
            && secret_eq(&hello.session, &self.session)
            && secret_eq(&hello.token, &self.token)
            && hello.pid == self.host_pid
            // The connecting process must be the host, as the kernel says.
            && crate::ipc::peer_pid_is(peer_pid, self.host_pid);
        if !proven {
            return Admit::No;
        }
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        let slot = &mut open[hello.channel as usize];
        if *slot {
            return Admit::No;
        }
        *slot = true;
        Admit::Yes(hello.channel)
    }

    pub(crate) fn release(&self, channel: Channel) {
        self.open.lock().unwrap_or_else(|e| e.into_inner())[channel as usize] = false;
    }

    /// Handle one message of an admitted connection. `Err` ends the connection.
    pub(crate) fn on_message(&self, channel: Channel, msg: Message) -> Result<Option<Message>, ()> {
        match (channel, msg) {
            (Channel::Context, Message::Heartbeat(h)) => {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                // A heartbeat from another pid, or one that does not advance, is
                // noise, not a reason to drop the connection.
                let newer = st.last_heartbeat.is_none_or(|l| h.seq > l.seq);
                if h.pid == self.host_pid && newer {
                    st.heartbeats += 1;
                    st.last_heartbeat = Some(h);
                }
                Ok(None)
            }
            (Channel::Context, Message::Goodbye { pid }) => {
                if pid == self.host_pid {
                    self.state.lock().unwrap_or_else(|e| e.into_inner()).goodbye = true;
                }
                Ok(None)
            }
            (Channel::Crash, Message::Crash(rec)) => {
                let accepted = {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    // A forked child that kept the descriptor, or a second record:
                    // refused, and the host's own marker stands.
                    let ok = rec.pid == self.host_pid && st.crash.is_none();
                    if ok {
                        st.crash = Some(rec);
                    }
                    ok
                };
                // The dump runs with no lock held: heartbeats and the observer
                // must not wait for it.
                let status = match (accepted, &self.handler) {
                    (false, _) => AckStatus::Rejected,
                    (true, Some(h)) => h.handle(&rec),
                    // No handler: the record is kept and the host is told no dump
                    // was made, so it falls back to its in-process evidence.
                    (true, None) => AckStatus::NoDump,
                };
                Ok(Some(Message::Ack(Ack {
                    fault_seq: rec.fault_seq,
                    tid: rec.tid,
                    status,
                })))
            }
            // Anything else on a channel is a protocol violation.
            _ => Err(()),
        }
    }
}

/// The listening monitor.
pub struct Server {
    listener: Option<sys::Listener>,
    path: PathBuf,
    hub: Arc<Hub>,
}

impl Server {
    /// Bind the endpoint the host prepared at `endpoint` and start listening.
    /// Nothing can connect before this returns, and the caller says it is ready
    /// only after it does.
    pub fn bind(
        session: &str,
        token: &crate::role::Token,
        host_pid: u32,
        endpoint: &std::path::Path,
    ) -> io::Result<Server> {
        Server::bind_with(session, token, host_pid, endpoint, None)
    }

    /// [`bind`](Self::bind) with the handler that takes the fatal record. Without
    /// one the record is kept and acknowledged as "no dump".
    pub fn bind_with(
        session: &str,
        token: &crate::role::Token,
        host_pid: u32,
        endpoint: &std::path::Path,
        handler: Option<Arc<dyn CrashHandler>>,
    ) -> io::Result<Server> {
        let listener = sys::bind(endpoint)?;
        Ok(Server {
            listener: Some(listener),
            path: endpoint.to_owned(),
            hub: Arc::new(Hub::with_handler(
                session,
                token.as_str(),
                host_pid,
                handler,
            )),
        })
    }

    /// The endpoint path.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Serve until `host_gone` says so (or a goodbye was followed by the grace
    /// period), then stop every connection and return what was learned.
    pub fn run(&self, host_gone: impl FnMut() -> bool) -> Observed {
        self.run_then(host_gone, || {})
    }

    /// As [`Server::run`], calling `on_stop` once the loop has decided to end, for
    /// whatever reason (the host is gone, or it said goodbye), before the
    /// connection threads are joined: a thread wedged in the engine would keep
    /// the join from returning.
    pub fn run_then(
        &self,
        mut host_gone: impl FnMut() -> bool,
        on_stop: impl FnOnce(),
    ) -> Observed {
        let Some(listener) = self.listener.as_ref() else {
            return self.hub.observed();
        };
        let stop = Arc::new(AtomicBool::new(false));
        let live = Arc::new(AtomicUsize::new(0));
        let mut pending: Vec<Pending> = Vec::new();
        let mut threads: Vec<thread::JoinHandle<()>> = Vec::new();
        let mut goodbye_at: Option<Instant> = None;
        loop {
            if host_gone() {
                break;
            }
            let seen = self.hub.observed();
            if seen.goodbye {
                let at = *goodbye_at.get_or_insert_with(Instant::now);
                if at.elapsed() > GOODBYE_GRACE {
                    break;
                }
            }
            match listener.accept(Instant::now() + POLL) {
                Ok(Some(conn)) => {
                    pending.retain(|p| !p.done.load(Ordering::Acquire));
                    if pending.len() >= MAX_PENDING {
                        // The longest-waiting stranger not already told to go makes
                        // room.
                        if let Some(i) = pending
                            .iter()
                            .position(|p| !p.evict.load(Ordering::Acquire))
                        {
                            pending.remove(i).evict.store(true, Ordering::Release);
                        }
                    }
                    if live.load(Ordering::Acquire) >= MAX_CONNECTIONS + 8 * MAX_PENDING {
                        continue; // dropped: closed at once
                    }
                    live.fetch_add(1, Ordering::AcqRel);
                    let mine = Pending {
                        evict: Arc::new(AtomicBool::new(false)),
                        done: Arc::new(AtomicBool::new(false)),
                    };
                    let (evict, done) = (mine.evict.clone(), mine.done.clone());
                    let (hub, stop) = (self.hub.clone(), stop.clone());
                    let live2 = live.clone();
                    let spawned = thread::Builder::new()
                        .name("bugsee-monitor-conn".into())
                        .spawn(move || {
                            serve_conn(&hub, &conn, &stop, &evict, &done);
                            done.store(true, Ordering::Release);
                            live2.fetch_sub(1, Ordering::AcqRel);
                        });
                    match spawned {
                        Ok(h) => {
                            threads.push(h);
                            pending.push(mine);
                        }
                        Err(_) => {
                            live.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    threads.retain(|h| !h.is_finished());
                }
                Ok(None) => threads.retain(|h| !h.is_finished()),
                Err(_) => thread::sleep(POLL),
            }
        }
        stop.store(true, Ordering::Release);
        on_stop();
        for h in threads {
            let _ = h.join();
        }
        self.hub.observed()
    }
}

/// Start the wind-down watchdog of `serve`: once the server has decided to stop (the host is gone, or the goodbye grace has passed), it ends the
/// process if `session`'s progress counter stands still or the ceiling passes (see
/// `role::watch_wind_down`). Lives here because this file is the one place of the
/// crate that starts plain threads, all of them in the monitor process, which never
/// installs crash handlers (the allow-list of the thread lint in the core crate
/// names this file, not the crate), and it is specific on purpose: it cannot become
/// a general way to start a thread in the host.
pub(crate) fn spawn_wind_down_watchdog(session: Arc<crate::handshake::Session>) {
    let _ = thread::Builder::new()
        .name("bugsee-monitor-deadline".into())
        .spawn(move || {
            crate::role::watch_wind_down(
                || session.counter(),
                crate::role::WIND_DOWN_STALL,
                crate::role::WIND_DOWN_CEILING,
                Duration::from_millis(500),
            );
            // Not `exit`: its handlers and loader work can wait on the very thread
            // that is wedged. The endpoint of this monitor stays behind (the next
            // bind sweeps it on Unix); the kernel releases the lock and the claim.
            sys::terminate_now(crate::role::EXIT_FAILED);
        });
}

impl Drop for Server {
    fn drop(&mut self) {
        // Close the socket first: a file that is still open cannot be removed on
        // Windows.
        self.listener = None;
        sys::remove_endpoint(&self.path);
    }
}

fn serve_conn(
    hub: &Hub,
    conn: &sys::Conn,
    stop: &AtomicBool,
    evict: &AtomicBool,
    admitted: &AtomicBool,
) {
    let mut reader = Reader::new();
    // The first message decides everything. Waited for in short slices so a
    // stranger that is evicted, or a server that is stopping, ends at once.
    let hello_deadline = Instant::now() + HELLO_DEADLINE;
    let hello = loop {
        if evict.load(Ordering::Acquire) || stop.load(Ordering::Acquire) {
            return;
        }
        let slice = Instant::now() + Duration::from_millis(100);
        match reader.next(conn, slice.min(hello_deadline)) {
            Ok(Message::Hello(h)) => break h,
            Err(ReadError::TimedOut) if Instant::now() < hello_deadline => {}
            _ => return,
        }
    };
    let peer = conn.peer();
    let channel = match hub.admit(&hello, peer.pid, peer.same_user) {
        Admit::Yes(c) => c,
        Admit::No => return,
    };
    admitted.store(true, Ordering::Release);
    let ack = Message::HelloAck {
        monitor_pid: std::process::id(),
    };
    if ipc::send(conn, &ack, Instant::now() + REPLY_DEADLINE).is_ok() {
        let mut drained = 0;
        loop {
            // Once told to stop, take what has already arrived (a host that died
            // right after sending its record must not lose it), then end.
            let stopping = stop.load(Ordering::Acquire);
            if stopping {
                drained += 1;
                if drained > MAX_DRAIN {
                    break;
                }
            }
            let wait = if stopping { Duration::ZERO } else { CONN_POLL };
            match reader.next(conn, Instant::now() + wait) {
                Ok(msg) => match hub.on_message(channel, msg) {
                    Ok(Some(reply)) => {
                        if ipc::send(conn, &reply, Instant::now() + REPLY_DEADLINE).is_err() {
                            break;
                        }
                    }
                    Ok(None) => {}
                    Err(()) => break,
                },
                Err(ReadError::TimedOut) if !stopping => {}
                Err(_) => break,
            }
        }
    }
    hub.release(channel);
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: &str = "0123456789abcdef0123456789abcdef";
    const T: &str = "fedcba9876543210fedcba9876543210";

    fn hello(channel: Channel, pid: u32) -> Hello {
        Hello {
            session: S.into(),
            token: T.into(),
            pid,
            channel,
        }
    }

    #[test]
    fn secrets_compare_exactly() {
        assert!(secret_eq(T, T));
        assert!(!secret_eq(T, S));
        assert!(!secret_eq(T, &T[..31]));
        assert!(!secret_eq("", T));
    }

    #[test]
    fn a_connection_must_prove_session_token_pid_and_user() {
        let hub = Hub::new(S, T, 100);
        let ok = hello(Channel::Context, 100);
        assert_eq!(
            hub.admit(&ok, Some(100), true),
            Admit::Yes(Channel::Context)
        );
        hub.release(Channel::Context);
        // Wrong user, wrong peer pid, wrong declared pid, wrong token, wrong session.
        assert_eq!(hub.admit(&ok, Some(100), false), Admit::No);
        assert_eq!(hub.admit(&ok, Some(101), true), Admit::No);
        assert_eq!(
            hub.admit(&hello(Channel::Context, 101), Some(100), true),
            Admit::No
        );
        let mut bad = ok.clone();
        bad.token = S.into();
        assert_eq!(hub.admit(&bad, Some(100), true), Admit::No);
        let mut bad = ok.clone();
        bad.session = T.into();
        assert_eq!(hub.admit(&bad, Some(100), true), Admit::No);
        // No answer from the kernel is no admission.
        assert_eq!(hub.admit(&ok, None, true), Admit::No);
    }

    #[test]
    fn one_connection_per_channel() {
        let hub = Hub::new(S, T, 100);
        let c = hello(Channel::Crash, 100);
        assert_eq!(hub.admit(&c, Some(100), true), Admit::Yes(Channel::Crash));
        assert_eq!(hub.admit(&c, Some(100), true), Admit::No);
        assert_eq!(
            hub.admit(&hello(Channel::Context, 100), Some(100), true),
            Admit::Yes(Channel::Context)
        );
        hub.release(Channel::Crash);
        assert_eq!(hub.admit(&c, Some(100), true), Admit::Yes(Channel::Crash));
    }

    fn rec(pid: u32) -> CrashRecord {
        CrashRecord {
            pid,
            tid: 5,
            fault_seq: 9,
            kind: 0,
            origin: 0,
            signo: 11,
            code: 1,
            native_code: 0,
            address: 0,
            pc: 0,
            fp: 0,
            sp: 0,
            time_ms: 0,
        }
    }

    /// Counts the records it is given.
    struct Counting(std::sync::atomic::AtomicUsize);
    impl CrashHandler for Counting {
        fn handle(&self, _: &CrashRecord) -> AckStatus {
            self.0.fetch_add(1, Ordering::SeqCst);
            AckStatus::Dumped
        }
    }

    #[test]
    fn only_the_hosts_first_record_reaches_the_handler() {
        let handler = Arc::new(Counting(AtomicUsize::new(0)));
        let hub = Hub::with_handler(S, T, 100, Some(handler.clone()));
        let status = |m: Result<Option<Message>, ()>| match m {
            Ok(Some(Message::Ack(a))) => a.status,
            other => panic!("{other:?}"),
        };
        // A forked child that kept the descriptor declares its own pid: refused, and
        // nothing is written for it.
        assert_eq!(
            status(hub.on_message(Channel::Crash, Message::Crash(rec(101)))),
            AckStatus::Rejected
        );
        assert_eq!(handler.0.load(Ordering::SeqCst), 0);
        assert_eq!(
            status(hub.on_message(Channel::Crash, Message::Crash(rec(100)))),
            AckStatus::Dumped,
            "the handler's answer is the acknowledgement"
        );
        assert_eq!(
            status(hub.on_message(Channel::Crash, Message::Crash(rec(100)))),
            AckStatus::Rejected
        );
        assert_eq!(handler.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_crash_record_from_another_pid_is_rejected_and_a_second_one_too() {
        let hub = Hub::new(S, T, 100);
        let status = |m: Result<Option<Message>, ()>| match m {
            Ok(Some(Message::Ack(a))) => a.status,
            other => panic!("{other:?}"),
        };
        // A forked child that kept the descriptor declares its own pid.
        assert_eq!(
            status(hub.on_message(Channel::Crash, Message::Crash(rec(101)))),
            AckStatus::Rejected
        );
        assert!(hub.observed().crash.is_none());
        assert_eq!(
            status(hub.on_message(Channel::Crash, Message::Crash(rec(100)))),
            AckStatus::NoDump
        );
        assert_eq!(hub.observed().crash, Some(rec(100)));
        assert_eq!(
            status(hub.on_message(Channel::Crash, Message::Crash(rec(100)))),
            AckStatus::Rejected
        );
    }

    #[test]
    fn messages_on_the_wrong_channel_end_the_connection() {
        let hub = Hub::new(S, T, 100);
        assert!(hub
            .on_message(Channel::Context, Message::Crash(rec(100)))
            .is_err());
        assert!(hub
            .on_message(Channel::Crash, Message::Goodbye { pid: 100 })
            .is_err());
        assert!(hub
            .on_message(Channel::Crash, Message::HelloAck { monitor_pid: 1 })
            .is_err());
    }

    #[test]
    fn heartbeats_count_only_from_the_host_and_only_forward() {
        let hub = Hub::new(S, T, 100);
        let hb = |pid, seq| {
            Message::Heartbeat(Heartbeat {
                pid,
                seq,
                rss_kb: 1,
                threads: 1,
                app_state: 0,
            })
        };
        hub.on_message(Channel::Context, hb(101, 1)).unwrap();
        hub.on_message(Channel::Context, hb(100, 5)).unwrap();
        hub.on_message(Channel::Context, hb(100, 5)).unwrap();
        hub.on_message(Channel::Context, hb(100, 4)).unwrap();
        hub.on_message(Channel::Context, hb(100, 6)).unwrap();
        let o = hub.observed();
        assert_eq!(o.heartbeats, 2);
        assert_eq!(o.last_heartbeat.unwrap().seq, 6);
        assert!(!o.goodbye);
        hub.on_message(Channel::Context, Message::Goodbye { pid: 101 })
            .unwrap();
        assert!(!hub.observed().goodbye);
        hub.on_message(Channel::Context, Message::Goodbye { pid: 100 })
            .unwrap();
        assert!(hub.observed().goodbye);
    }
}
