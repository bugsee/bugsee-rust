//
//  endpoint.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The session endpoint against the real server and the real sender, in one
//! process (the server runs on a thread and is told this process is the host), and
//! with hostile peers.

#![cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use bugsee_monitor::proto::{self, Channel, CrashRecord, Hello, Message};
use bugsee_monitor::server::{Observed, Server};
use bugsee_monitor::testing::RawConn;
use bugsee_monitor::{Link, LinkOptions, MonitorSink, Token};
use bugsee_native_api::{
    CrashEvent, EventKind, EvidenceSink, FrameDemand, Origin, Outcome, Ticket,
};

fn event(tid: u32, seq: u64) -> CrashEvent {
    CrashEvent {
        kind: EventKind::Signal,
        origin: Origin::Fault,
        may_recover: false,
        frames: FrameDemand::Full,
        signo: 11,
        code: 1,
        native_code: 0,
        address: 0xdead,
        pc: 0x1000,
        fp: 0x2000,
        sp: 0x3000,
        tid,
        fault_seq: seq,
        time_ms: 0,
        saved: std::ptr::null(),
        ctx: std::ptr::null(),
    }
}

struct Fixture {
    session: String,
    token: Token,
    endpoint: std::path::PathBuf,
    stop: Arc<AtomicBool>,
    server: Option<thread::JoinHandle<Observed>>,
}

impl Fixture {
    fn new() -> Fixture {
        Fixture::with_host_pid(std::process::id())
    }

    fn with_host_pid(host_pid: u32) -> Fixture {
        let session: String = (0..2)
            .map(|_| Token::generate().unwrap().as_str().to_owned())
            .collect::<String>()[..32]
            .to_owned();
        let token = Token::generate().unwrap();
        let endpoint = bugsee_monitor::testing::prepare_endpoint(&session).expect("prepare");
        let server = Server::bind(&session, &token, host_pid, &endpoint).expect("bind");
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let handle = thread::spawn(move || server.run(|| stop2.load(Ordering::Acquire)));
        Fixture {
            session,
            token,
            endpoint,
            stop,
            server: Some(handle),
        }
    }

    fn link(&self) -> Link {
        Link::open(
            &self.session,
            &self.token,
            &self.endpoint,
            std::process::id(),
            &LinkOptions::default(),
        )
        .expect("link")
    }

    fn raw(&self) -> RawConn {
        RawConn::connect(&self.endpoint, Duration::from_secs(2)).expect("raw")
    }

    fn hello(&self, channel: Channel, pid: u32) -> Vec<u8> {
        proto::encode(&Message::Hello(Hello {
            session: self.session.clone(),
            token: self.token.as_str().to_owned(),
            pid,
            channel,
        }))
    }

    fn finish(mut self) -> Observed {
        self.stop.store(true, Ordering::Release);
        self.server.take().unwrap().join().unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.server.take() {
            let _ = h.join();
        }
    }
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !f() {
        assert!(Instant::now() < end, "timed out: {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

fn sink_for(link: Link) -> Arc<MonitorSink> {
    let sink = Arc::new(MonitorSink::new(Duration::from_secs(2)));
    assert!(sink.publish(link).is_ok());
    sink
}

#[test]
fn heartbeat_goodbye_and_the_fatal_record_round_trip() {
    let fx = Fixture::new();
    let link = fx.link();
    assert_eq!(link.monitor_pid(), std::process::id());
    assert!(link.is_healthy());
    for i in 0..3 {
        assert!(link.heartbeat(&proto::Heartbeat {
            pid: 0,
            seq: 0,
            rss_kb: 100 + i,
            threads: 4,
            app_state: 1,
        }));
    }
    let sink = sink_for(link);
    assert_eq!(sink.commit(&event(7, 42), Ticket::NONE), Outcome::Done);
    // Only one fatal record per link.
    assert_eq!(sink.commit(&event(8, 43), Ticket::NONE), Outcome::Failed);
    assert!(sink.current().unwrap().goodbye());
    let seen = fx.finish();
    assert!(seen.goodbye);
    assert_eq!(seen.heartbeats, 3);
    assert_eq!(seen.last_heartbeat.unwrap().rss_kb, 102);
    let crash: CrashRecord = seen.crash.expect("crash record");
    assert_eq!((crash.tid, crash.fault_seq, crash.signo), (7, 42, 11));
    assert_eq!(crash.pid, std::process::id());
    assert_eq!(crash.address, 0xdead);
}

fn assert_still_serving(fx: &Fixture) {
    let link = fx.link();
    assert!(link.heartbeat(&proto::Heartbeat {
        pid: 0,
        seq: 0,
        rss_kb: 1,
        threads: 1,
        app_state: 0,
    }));
}

#[test]
fn a_wrong_token_session_or_pid_is_closed_without_effect() {
    let fx = Fixture::new();
    let other = Token::generate().unwrap();
    let bad_token = proto::encode(&Message::Hello(Hello {
        session: fx.session.clone(),
        token: other.as_str().to_owned(),
        pid: std::process::id(),
        channel: Channel::Context,
    }));
    let bad_session = proto::encode(&Message::Hello(Hello {
        session: other.as_str().to_owned(),
        token: fx.token.as_str().to_owned(),
        pid: std::process::id(),
        channel: Channel::Context,
    }));
    let bad_pid = fx.hello(Channel::Context, std::process::id().wrapping_add(1));
    for bytes in [bad_token, bad_session, bad_pid] {
        let c = fx.raw();
        c.send(&bytes).unwrap();
        assert!(c.closed_within(Duration::from_secs(3)));
    }
    // A forged crash record needs the same proof first.
    let c = fx.raw();
    c.send(&proto::encode(&Message::Crash(CrashRecord {
        pid: std::process::id(),
        tid: 1,
        fault_seq: 1,
        kind: 0,
        origin: 0,
        signo: 11,
        code: 0,
        native_code: 0,
        address: 0,
        pc: 0,
        fp: 0,
        sp: 0,
        time_ms: 0,
    })))
    .unwrap();
    assert!(c.closed_within(Duration::from_secs(3)));
    assert_still_serving(&fx);
    assert!(fx.finish().crash.is_none());
}

#[test]
fn oversized_unknown_and_noise_frames_close_the_connection() {
    let fx = Fixture::new();
    let mut frames: Vec<Vec<u8>> = vec![
        vec![proto::VERSION, 1, 0xff, 0xff],
        vec![proto::VERSION, 1, 0x00, 0x10],
        vec![proto::VERSION, 99, 4, 0, 0, 0, 0, 0],
        vec![0, 0, 0, 0],
        vec![0xff; 4096],
    ];
    let mut x: u32 = 7;
    frames.push(
        (0..2000)
            .map(|_| {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (x >> 24) as u8
            })
            .collect(),
    );
    for f in frames {
        let c = fx.raw();
        let _ = c.send(&f);
        // Well inside the 2 s hello deadline: refused from the header.
        assert!(
            c.closed_within(Duration::from_secs(1)),
            "{:?}",
            &f[..f.len().min(8)]
        );
    }
    assert_still_serving(&fx);
}

#[test]
fn silent_strangers_cannot_lock_the_host_out_and_are_dropped_at_the_deadline() {
    let fx = Fixture::new();
    // Many more strangers than the server's hard cap on live connections, none
    // speaking, all still holding, arriving steadily: eviction of the
    // longest-waiting stranger is what keeps the count down and the host's place
    // free. (A burst faster than the evicted connections can end is the documented
    // same-user flood.)
    let silent: Vec<RawConn> = (0..50)
        .filter_map(|_| {
            thread::sleep(Duration::from_millis(15));
            RawConn::connect(&fx.endpoint, Duration::from_millis(300)).ok()
        })
        .collect();
    assert!(
        silent.len() > 40,
        "only {} strangers connected",
        silent.len()
    );
    // The host connects while they are all still there.
    assert_still_serving(&fx);
    let started = Instant::now();
    for c in &silent {
        assert!(c.closed_within(Duration::from_secs(6)));
    }
    assert!(started.elapsed() < Duration::from_secs(6));
    assert_still_serving(&fx);
}

#[test]
fn a_message_dribbled_one_byte_at_a_time_and_two_in_one_write_are_both_read() {
    let fx = Fixture::new();
    let mut c = fx.raw();
    for b in fx.hello(Channel::Context, std::process::id()) {
        c.send(&[b]).unwrap();
        thread::sleep(Duration::from_millis(2));
    }
    assert!(matches!(
        c.read(Duration::from_secs(2)),
        Some(Message::HelloAck { .. })
    ));
    let mut two = proto::encode(&Message::Heartbeat(proto::Heartbeat {
        pid: std::process::id(),
        seq: 1,
        rss_kb: 5,
        threads: 1,
        app_state: 0,
    }));
    two.extend(proto::encode(&Message::Heartbeat(proto::Heartbeat {
        pid: std::process::id(),
        seq: 2,
        rss_kb: 6,
        threads: 1,
        app_state: 0,
    })));
    c.send(&two).unwrap();
    drop(c);
    let seen = fx.finish();
    assert_eq!(seen.heartbeats, 2);
    assert_eq!(seen.last_heartbeat.unwrap().rss_kb, 6);
}

#[test]
fn a_host_that_is_not_the_one_the_monitor_expects_is_refused() {
    // The monitor was told another process is its host; this process has the
    // session and the token, and still gets nothing.
    let fx = Fixture::with_host_pid(std::process::id().wrapping_add(1));
    assert!(Link::open(
        &fx.session,
        &fx.token,
        &fx.endpoint,
        std::process::id(),
        &LinkOptions {
            connect_timeout: Duration::from_secs(2),
            ..LinkOptions::default()
        }
    )
    .is_err());
    assert!(fx.finish().heartbeats == 0);
}

/// The kernel's peer pid, not the pid a hello declares, decides: a process that has
/// the session and the token and declares the host's pid is still not the host.
#[test]
fn a_hello_that_declares_the_hosts_pid_from_another_process_is_refused() {
    let host_pid = std::process::id().wrapping_add(1);
    let fx = Fixture::with_host_pid(host_pid);
    let mut c = fx.raw();
    c.send(&fx.hello(Channel::Context, host_pid)).unwrap();
    assert!(c.read(Duration::from_millis(1500)).is_none());
    assert!(c.closed_within(Duration::from_secs(3)));
    assert_eq!(fx.finish().heartbeats, 0);
}

#[test]
fn a_channel_cannot_be_taken_twice_and_is_free_again_after_it_closes() {
    let fx = Fixture::new();
    let mut first = fx.raw();
    first
        .send(&fx.hello(Channel::Crash, std::process::id()))
        .unwrap();
    assert!(matches!(
        first.read(Duration::from_secs(2)),
        Some(Message::HelloAck { .. })
    ));
    let second = fx.raw();
    second
        .send(&fx.hello(Channel::Crash, std::process::id()))
        .unwrap();
    assert!(second.closed_within(Duration::from_secs(3)));
    drop(first);
    // The slot is released when the first connection ends.
    let mut again = None;
    wait_for("the crash channel to be free", || {
        let mut c = fx.raw();
        c.send(&fx.hello(Channel::Crash, std::process::id()))
            .unwrap();
        let ok = matches!(
            c.read(Duration::from_secs(1)),
            Some(Message::HelloAck { .. })
        );
        if ok {
            again = Some(c);
        }
        ok
    });
    assert!(again.is_some());
}

fn record(pid: u32, seq: u64) -> Vec<u8> {
    proto::encode(&Message::Crash(CrashRecord {
        pid,
        tid: 1,
        fault_seq: seq,
        kind: 0,
        origin: 0,
        signo: 11,
        code: 0,
        native_code: 0,
        address: 0,
        pc: 0,
        fp: 0,
        sp: 0,
        time_ms: 0,
    }))
}

#[test]
fn only_the_hosts_first_record_is_accepted() {
    let fx = Fixture::new();
    let mut c = fx.raw();
    c.send(&fx.hello(Channel::Crash, std::process::id()))
        .unwrap();
    assert!(matches!(
        c.read(Duration::from_secs(2)),
        Some(Message::HelloAck { .. })
    ));
    let status = |c: &mut RawConn| match c.read(Duration::from_secs(2)) {
        Some(Message::Ack(a)) => a.status,
        other => panic!("{other:?}"),
    };
    // A record that names another process (a forked child sharing the socket).
    c.send(&record(std::process::id().wrapping_add(1), 1))
        .unwrap();
    assert_eq!(status(&mut c), proto::AckStatus::Rejected);
    c.send(&record(std::process::id(), 2)).unwrap();
    assert_eq!(status(&mut c), proto::AckStatus::NoDump);
    c.send(&record(std::process::id(), 3)).unwrap();
    assert_eq!(status(&mut c), proto::AckStatus::Rejected);
    drop(c);
    assert_eq!(fx.finish().crash.unwrap().fault_seq, 2);
}

#[test]
fn the_sender_fails_fast_when_the_monitor_is_gone() {
    let fx = Fixture::new();
    let link = fx.link();
    let sink = sink_for(link);
    drop(fx); // the server stops and closes its connections
    let started = Instant::now();
    let out = sink.commit(&event(1, 1), Ticket::NONE);
    assert!(
        matches!(out, Outcome::Failed | Outcome::TimedOut),
        "{out:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(3));
    // And it stays failed, quickly, with no second wait.
    let started = Instant::now();
    assert_eq!(sink.commit(&event(1, 2), Ticket::NONE), Outcome::Failed);
    assert!(started.elapsed() < Duration::from_millis(500));
}

#[cfg(unix)]
#[test]
fn a_forked_child_neither_sends_nor_disturbs_the_parents_connection() {
    let fx = Fixture::new();
    let sink = sink_for(fx.link());
    // SAFETY: the child calls only the sink's crash-time methods and `_exit`.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        // Child 1: the fork hook ran. Both descriptors are now the null device
        // and still close-on-exec.
        sink.after_fork_child();
        let ok_fds = sink.current().unwrap().raw_fds().iter().all(|fd| {
            // SAFETY: queries on descriptors this process holds.
            unsafe {
                let mut st: libc::stat = std::mem::zeroed();
                let mut nul: libc::stat = std::mem::zeroed();
                libc::fstat(*fd, &mut st);
                libc::stat(c"/dev/null".as_ptr(), &mut nul);
                (st.st_mode & libc::S_IFMT) == libc::S_IFCHR
                    && st.st_rdev == nul.st_rdev
                    && libc::fcntl(*fd, libc::F_GETFD) & libc::FD_CLOEXEC != 0
            }
        });
        if !ok_fds {
            // SAFETY: ends the child at once.
            unsafe { libc::_exit(12) };
        }
        let a = sink.commit(&event(1, 1), Ticket::NONE);
        let code = if a == Outcome::Failed { 0 } else { 10 };
        // SAFETY: ends the child at once.
        unsafe { libc::_exit(code) };
    }
    let mut status = 0;
    // SAFETY: waits for the child just created.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "hook case"
    );

    // SAFETY: as above.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        // Child 2: the hook did not run (a fork racing its publication). The
        // process-id guard alone must stop the send.
        let a = sink.commit(&event(2, 2), Ticket::NONE);
        let code = if a == Outcome::Failed { 0 } else { 11 };
        // SAFETY: ends the child at once.
        unsafe { libc::_exit(code) };
    }
    // SAFETY: as above.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "guard case"
    );

    // Child 3: the application closes the descriptor numbers after the hook and
    // reuses one for its own file, and then the sink is dropped. The SDK must not
    // close the application's file.
    // SAFETY: as above.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        sink.after_fork_child();
        let fd = sink.current().unwrap().raw_fds()[0];
        // SAFETY: closes a descriptor this child holds, then opens a file that
        // gets the same number; `fstat` and `_exit` only.
        let code = unsafe {
            libc::close(fd);
            // Other test threads may hold lower free numbers; put the file on `fd`.
            let tmp = libc::open(c"/dev/zero".as_ptr(), libc::O_RDONLY);
            let mine = libc::dup2(tmp, fd);
            if tmp != fd {
                libc::close(tmp);
            }
            if mine != fd {
                13
            } else {
                // The hook may run again in this process (a fork inside this child): it must not
                // replace the application's file with the null device.
                sink.after_fork_child();
                drop(sink);
                let mut st: libc::stat = std::mem::zeroed();
                let mut zero: libc::stat = std::mem::zeroed();
                libc::stat(c"/dev/zero".as_ptr(), &mut zero);
                if libc::fstat(mine, &mut st) == 0 && st.st_rdev == zero.st_rdev {
                    0
                } else {
                    14
                }
            }
        };
        // SAFETY: ends the child at once.
        unsafe { libc::_exit(code) };
    }
    // SAFETY: as above.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "drop case: exit {}",
        libc::WEXITSTATUS(status)
    );

    // The parent's own link still works, and the server never saw a child.
    assert_eq!(sink.commit(&event(3, 3), Ticket::NONE), Outcome::Done);
    let seen = fx.finish();
    assert_eq!(seen.crash.unwrap().fault_seq, 3);
}

#[test]
fn a_link_refuses_a_server_that_is_not_the_monitor_it_started() {
    let fx = Fixture::new();
    // The host believes it started process `pid + 1`; whoever answers is this one.
    let err = Link::open(
        &fx.session,
        &fx.token,
        &fx.endpoint,
        std::process::id().wrapping_add(1),
        &LinkOptions::default(),
    );
    assert!(err.is_err());
}

/// A server that is not the monitor that was started is refused before the first
/// byte: the secret is never sent to it.
#[cfg(unix)]
#[test]
fn nothing_is_sent_to_a_server_that_is_not_the_monitor_it_started() {
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    let dir = std::env::temp_dir().join(format!("bgs-wrongpid-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join("s");
    let listener = UnixListener::bind(&path).unwrap();
    let reader = std::thread::spawn(move || {
        let mut total = 0usize;
        // Several connections may be tried; read each until it closes or goes quiet.
        listener.set_nonblocking(true).unwrap();
        let end = std::time::Instant::now() + Duration::from_millis(1500);
        let mut held = Vec::new();
        while std::time::Instant::now() < end {
            match listener.accept() {
                Ok((c, _)) => {
                    let _ = c.set_read_timeout(Some(Duration::from_millis(50)));
                    held.push(c);
                }
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
            for c in held.iter_mut() {
                let mut b = [0u8; 256];
                if let Ok(n) = c.read(&mut b) {
                    total += n;
                }
            }
        }
        total
    });
    let session = Token::generate().unwrap();
    let token = Token::generate().unwrap();
    let err = Link::open(
        &session.as_str()[..32],
        &token,
        &path,
        std::process::id().wrapping_add(1),
        &LinkOptions::default(),
    );
    assert!(err.is_err());
    assert_eq!(reader.join().unwrap(), 0, "bytes reached an impostor");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A socket in a directory that others can enter is not trusted, and nothing is
/// sent to it, not even the secret.
#[cfg(unix)]
#[test]
fn a_loose_directory_is_refused_before_anything_is_sent() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    let dir = std::env::temp_dir().join(format!("bgs-loose-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = dir.join("0123456789abcdef.s");
    let l = UnixListener::bind(&path).unwrap();
    l.set_nonblocking(true).unwrap();
    let token = Token::generate().unwrap();
    let session = Token::generate().unwrap();
    let r = Link::open(
        session.as_str(),
        &token,
        &path,
        std::process::id(),
        &LinkOptions {
            connect_timeout: Duration::from_millis(300),
            ..LinkOptions::default()
        },
    );
    assert!(r.is_err());
    // The impostor saw no connection and no bytes.
    assert!(l.accept().is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
