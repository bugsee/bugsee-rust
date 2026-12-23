//
//  ipc.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The deadline-bounded stream operations both ends use, over the per-OS
//! primitives of the `sys` layer, and the frame reader.
//!
//! [`write_all`] and [`read_exact`] are the crash path's two operations: they
//! allocate nothing, take no lock and retry only against one absolute deadline, so
//! a stopped and resumed host (the monitor freezes it while it dumps) counts the
//! frozen time against its budget instead of waiting it out again.

#![forbid(unsafe_code)]

use std::io;
use std::time::Instant;

use crate::proto::{self, Message, ProtoError, MAX_FRAME};
use crate::sys::Conn;

fn timed_out() -> io::Error {
    io::Error::from(io::ErrorKind::TimedOut)
}

/// Whether the kernel's answer names `want`. A missing answer (a system that cannot
/// tell, such as a Windows older than the peer-pid control) fails closed: there is
/// then no monitor and the host keeps its in-process handler.
pub(crate) fn peer_pid_is(pid: Option<u32>, want: u32) -> bool {
    pid == Some(want)
}

/// Write all of `buf`, or fail at `deadline`. Allocation-free.
pub(crate) fn write_all(conn: &Conn, buf: &[u8], deadline: Instant) -> io::Result<()> {
    write_all_counting(conn, buf, deadline, &mut 0)
}

/// [`write_all`], also telling how many bytes went out before it ended: a failure
/// with none written leaves the stream at a frame boundary.
pub(crate) fn write_all_counting(
    conn: &Conn,
    mut buf: &[u8],
    deadline: Instant,
    written: &mut usize,
) -> io::Result<()> {
    while !buf.is_empty() {
        match conn.try_send(buf)? {
            Some(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Some(n) => {
                *written += n;
                buf = &buf[n..];
            }
            None => {
                if !conn.wait(true, deadline)? {
                    return Err(timed_out());
                }
            }
        }
    }
    Ok(())
}

/// Fill `buf` exactly, or fail at `deadline`. Allocation-free.
pub(crate) fn read_exact(conn: &Conn, buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    let mut at = 0;
    while at < buf.len() {
        match conn.try_recv(&mut buf[at..])? {
            Some(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Some(n) => at += n,
            None => {
                if !conn.wait(false, deadline)? {
                    return Err(timed_out());
                }
            }
        }
    }
    Ok(())
}

/// Why reading a message ended.
#[derive(Debug)]
pub(crate) enum ReadError {
    /// The peer closed the stream cleanly between messages.
    Eof,
    /// Nothing complete arrived by the deadline.
    TimedOut,
    /// The peer sent something the protocol refuses.
    Protocol(#[allow(dead_code)] ProtoError),
    /// A transport error, or end of stream in the middle of a message.
    Io,
}

/// Reads whole messages from a stream, buffering at most one frame.
pub(crate) struct Reader {
    buf: Vec<u8>,
}

impl Reader {
    pub(crate) fn new() -> Reader {
        Reader {
            buf: Vec::with_capacity(MAX_FRAME),
        }
    }

    /// The next message, waiting until `deadline`. The decoder refuses an oversized
    /// or unknown frame from its header alone, so this never holds more than
    /// [`MAX_FRAME`] bytes whatever the peer sends.
    pub(crate) fn next(&mut self, conn: &Conn, deadline: Instant) -> Result<Message, ReadError> {
        loop {
            match proto::decode(&self.buf) {
                Ok(Some((msg, used))) => {
                    self.buf.drain(..used);
                    return Ok(msg);
                }
                Ok(None) => {}
                Err(e) => return Err(ReadError::Protocol(e)),
            }
            let mut chunk = [0u8; MAX_FRAME];
            // At most one whole frame is buffered; a frame that follows the one
            // being read may arrive with it and is kept for the next call.
            let want = (MAX_FRAME - self.buf.len()).max(1);
            match conn.try_recv(&mut chunk[..want]) {
                Ok(Some(0)) => {
                    return Err(if self.buf.is_empty() {
                        ReadError::Eof
                    } else {
                        ReadError::Io
                    })
                }
                Ok(Some(n)) => self.buf.extend_from_slice(&chunk[..n]),
                Ok(None) => match conn.wait(false, deadline) {
                    Ok(true) => {}
                    Ok(false) => return Err(ReadError::TimedOut),
                    Err(_) => return Err(ReadError::Io),
                },
                Err(_) => return Err(ReadError::Io),
            }
        }
    }
}

/// Write one message.
pub(crate) fn send(conn: &Conn, msg: &Message, deadline: Instant) -> io::Result<()> {
    write_all(conn, &proto::encode(msg), deadline)
}
