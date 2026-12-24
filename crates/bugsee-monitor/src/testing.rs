//
//  testing.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! A raw client for the tests of the endpoint: it connects to a session's socket
//! and sends whatever bytes it is told to, so the hostile cases (a wrong token, an
//! oversized frame, noise, a peer that says nothing) can be played against the real
//! server on every operating system. Not part of the supported interface.

#![forbid(unsafe_code)]
#![doc(hidden)]

use std::io;
use std::time::{Duration, Instant};

use crate::ipc::{self, Reader};
use crate::proto::Message;
use crate::sys;

/// A connection with no manners.
pub struct RawConn {
    conn: sys::Conn,
    reader: Reader,
}

impl RawConn {
    /// Connect to the endpoint at the path `endpoint`.
    pub fn connect(endpoint: &std::path::Path, timeout: Duration) -> io::Result<RawConn> {
        Ok(RawConn {
            conn: sys::Conn::connect(endpoint, Instant::now() + timeout)?,
            reader: Reader::new(),
        })
    }

    /// Send raw bytes.
    pub fn send(&self, bytes: &[u8]) -> io::Result<()> {
        ipc::write_all(&self.conn, bytes, Instant::now() + Duration::from_secs(2))
    }

    /// Wait until the server closes the connection (discarding what it sends).
    /// `false` when it was still open at the timeout.
    pub fn closed_within(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut b = [0u8; 256];
        loop {
            match self.conn.try_recv(&mut b) {
                Ok(Some(0)) | Err(_) => return true,
                Ok(Some(_)) => {}
                Ok(None) => match self.conn.wait(false, deadline) {
                    Ok(true) => {}
                    _ => return false,
                },
            }
        }
    }

    /// Read one message.
    pub fn read(&mut self, timeout: Duration) -> Option<Message> {
        self.reader.next(&self.conn, Instant::now() + timeout).ok()
    }
}

/// Prepare a session's endpoint as the host does before it starts a monitor.
pub fn prepare_endpoint(session: &str) -> io::Result<std::path::PathBuf> {
    sys::prepare_endpoint(session)
}

/// Remove an endpoint (its socket and directory).
pub fn remove_endpoint(path: &std::path::Path) {
    sys::remove_endpoint(path);
}

/// Whether anything is at the endpoint. A Windows `AF_UNIX` socket file is a
/// reparse point that `Path::exists` does not see, so there the directory is asked.
pub fn endpoint_present(path: &std::path::Path) -> bool {
    if cfg!(windows) {
        path.parent().is_some_and(|d| d.exists())
    } else {
        path.exists()
    }
}
