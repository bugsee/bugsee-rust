//
//  wait.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Waiting on a thread that belongs to the host, safely across `fork()`.
//!
//! On Apple platforms the standard library parks a thread on a libdispatch
//! semaphore. Its kernel half is made the first time the thread really sleeps,
//! and a `fork()` child does not inherit it, although the child does inherit the
//! forking thread and its reference to it. The next time that thread parks in the
//! child, libdispatch either kills the process or, once the child has made a
//! semaphore of its own under the same name, lets the two steal each other's
//! wake-ups: a wait times out although the answer arrived, or never returns.
//!
//! So an SDK wait that can run on a host's thread must not park it, neither in a
//! child (where that thread may be the forking one) nor in a parent (which may
//! fork from that thread later). It sleeps and looks again instead. The SDK's own
//! threads may wait any way they like: a fork child has none of them. (A host
//! callback that forks on one of them must not return in the child.)
//!
//! Not covered: a thread the host's own code has parked before it forked, and
//! the standard library's locks that park only under contention (`Once`,
//! `RwLock`).

use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;

/// [`Receiver::recv_timeout`] for a thread that may be the host's.
#[cfg(not(target_vendor = "apple"))]
pub(crate) fn recv_timeout<T>(rx: &Receiver<T>, timeout: Duration) -> Result<T, RecvTimeoutError> {
    rx.recv_timeout(timeout)
}

/// [`Receiver::recv_timeout`] for a thread that may be the host's.
#[cfg(target_vendor = "apple")]
pub(crate) fn recv_timeout<T>(rx: &Receiver<T>, timeout: Duration) -> Result<T, RecvTimeoutError> {
    use std::sync::mpsc::TryRecvError;
    use std::time::Instant;

    /// The longest nap: what a wait can add to the time the answer takes.
    const NAP: Duration = Duration::from_millis(1);

    let start = Instant::now();
    // Short at first: most answers are there within microseconds.
    let mut nap = Duration::from_micros(20);
    loop {
        // `try_recv` never registers as a waiter, so the sender wakes nobody.
        match rx.try_recv() {
            Ok(value) => return Ok(value),
            Err(TryRecvError::Disconnected) => return Err(RecvTimeoutError::Disconnected),
            Err(TryRecvError::Empty) => {}
        }
        let left = timeout.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(RecvTimeoutError::Timeout);
        }
        std::thread::sleep(nap.min(left));
        nap = (nap * 2).min(NAP);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;
    use std::time::Instant;

    #[test]
    fn it_answers_like_recv_timeout() {
        let (tx, rx) = channel();
        let started = Instant::now();
        assert_eq!(
            recv_timeout::<u8>(&rx, Duration::from_millis(20)),
            Err(RecvTimeoutError::Timeout)
        );
        assert!(started.elapsed() >= Duration::from_millis(20));
        tx.send(1).unwrap();
        assert_eq!(recv_timeout(&rx, Duration::ZERO), Ok(1));
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(5));
            tx.send(2).unwrap();
        });
        assert_eq!(recv_timeout(&rx, Duration::from_secs(30)), Ok(2));
        sender.join().unwrap();
        assert_eq!(
            recv_timeout(&rx, Duration::from_secs(30)),
            Err(RecvTimeoutError::Disconnected)
        );
    }
}
