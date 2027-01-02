//
//  record_cost.rs
//  bugsee
//
//  Copyright © 2027 Bugsee. All rights reserved.
//

//! What a record call must not do on its thread: allocate, or take a lock.
//! A binary of its own, for its counting allocator.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bugsee::core::model::enums::{BreadcrumbLevel, LogSource};
use bugsee::core::{MockTransport, Record, RecordData, RecordOutcome};
use bugsee::{Bugsee, LaunchOptions, LogLevel};

struct Counting;

thread_local! {
    static ALLOCATOR_CALLS: Cell<u64> = const { Cell::new(0) };
}

fn count() {
    let _ = ALLOCATOR_CALLS.try_with(|c| c.set(c.get() + 1));
}

// SAFETY: forwards to the system allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        count();
        System.alloc(l)
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        count();
        System.alloc_zeroed(l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        count();
        System.realloc(p, l, n)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        count();
        System.dealloc(p, l)
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Allocator calls (frees included) `f` makes on this thread.
fn allocator_calls(f: impl FnOnce()) -> u64 {
    let before = ALLOCATOR_CALLS.with(Cell::get);
    f();
    ALLOCATOR_CALLS.with(Cell::get) - before
}

static SERIAL: Mutex<()> = Mutex::new(());

/// One record of every kind.
fn record_all() -> [RecordOutcome; 7] {
    let body = [b'b'; 4096];
    let huge = [b'h'; 64 * 1024];
    [
        RecordData::Log {
            level: LogLevel::Info,
            source: LogSource::Custom,
            tag: Some(b"tag"),
            message: b"a line of about the length that log lines have",
        },
        RecordData::Event {
            name: b"event",
            params: Some(br#"{"a":1}"#),
        },
        RecordData::Trace {
            name: b"trace",
            value: b"12",
            json: true,
        },
        RecordData::Breadcrumb {
            level: BreadcrumbLevel::Info,
            message: Some(b"crumb"),
            category: Some(b"c"),
            crumb_type: Some(b"t"),
            data: Some(b"{}"),
        },
        RecordData::Network {
            event: br#"{"id":"1","stage":"before"}"#,
            body: Some(&body),
        },
        RecordData::Network {
            event: br#"{"id":"2","stage":"before"}"#,
            body: Some(&huge),
        },
        RecordData::Transaction { json: b"{}" },
    ]
    .map(|data| Bugsee::record(&Record::now(data)))
}

fn launch() -> (bugsee::LaunchGuard, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "bugsee-record-cost-{}",
        bugsee::core::util::random_hex(8)
    ));
    let guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(&dir)
            .system_telemetry(false)
            .record_queue(true)
            .with_transport(Arc::new(MockTransport::default())),
    )
    .expect("launch");
    (guard, dir)
}

/// In a thread that has never called the SDK, as a host's thread has not.
fn on_new_thread<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = channel();
    std::thread::spawn(move || tx.send(f()));
    rx.recv_timeout(Duration::from_secs(60))
        .expect("the calls did not return: something blocked them")
}

#[test]
fn a_record_call_makes_no_allocator_call() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (guard, dir) = launch();
    let calls = on_new_thread(|| {
        let mut calls = 0;
        for _ in 0..20 {
            // The worker parks in between: the call that wakes it is counted too.
            std::thread::sleep(Duration::from_millis(5));
            calls += allocator_calls(|| {
                assert_eq!(record_all(), [RecordOutcome::Queued; 7]);
            });
        }
        // Into a full queue, and with records dropped.
        let mut full = 0;
        calls += allocator_calls(|| {
            for _ in 0..20_000 {
                full += usize::from(record_all()[4] == RecordOutcome::Full);
            }
        });
        assert!(full > 0, "the queue never filled");
        Bugsee::pause();
        calls += allocator_calls(|| {
            assert_eq!(record_all(), [RecordOutcome::Paused; 7]);
        });
        Bugsee::resume();
        calls
    });
    drop(guard);
    let closed = on_new_thread(|| {
        allocator_calls(|| {
            assert_eq!(record_all(), [RecordOutcome::Closed; 7]);
            assert!(!Bugsee::is_recording());
        })
    });
    assert_eq!((calls, closed), (0, 0));
    let _ = std::fs::remove_dir_all(dir);
}

/// With every lock of the SDK held by another thread, a record call still
/// returns, and still takes the record.
#[test]
fn a_record_call_takes_no_sdk_lock() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (guard, dir) = launch();
    std::thread::sleep(Duration::from_millis(100));
    bugsee::core::fork::with_all_locks_held(|| {
        let outcomes = on_new_thread(|| (record_all(), Bugsee::is_recording()));
        assert_eq!(outcomes, ([RecordOutcome::Queued; 7], true));
    });
    drop(guard);
    let _ = std::fs::remove_dir_all(dir);
}
