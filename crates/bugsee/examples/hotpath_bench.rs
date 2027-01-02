//
//  hotpath_bench.rs
//  bugsee
//
//  Copyright © 2027 Bugsee. All rights reserved.
//

//! What one recording call costs the calling thread: time and heap allocations,
//! by the Rust functions and through the record queue. Run it by hand (`cargo run --release -p bugsee --example hotpath_bench`); it
//! gates nothing.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use bugsee::core::model::entry::Breadcrumb;
use bugsee::core::model::enums::{BreadcrumbLevel, LogLevel, LogSource};
use bugsee::core::{Record, RecordData};
use bugsee::{Bugsee, LaunchOptions};
use serde_json::{json, Map};

struct Counting;

thread_local! {
    static ALLOCS: Cell<u64> = const { Cell::new(0) };
}

fn count() {
    let _ = ALLOCS.try_with(|c| c.set(c.get() + 1));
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
        System.dealloc(p, l)
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

const MESSAGE: &str =
    "GET /api/items 200 in 12ms for user 4711 (cache hit), request id 9f1c2a77-aaaa-bbbb x";

/// Calls per burst: below the queue's cap, so nothing is dropped.
const BURST: usize = 2000;
const BURSTS: usize = 40;

fn run(name: &str, threads: usize, call: impl Fn() + Send + Sync + 'static) {
    let call = Arc::new(call);
    let barrier = Arc::new(Barrier::new(threads));
    let per_thread = BURST / threads;
    let workers: Vec<_> = (0..threads)
        .map(|_| {
            let call = Arc::clone(&call);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                let mut spent = Duration::ZERO;
                let mut allocs = 0;
                for _ in 0..BURSTS {
                    if barrier.wait().is_leader() {
                        Bugsee::flush(Duration::from_secs(5));
                    }
                    barrier.wait();
                    let before = ALLOCS.with(Cell::get);
                    let start = Instant::now();
                    for _ in 0..per_thread {
                        call();
                    }
                    spent += start.elapsed();
                    allocs += ALLOCS.with(Cell::get) - before;
                }
                (spent, allocs)
            })
        })
        .collect();
    let (mut spent, mut allocs) = (Duration::ZERO, 0);
    for w in workers {
        let (s, a) = w.join().unwrap();
        spent += s;
        allocs += a;
    }
    let calls = (per_thread * BURSTS * threads) as f64;
    println!(
        "{name:<28} {threads} thread(s): {:>8.0} ns/call  {:>6.2} allocations/call",
        spent.as_nanos() as f64 / calls,
        allocs as f64 / calls
    );
}

fn crumb() -> Breadcrumb {
    Breadcrumb {
        timestamp: 1,
        crumb_type: Some("http".into()),
        category: Some("net".into()),
        level: BreadcrumbLevel::Info,
        message: Some(MESSAGE.into()),
        data: None,
    }
}

fn main() {
    let dir = std::env::temp_dir().join(format!("bugsee-hotpath-{}", std::process::id()));
    let guard = Bugsee::launch_with(
        LaunchOptions::new("bench")
            .data_dir(&dir)
            .record_queue(true)
            .endpoint("http://127.0.0.1:9"),
    )
    .expect("launch");
    for threads in [1, 8] {
        run("log (100 bytes)", threads, || {
            Bugsee::log(LogLevel::Info, MESSAGE)
        });
        run("event with 2 params", threads, || {
            let mut params = Map::new();
            params.insert("items".into(), json!(3));
            params.insert("total".into(), json!("9.99"));
            Bugsee::event_with("checkout", params)
        });
        run("trace", threads, || Bugsee::trace("queue_depth", 12));
        run(
            "breadcrumb",
            threads,
            || Bugsee::capture_breadcrumb(crumb()),
        );
    }
    let record = |data| {
        Bugsee::record(&Record::now(data));
    };
    for threads in [1, 8] {
        run("record: log (100 bytes)", threads, move || {
            record(RecordData::Log {
                level: LogLevel::Info,
                source: LogSource::Custom,
                tag: None,
                message: MESSAGE.as_bytes(),
            })
        });
        run("record: event with params", threads, move || {
            record(RecordData::Event {
                name: b"checkout",
                params: Some(br#"{"items":3,"total":"9.99"}"#),
            })
        });
        run("record: trace", threads, move || {
            record(RecordData::Trace {
                name: b"queue_depth",
                value: b"12",
                json: true,
            })
        });
        run("record: breadcrumb", threads, move || {
            record(RecordData::Breadcrumb {
                level: BreadcrumbLevel::Info,
                message: Some(MESSAGE.as_bytes()),
                category: Some(b"net"),
                crumb_type: Some(b"http"),
                data: None,
            })
        });
    }
    println!("records lost: {:?}", Bugsee::record_stats().unwrap());
    drop(guard);
    let _ = std::fs::remove_dir_all(&dir);
}
