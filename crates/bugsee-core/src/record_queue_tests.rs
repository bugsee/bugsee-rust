//
//  record_queue_tests.rs
//  bugsee-core
//
//  Copyright © 2027 Bugsee. All rights reserved.
//

use super::*;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

const WINDOW_MS: i64 = 60_000;

/// A thread, started as every thread in this crate is.
fn spawn<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> std::thread::JoinHandle<T> {
    crate::thread::spawn_sdk_thread("bugsee-test", f).unwrap()
}

fn log(message: &[u8]) -> Record<'_> {
    Record::now(RecordData::Log {
        level: LogLevel::Info,
        source: LogSource::Custom,
        tag: None,
        message,
    })
}

/// An open queue of `slots` blocks and the number that consumes it.
fn open(slots: usize) -> (RecordQueue, u64) {
    let queue = RecordQueue::with_slots(slots);
    let owner = queue.attach();
    (queue, owner)
}

fn drain(queue: &RecordQueue, owner: u64, patience: Option<Duration>) -> Vec<CaptureEntry> {
    let mut out = Vec::new();
    assert!(queue.drain(owner, patience, |r| {
        out.extend(queue.decode(&r, WINDOW_MS));
    }));
    out
}

fn messages(entries: &[CaptureEntry]) -> Vec<String> {
    entries
        .iter()
        .map(|e| match e {
            CaptureEntry::Log(l) => l.message.clone().unwrap(),
            other => panic!("not a log: {other:?}"),
        })
        .collect()
}

fn json(entry: &CaptureEntry) -> Value {
    entry.to_json().unwrap()
}

fn one(record: RecordData<'_>) -> (RecordQueue, Vec<CaptureEntry>) {
    let (queue, owner) = open(DEFAULT_SLOTS);
    assert_eq!(queue.record(&Record::now(record)), RecordOutcome::Queued);
    let out = drain(&queue, owner, None);
    (queue, out)
}

/// The JSON of a finished transaction stamped `timestamp`.
fn transaction(timestamp: i64) -> Vec<u8> {
    serde_json::to_vec(&Transaction {
        timestamp,
        trace_id: Some("t".into()),
        name: Some("load".into()),
        operation: Some("http".into()),
        status: Default::default(),
        start_timestamp_ms: 1,
        end_timestamp_ms: 10,
        duration_nanos: 9,
        is_snapshot: false,
        app_version: None,
        app_build: 0,
        spans: Vec::new(),
    })
    .unwrap()
}

#[test]
fn every_kind_comes_out_as_the_entry_it_stands_for() {
    let (_, out) = one(RecordData::Log {
        level: LogLevel::Warning,
        source: LogSource::StdErr,
        tag: Some(b"db"),
        message: b"slow \xff query",
    });
    let v = json(&out[0]);
    assert_eq!(v["level"], 2);
    assert_eq!(v["source"], 2);
    assert_eq!(v["tag"], "db");
    assert_eq!(v["message"], "slow \u{fffd} query");

    let (_, out) = one(RecordData::Event {
        name: b"checkout",
        params: Some(br#"{"items":3}"#),
    });
    assert_eq!(out[0].wire_type(), "events.user");
    assert_eq!(json(&out[0])["params"]["items"], 3);

    // "1.10" as text stays text; as JSON it is a number.
    let (_, out) = one(RecordData::Trace {
        name: b"v",
        value: b"1.10",
        json: false,
    });
    assert_eq!(json(&out[0])["value"], "1.10");
    let (_, out) = one(RecordData::Trace {
        name: b"v",
        value: b"1.5",
        json: true,
    });
    assert_eq!(json(&out[0])["value"], 1.5);

    let (_, out) = one(RecordData::Breadcrumb {
        level: BreadcrumbLevel::Error,
        message: Some(b"clicked"),
        category: Some(b"ui"),
        crumb_type: Some(b"user"),
        data: Some(br#"{"id":"buy"}"#),
    });
    let v = json(&out[0]);
    assert_eq!(v["level"], "error");
    assert_eq!(v["message"], "clicked");
    assert_eq!(v["category"], "ui");
    assert_eq!(v["type"], "user");
    assert_eq!(v["data"]["id"], "buy");

    let (_, out) = one(RecordData::Network {
        event: br#"{"id":"r-1","stage":"complete","method":"POST","url":"https://e.test/a",
            "status":201,"status_text":"Created","size":5,"mechanism":"curl",
            "headers":{"content-type":"text/plain"},"timings":{"total":3}}"#,
        body: Some(b"hello"),
    });
    let v = json(&out[0]);
    assert_eq!(v["type"], "complete");
    assert_eq!(v["status"], 201);
    assert_eq!(v["statusText"], "Created");
    assert_eq!(v["mechanism"], "curl");
    assert_eq!(v["url"], "https://e.test/a");
    assert_eq!(v["custom"]["body"], "hello");
    assert!(v["custom"]["no_body_reason"].is_null());
    assert_eq!(v["custom"]["headers"]["content-type"], "text/plain");
    assert_eq!(v["custom"]["timings"]["total"], 3);

    let bytes = transaction(epoch_ms());
    let (_, out) = one(RecordData::Transaction { json: &bytes });
    assert_eq!(out[0].wire_type(), "performance");
    assert_eq!(json(&out[0])["name"], "load");
}

#[test]
fn what_cannot_be_read_is_counted_and_dropped_or_kept_as_text() {
    let (queue, out) = one(RecordData::Event {
        name: b"e",
        params: Some(b"[1]"),
    });
    assert!(json(&out[0])["params"].is_null(), "{out:?}");
    assert_eq!(queue.stats().malformed, 1);

    let (queue, out) = one(RecordData::Trace {
        name: b"v",
        value: b"{oops",
        json: true,
    });
    assert_eq!(json(&out[0])["value"], "{oops");
    assert_eq!(queue.stats().malformed, 1);

    for event in [
        &b"not json"[..],
        br#"{"stage":"before"}"#,
        br#"{"id":"1","stage":"nope"}"#,
    ] {
        let (queue, out) = one(RecordData::Network { event, body: None });
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(queue.stats().malformed, 1);
    }
    let (queue, out) = one(RecordData::Transaction { json: b"{}" });
    assert!(out.is_empty());
    assert_eq!(queue.stats().malformed, 1);
}

#[test]
fn a_network_body_over_the_limit_is_not_copied_and_says_so() {
    let event = br#"{"id":"1","stage":"before"}"#;
    for (len, kept) in [(MAX_BODY_BYTES, true), (MAX_BODY_BYTES + 1, false)] {
        let body = vec![b'x'; len];
        let (_, out) = one(RecordData::Network {
            event,
            body: Some(&body),
        });
        let v = json(&out[0]);
        assert_eq!(v["custom"]["body"].is_string(), kept);
        assert_eq!(v["custom"]["no_body_reason"] == "size_too_large", !kept);
    }
    // Far over the record limit: the entry is still recorded.
    let body = vec![b'x'; MAX_RECORD_BYTES * 2];
    let (_, out) = one(RecordData::Network {
        event,
        body: Some(&body),
    });
    assert_eq!(out.len(), 1);
    let (_, out) = one(RecordData::Network {
        event,
        body: Some(b"\xff\xfe"),
    });
    assert_eq!(json(&out[0])["custom"]["no_body_reason"], "cant_read_data");
    let (_, out) = one(RecordData::Network { event, body: None });
    assert_eq!(json(&out[0])["custom"]["no_body_reason"], "no_data");
}

#[test]
fn records_of_every_length_survive_many_laps_of_the_queue() {
    let (queue, owner) = open(16);
    for lap in 0..500usize {
        // Crosses the end of the buffer at every offset sooner or later.
        let text: String = std::iter::repeat_n('a', (lap * 37) % 600)
            .chain(lap.to_string().chars())
            .collect();
        assert_eq!(queue.record(&log(text.as_bytes())), RecordOutcome::Queued);
        assert_eq!(messages(&drain(&queue, owner, None)), [text]);
    }
}

#[test]
fn a_full_queue_drops_the_newest_and_counts_it() {
    let (queue, owner) = open(8);
    let outcomes: Vec<_> = (0..20)
        .map(|i| queue.record(&log(format!("m{i}").as_bytes())))
        .collect();
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| **o == RecordOutcome::Full)
            .count(),
        12
    );
    assert!(outcomes[..8].iter().all(|o| *o == RecordOutcome::Queued));
    assert_eq!(queue.stats().dropped_full, 12);
    let kept = messages(&drain(&queue, owner, None));
    assert_eq!(kept, (0..8).map(|i| format!("m{i}")).collect::<Vec<_>>());
    assert_eq!(queue.record(&log(b"again")), RecordOutcome::Queued);
}

#[test]
fn a_record_that_is_too_large_is_counted_and_not_recorded() {
    let (queue, owner) = open(DEFAULT_SLOTS);
    let big = vec![b'x'; MAX_RECORD_BYTES + 1];
    assert_eq!(queue.record(&log(&big)), RecordOutcome::TooLarge);
    assert_eq!(queue.stats().dropped_too_large, 1);
    assert_eq!(
        queue.record(&log(&big[..MAX_RECORD_BYTES])),
        RecordOutcome::Queued
    );
    assert_eq!(drain(&queue, owner, None).len(), 1);
    // A small queue takes nothing longer than half of it.
    let (small, _) = open(8);
    assert_eq!(small.record(&log(&big[..600])), RecordOutcome::TooLarge);
}

#[test]
fn nothing_is_accepted_before_attach_or_after_close_and_nothing_accepted_is_lost() {
    let queue = RecordQueue::with_slots(64);
    assert_eq!(queue.record(&log(b"early")), RecordOutcome::Closed);
    let owner = queue.attach();
    assert_eq!(queue.record(&log(b"a")), RecordOutcome::Queued);
    queue.close(owner);
    assert_eq!(queue.record(&log(b"late")), RecordOutcome::Closed);
    assert_eq!(messages(&drain(&queue, owner, None)), ["a"]);
    // A later recorder takes over where the earlier one left off.
    let next = queue.attach();
    assert_eq!(queue.record(&log(b"b")), RecordOutcome::Queued);
    let mut none = 0;
    assert!(
        !queue.drain(owner, None, |_| none += 1),
        "a retired consumer"
    );
    queue.close(owner);
    assert!(queue.is_open(), "a retired recorder cannot close it");
    assert_eq!(messages(&drain(&queue, next, None)), ["b"]);
}

#[test]
fn a_new_consumer_discards_what_the_earlier_one_left() {
    let (queue, _) = open(64);
    queue.record(&log(b"old"));
    let next = queue.attach();
    queue.record(&log(b"new"));
    assert_eq!(messages(&drain(&queue, next, None)), ["new"]);
}

#[test]
fn a_record_still_being_copied_holds_back_order_but_not_a_flush() {
    let (queue, owner) = open(64);
    queue.record(&log(b"a"));
    // `a` as a producer that has claimed its blocks and not yet published.
    queue.states[0].store(0, Ordering::SeqCst);
    queue.record(&log(b"b"));
    queue.record(&log(b"c"));

    assert!(drain(&queue, owner, None).is_empty(), "order is kept");
    assert!(!queue.ready(owner));
    let seen = messages(&drain(&queue, owner, Some(Duration::from_millis(1))));
    assert_eq!(seen, ["b", "c"]);
    // Again: taken records are not given twice.
    assert!(drain(&queue, owner, Some(Duration::ZERO)).is_empty());

    queue.record(&log(b"d"));
    queue.states[0].store(1, Ordering::SeqCst);
    assert!(queue.ready(owner));
    assert_eq!(messages(&drain(&queue, owner, None)), ["a", "d"]);
    assert_eq!(queue.head.0.load(Ordering::SeqCst), 4);
}

#[test]
fn peeking_reads_without_consuming() {
    let (queue, owner) = open(64);
    queue.record(&log(b"a"));
    queue.record(&log(b"b"));
    for _ in 0..2 {
        let mut seen = Vec::new();
        queue.peek(owner, |r| seen.extend(queue.decode(&r, WINDOW_MS)));
        assert_eq!(messages(&seen), ["a", "b"]);
    }
    assert_eq!(drain(&queue, owner, None).len(), 2);
}

#[test]
fn a_fork_reset_forgets_the_records_and_closes() {
    let (queue, owner) = open(8);
    queue.record(&log(b"parent"));
    // The parent's worker was in the middle of consuming.
    queue.consuming.store(true, Ordering::SeqCst);
    // SAFETY: this thread is the only one with the queue.
    unsafe { queue.reset_after_fork() };
    assert_eq!(queue.record(&log(b"x")), RecordOutcome::Closed);
    let mut seen = 0;
    assert!(!queue.drain(owner, None, |_| seen += 1));
    let child = queue.attach();
    for i in 0..8 {
        assert_eq!(
            queue.record(&log(format!("c{i}").as_bytes())),
            RecordOutcome::Queued
        );
    }
    assert_eq!(drain(&queue, child, None).len(), 8);
}

/// `fork` copies memory while the parent's other threads run, so the child can
/// see a block published past the `tail` it sees.
#[test]
fn a_fork_reset_is_not_fooled_by_blocks_published_past_the_tail_it_sees() {
    let (queue, _) = open(8);
    queue.record(&log(b"parent"));
    queue.record(&log(b"parent, published during the fork"));
    // The child's copy of `tail` is from before the second claim.
    queue.tail.0.store(1, Ordering::SeqCst);
    // SAFETY: this thread is the only one with the queue.
    unsafe { queue.reset_after_fork() };
    let child = queue.attach();
    assert!(!queue.ready(child));
    assert_eq!(queue.record(&log(b"child")), RecordOutcome::Queued);
    assert_eq!(messages(&drain(&queue, child, None)), ["child"]);
}

#[test]
fn a_host_clock_far_ahead_is_replaced() {
    let (queue, owner) = open(8);
    queue.set_window(WINDOW_MS);
    let before = epoch_ms();
    let mut record = log(b"a");
    record.timestamp_ms = i64::MAX;
    queue.record(&record);
    // Seconds for milliseconds, older than the window, and ahead, even by a
    // little.
    record.timestamp_ms = epoch_ms() / 1000;
    queue.record(&record);
    record.timestamp_ms = epoch_ms() - 2 * WINDOW_MS;
    queue.record(&record);
    record.timestamp_ms = epoch_ms() + 500;
    queue.record(&record);
    let recent = epoch_ms() - 5_000;
    record.timestamp_ms = recent;
    queue.record(&record);
    // Replaced by the time of the call, not of reading.
    let after = epoch_ms();
    std::thread::sleep(Duration::from_millis(5));
    let out = drain(&queue, owner, None);
    for replaced in &out[..4] {
        assert!((before..=after).contains(&replaced.timestamp()));
    }
    assert_eq!(out[4].timestamp(), recent);

    // The times inside the JSON are held to the same.
    let (_, out) = one(RecordData::Network {
        event: br#"{"id":"1","stage":"before","timestamp":1234}"#,
        body: None,
    });
    assert!(out[0].timestamp() >= before);
    for bad in [1234, i64::MAX] {
        let (_, out) = one(RecordData::Transaction {
            json: &transaction(bad),
        });
        assert!((before..=epoch_ms()).contains(&out[0].timestamp()), "{bad}");
    }
}

/// A consumer stuck in its callback does not keep a later one out.
#[test]
fn a_consumer_that_never_returns_holds_nothing_back() {
    let (queue, owner) = open(64);
    let queue = Arc::new(queue);
    queue.record(&log(b"stuck on"));
    let (entered, release) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let wedged = {
        let (queue, entered, release) = (queue.clone(), entered.clone(), release.clone());
        spawn(move || {
            queue.drain(owner, None, |_| {
                entered.store(true, Ordering::SeqCst);
                while !release.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(1));
                }
            })
        })
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !entered.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
    let next = queue.attach();
    queue.record(&log(b"after"));
    assert_eq!(messages(&drain(&queue, next, None)), ["after"]);
    queue.record(&log(b"more"));
    release.store(true, Ordering::SeqCst);
    assert!(!wedged.join().unwrap(), "retired");
    assert_eq!(messages(&drain(&queue, next, None)), ["more"]);
}

/// A producer preempted in the middle of its copy while the queue closes.
#[test]
fn patience_takes_a_record_published_after_the_close() {
    let (queue, owner) = open(64);
    let queue = Arc::new(queue);
    queue.record(&log(b"slow"));
    queue.states[0].store(0, Ordering::SeqCst);
    queue.close(owner);
    let producer = {
        let queue = queue.clone();
        spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            queue.states[0].store(1, Ordering::Release);
        })
    };
    let out = drain(&queue, owner, Some(Duration::from_secs(10)));
    producer.join().unwrap();
    assert_eq!(messages(&out), ["slow"]);
}

/// Many producers and one consumer: every accepted record arrives exactly once,
/// whole, and each producer's in the order it made them.
/// A payload of its own length and letter, so that mixed bytes show.
fn filler(t: usize, i: usize) -> String {
    char::from(b'a' + ((t * 7 + i) % 26) as u8)
        .to_string()
        .repeat((i * 13 + t) % 300)
}

#[test]
fn contention_from_many_threads_loses_and_tears_nothing() {
    const THREADS: usize = 8;
    const EACH: usize = 5_000;
    let (queue, owner) = open(64);
    let queue = Arc::new(queue);
    let producers: Vec<_> = (0..THREADS)
        .map(|t| {
            let queue = Arc::clone(&queue);
            spawn(move || {
                let mut queued = 0u64;
                for i in 0..EACH {
                    let text = format!("{t}:{i}:{}", filler(t, i));
                    match queue.record(&log(text.as_bytes())) {
                        RecordOutcome::Queued => queued += 1,
                        RecordOutcome::Full => std::thread::yield_now(),
                        other => panic!("{other:?}"),
                    }
                }
                queued
            })
        })
        .collect();
    let mut seen = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let finished = producers.iter().all(|p| p.is_finished());
        seen.extend(drain(&queue, owner, None));
        if finished && !queue.ready(owner) {
            break;
        }
        assert!(Instant::now() < deadline);
    }
    let queued: u64 = producers.into_iter().map(|p| p.join().unwrap()).sum();
    assert_eq!(seen.len() as u64, queued);
    assert_eq!(queued + queue.stats().dropped_full, (THREADS * EACH) as u64);
    let mut last = [None::<usize>; THREADS];
    for message in messages(&seen) {
        let mut parts = message.splitn(3, ':');
        let t: usize = parts.next().unwrap().parse().unwrap();
        let i: usize = parts.next().unwrap().parse().unwrap();
        assert_eq!(parts.next().unwrap(), filler(t, i), "torn");
        assert!(last[t].is_none_or(|l| l < i), "out of order");
        last[t] = Some(i);
    }
}

#[test]
fn a_queue_left_holding_a_claim_is_succeeded_and_a_drained_one_is_not() {
    let (queue, owner) = open(16);
    queue.record(&log(b"kept"));
    queue.abandon_claim();
    assert!(queue.successor().is_none(), "still open");
    for _ in 0..40 {
        queue.record(&log(b"more"));
    }
    let full = queue.stats().dropped_full;
    assert!(full > 0);
    queue.close(owner);
    drain(&queue, owner, Some(Duration::ZERO));
    let next = queue.successor().expect("the claim is never published");
    assert_eq!(next.stats().dropped_full, full);
    let owner = next.attach();
    assert_eq!(next.record(&log(b"after")), RecordOutcome::Queued);
    assert_eq!(messages(&drain(&next, owner, None)), ["after"]);
    next.close(owner);
    assert!(next.successor().is_none(), "nothing is left in it");
}

#[test]
fn peeking_leaves_out_what_is_released_during_it() {
    let (queue, owner) = open(16);
    for message in [b"one", b"two"] {
        queue.record(&log(message));
    }
    let mut seen = 0;
    queue.peek(owner, |_| {
        seen += 1;
        drain(&queue, owner, None);
    });
    assert_eq!(seen, 1);
}

#[test]
fn json_a_host_cut_or_encoded_badly_is_repaired() {
    let (queue, entries) = one(RecordData::Event {
        name: b"e",
        params: Some(b"{\"cut\":\"a\\ud83d\",\"low\":\"\\udc00b\",\"pair\":\"\\ud83d\\ude00\",\"plain\":\"\\\\ud83d\",\"latin\":\"caf\xe9\"}"),
    });
    let params = json(&entries[0])["params"].clone();
    assert_eq!(params["cut"], "a\u{fffd}");
    assert_eq!(params["low"], "\u{fffd}b");
    assert_eq!(params["pair"], "\u{1f600}");
    assert_eq!(params["plain"], "\\ud83d");
    assert_eq!(params["latin"], "caf\u{fffd}");
    assert_eq!(queue.stats().malformed, 0);
}

#[test]
fn json_nested_too_deeply_is_counted_and_not_parsed() {
    let nested = |depth: usize| {
        format!(
            r#"{{"a":{}"[{{"{}}}"#,
            "[".repeat(depth - 1),
            "]".repeat(depth - 1)
        )
    };
    for (depth, kept) in [(100, true), (101, false)] {
        let (queue, entries) = one(RecordData::Event {
            name: b"e",
            params: Some(nested(depth).as_bytes()),
        });
        assert_eq!(json(&entries[0])["params"]["a"].is_array(), kept, "{depth}");
        assert_eq!(queue.stats().malformed, u64::from(!kept));
    }
}
