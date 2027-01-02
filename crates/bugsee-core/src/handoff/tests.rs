//
//  tests.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

use bugsee_evidence::bootclock::ClockKind;
use bugsee_evidence::fatal::{self, Invalid, Stamp};
use proptest::prelude::*;
use serde_json::{json, Value};

use super::json::{is_object, Cap, Cursor};
use super::*;

/// The document of the C header's description, plus the rest of the grammar.
const FULL: &str = r#"{
  "exception": { "language": "python", "runtime": "cpython", "name": "ValueError",
    "reason": "bad input", "uncaught": true, "mechanism": "global_handler",
    "runtime_thread": { "name": "MainThread", "id": "0x7f3a" },
    "frames": [
      { "data": { "member": "run", "member_class": "app.jobs", "source": "jobs.py",
                  "full_path": "/srv/app/jobs.py", "line": 42, "column": 8,
                  "package": "app" }, "in_app": true },
      { "trace": "as printed", "in_app": false, "hidden": true },
      { "kind": "async_gap" } ],
    "cause": { "name": "KeyError", "reason": "'id'", "relation": "context", "frames": [] },
    "aggregate": [ { "name": "A" }, { "name": "B" } ] },
  "timestamp": 1766400412345, "domain": "d", "signature": "s", "os_thread_id": 11921,
  "threads": [ { "number": 3, "id": 11921, "runtime_id": "0x7f3a", "name": "MainThread",
                 "state": "running", "frames": [ { "data": { "member": "f" } } ] },
               { "runtime_id": 5 } ],
  "modules": [ { "name": "m" } ],
  "report": { "summary": "boom", "severity": 4, "labels": ["a", "b"],
              "attributes": { "s": "x", "n": 1.5, "b": false },
              "user_identifier": "u@example.com" }
}"#;

fn host() -> ReadContext<'static> {
    ReadContext::new(Some("host"), None)
}

fn read(document: impl AsRef<[u8]>) -> Reading {
    read_error(document.as_ref(), host()).expect("not refused")
}

fn exception(document: impl AsRef<[u8]>) -> Exception {
    read(document).handoff.exception
}

#[test]
fn the_whole_grammar_is_read() {
    let r = read(FULL);
    assert_eq!((r.status, r.note), (ReadStatus::Ok, None));
    let h = r.handoff;
    let e = &h.exception;
    assert_eq!(e.language.as_deref(), Some("python"));
    assert_eq!(e.runtime.as_deref(), Some("cpython"));
    assert_eq!(
        (e.name.as_str(), e.reason.as_str()),
        ("ValueError", "bad input")
    );
    assert_eq!(e.uncaught, Some(true));
    assert_eq!(e.mechanism.as_deref(), Some("global_handler"));
    assert_eq!(
        e.runtime_thread,
        Some(RuntimeThread {
            name: Some("MainThread".into()),
            id: Some(json!("0x7f3a")),
        })
    );
    assert_eq!(e.frames.len(), 3);
    let f = &e.frames[0];
    assert_eq!(f.trace, "app.jobs::run (jobs.py:42)");
    assert_eq!(f.member.as_deref(), Some("run"));
    assert_eq!(f.member_class.as_deref(), Some("app.jobs"));
    assert_eq!(f.package.as_deref(), Some("app"));
    assert_eq!(f.source.as_deref(), Some("jobs.py"));
    assert_eq!(f.full_path.as_deref(), Some("/srv/app/jobs.py"));
    assert_eq!(
        (f.line, f.column, f.in_app, f.hidden),
        (42, Some(8), true, false)
    );
    assert_eq!(
        (
            e.frames[1].trace.as_str(),
            e.frames[1].in_app,
            e.frames[1].hidden
        ),
        ("as printed", false, true)
    );
    assert_eq!(e.frames[2].kind.as_deref(), Some("async_gap"));
    assert_eq!(e.frames[2].trace, "");
    let cause = e.cause.as_deref().unwrap();
    assert_eq!(cause.name, "KeyError");
    assert_eq!(cause.relation.as_deref(), Some("context"));
    // Inherited: the reader does not copy the parent's.
    assert_eq!(cause.language, None);
    assert_eq!(
        e.aggregate
            .iter()
            .map(|a| a.name.as_str())
            .collect::<Vec<_>>(),
        ["A", "B"]
    );
    assert_eq!(h.timestamp_ms, Some(1_766_400_412_345));
    assert_eq!(h.domain.as_deref(), Some("d"));
    assert_eq!(h.os_thread_id, Some(11921));
    assert_eq!(h.threads.len(), 2);
    assert_eq!(h.threads[0].number, 3);
    assert_eq!(h.threads[0].id, Some(11921));
    assert_eq!(h.threads[0].runtime_id, Some(json!("0x7f3a")));
    assert_eq!(h.threads[0].state.as_deref(), Some("running"));
    assert_eq!(h.threads[0].frames[0].trace, "f");
    assert_eq!(
        (h.threads[1].number, &h.threads[1].runtime_id),
        (0, &Some(json!(5)))
    );
    assert_eq!(h.report.summary.as_deref(), Some("boom"));
    assert_eq!(
        h.report.severity,
        Some(crate::model::enums::Severity::Critical)
    );
    assert_eq!(h.report.labels, ["a", "b"]);
    assert_eq!(
        Value::Object(h.report.attributes),
        json!({"s": "x", "n": 1.5, "b": false})
    );
    assert_eq!(h.report.user_identifier.as_deref(), Some("u@example.com"));
}

#[test]
fn only_the_exception_is_needed() {
    let r = read(r#"{"exception": {}}"#);
    assert_eq!(r.status, ReadStatus::Ok);
    let e = r.handoff.exception;
    assert_eq!((e.name.as_str(), e.reason.as_str()), ("Error", ""));
    assert_eq!(e.language.as_deref(), Some("host"));
    let nulls = r#"{"exception": {"name": null, "language": null, "cause": null,
        "frames": null, "aggregate": null, "uncaught": null}, "report": null,
        "threads": null, "timestamp": null}"#;
    assert_eq!(read(nulls).status, ReadStatus::Ok);
}

#[test]
fn ignored_members_are_not_a_loss() {
    let r = read(r#"{"exception": {"new_key": [1]}, "handled": "no", "options": 3, "x": {}}"#);
    assert_eq!(r.status, ReadStatus::Ok);
}

/// Each wrong member costs that member and nothing else.
#[test]
fn a_wrong_member_is_dropped_and_said() {
    let full: Value = serde_json::from_str(FULL).unwrap();
    let cases = [
        "/exception/language",
        "/exception/runtime",
        "/exception/name",
        "/exception/reason",
        "/exception/uncaught",
        "/exception/mechanism",
        "/exception/runtime_thread",
        "/exception/runtime_thread/name",
        "/exception/frames",
        "/exception/frames/0",
        "/exception/frames/0/data",
        "/exception/frames/0/data/member",
        "/exception/frames/0/data/line",
        "/exception/frames/0/data/column",
        "/exception/frames/0/in_app",
        "/exception/frames/1/trace",
        "/exception/frames/1/hidden",
        "/exception/cause",
        "/exception/cause/relation",
        "/exception/aggregate",
        "/exception/aggregate/0",
        "/timestamp",
        "/domain",
        "/os_thread_id",
        "/threads",
        "/threads/0",
        "/threads/0/number",
        "/threads/0/id",
        "/threads/0/runtime_id",
        "/report",
        "/report/summary",
        "/report/severity",
        "/report/labels",
        "/report/labels/0",
        "/report/attributes",
        "/report/user_identifier",
    ];
    for path in cases {
        let mut document = full.clone();
        // A value of no accepted type anywhere.
        *document.pointer_mut(path).unwrap() = match path {
            "/exception/frames" | "/exception/aggregate" | "/threads" | "/report/labels" => {
                json!({})
            }
            _ => json!([[]]),
        };
        let r = read(document.to_string());
        assert_eq!(r.status, ReadStatus::Degraded, "{path}");
        assert!(r.note.is_some(), "{path}");
        if !path.starts_with("/exception/name") {
            assert_eq!(r.handoff.exception.name, "ValueError", "{path}");
        }
    }
}

#[test]
fn out_of_range_numbers_are_dropped() {
    for (member, value) in [
        ("line", "-3"),
        ("line", "1.5"),
        ("line", "1e3"),
        ("line", "99999999999999999999"),
        ("column", "-1"),
        ("column", "4294967296"),
    ] {
        let r = read(format!(
            r#"{{"exception":{{"frames":[{{"data":{{"member":"f","{member}":{value}}}}}]}}}}"#
        ));
        assert_eq!(r.status, ReadStatus::Degraded, "{member} {value}");
        let f = &r.handoff.exception.frames[0];
        assert_eq!((f.line, f.column), (-1, None), "{member} {value}");
    }
    for document in [
        r#"{"exception":{},"timestamp":0}"#,
        r#"{"exception":{},"timestamp":-5}"#,
        r#"{"exception":{},"os_thread_id":-1}"#,
        r#"{"exception":{},"report":{"severity":0}}"#,
        r#"{"exception":{},"report":{"severity":6}}"#,
    ] {
        let r = read(document);
        assert_eq!(r.status, ReadStatus::Degraded, "{document}");
        assert_eq!(r.handoff.timestamp_ms, None);
        assert_eq!(r.handoff.report.severity, None);
    }
    let r = read(r#"{"exception":{"frames":[{"data":{"member":"f","line":-2}}]}}"#);
    assert_eq!(
        (r.status, r.handoff.exception.frames[0].line),
        (ReadStatus::Ok, -2)
    );
}

#[test]
fn traces_are_built_from_what_there_is() {
    let trace = |data: &str| {
        exception(format!(
            r#"{{"exception":{{"frames":[{{"data":{data}}}]}}}}"#
        ))
        .frames[0]
            .trace
            .clone()
    };
    assert_eq!(trace(r#"{"member":"f"}"#), "f");
    assert_eq!(trace(r#"{"member":"f","member_class":"C"}"#), "C::f");
    assert_eq!(trace(r#"{"member":"f","source":"a.py"}"#), "f (a.py)");
    assert_eq!(
        trace(r#"{"member":"f","full_path":"C:\\x\\a.py","line":3}"#),
        "f (a.py:3)"
    );
    assert_eq!(
        trace(r#"{"source":"/home/u/a.py","line":3}"#),
        "<unknown> (a.py:3)"
    );
    let e = exception(r#"{"exception":{"frames":[{"data":{"source":"/p/a.py"}}]}}"#);
    assert_eq!(e.frames[0].source.as_deref(), Some("a.py"));
    assert_eq!(e.frames[0].full_path.as_deref(), Some("/p/a.py"));
    let r = read(r#"{"exception":{"frames":[{},{"data":{"line":3}}]}}"#);
    assert_eq!(r.status, ReadStatus::Degraded);
    assert!(r.handoff.exception.frames.is_empty());
    let long = "é".repeat(5000);
    let built = trace(&format!(r#"{{"member":"{long}","member_class":"{long}"}}"#));
    assert_eq!(built.chars().count(), 4096);
}

#[test]
fn the_flat_shape_is_read_as_degraded() {
    let r = read(
        r#"{"name":"RuntimeError","reason":"boom",
            "causes":[{"name":"IOError","reason":"disk full"},{}],
            "frames":[{"function":"run","module":"App.Job","file":"/a/job.php","line":42},
                      {"function":"v","in_app":false}]}"#,
    );
    assert_eq!(r.status, ReadStatus::Degraded);
    let e = r.handoff.exception;
    assert_eq!(
        (e.name.as_str(), e.reason.as_str()),
        ("RuntimeError", "boom")
    );
    assert_eq!(e.language.as_deref(), Some("host"));
    assert_eq!(e.frames[0].trace, "App.Job::run (job.php:42)");
    assert_eq!(e.frames[0].full_path.as_deref(), Some("/a/job.php"));
    assert!(!e.frames[1].in_app);
    let first = e.cause.unwrap();
    assert_eq!(first.name, "IOError");
    let second = first.cause.unwrap();
    assert_eq!((second.name.as_str(), &second.cause), ("Error", &None));
    // With an `exception`, the flat members are not read, and that is said.
    for mixed in [
        r#"{"exception":{"name":"E"},"name":"flat"}"#,
        r#"{"exception":{"name":"E"},"reason":"r"}"#,
        r#"{"frames":[{}],"exception":{"name":"E"}}"#,
        r#"{"exception":{"name":"E"},"causes":[{}]}"#,
        r#"{"exception":{"name":"E","causes":[{}]}}"#,
    ] {
        let r = read(mixed);
        assert_eq!(r.status, ReadStatus::Degraded, "{mixed}");
        let e = r.handoff.exception;
        assert_eq!((e.name.as_str(), e.reason.as_str()), ("E", ""), "{mixed}");
        assert!(e.frames.is_empty() && e.cause.is_none(), "{mixed}");
    }
    for empty in [
        r#"{"exception":{"causes":null},"name":null}"#,
        r#"{"exception":{"causes":[ ]},"reason":"","frames":[],"causes":[]}"#,
    ] {
        assert_eq!(read(empty).status, ReadStatus::Ok, "{empty}");
    }
    // An `exception` that is no object does not hide the flat shape.
    let r = read(r#"{"exception":"boom","name":"E","reason":"r"}"#);
    assert_eq!(r.status, ReadStatus::Degraded);
    let e = r.handoff.exception;
    assert_eq!((e.name.as_str(), e.reason.as_str()), ("E", "r"));
    for nothing in [r#"{}"#, r#"{"exception":null}"#] {
        let r = read(nothing);
        assert_eq!(r.status, ReadStatus::Degraded, "{nothing}");
        assert_eq!(r.handoff.exception.name, "Error");
    }
}

#[test]
fn what_is_not_an_object_is_filed_as_text() {
    let cases: &[&[u8]] = &[
        b"",
        b"   ",
        b"Traceback (most recent call last):",
        b"[1]",
        b"\"x\"",
        b"null",
        b"{",
        b"{\"exception\":{}",
        b"{\"exception\":{}}}",
        b"{\"exception\":{}} x",
        b"{\"exception\":{},}",
        b"{\"a\":[1,]}",
        b"{\"a\":01}",
        b"{\"a\":1.}",
        b"{\"a\":+1}",
        b"{\"a\":NaN}",
        b"{\"a\":tru}",
        b"{'a':1}",
        b"{a:1}",
        b"{\"a\" 1}",
        b"{\"a\":\"\n\"}",
        b"{\"a\":\"\\x\"}",
        b"{\"a\":\"\\u12g4\"}",
        b"{\"a\":\"\\u+123\"}",
        b"{\"a\":[}]",
        b"\xef\xbb\xbf{}",
        b"{}\x00",
        b"\xff\xfe{\x00}\x00",
    ];
    for &case in cases {
        let r = read(case);
        assert_eq!(r.status, ReadStatus::Fallback, "{case:?}");
        let e = r.handoff.exception;
        assert_eq!(e.name, "Error");
        assert_eq!(e.language.as_deref(), Some("host"));
        assert_eq!(e.reason.is_empty(), case.is_empty(), "{case:?}");
        assert_eq!(
            read_fatal(case, ReadContext::default()).status,
            ReadStatus::Fallback
        );
    }
    assert_eq!(exception("a\u{0}b").reason, "a\u{fffd}b");
    assert_eq!(exception(b"a\xffb").reason, "a\u{fffd}b");
}

#[test]
fn text_that_is_not_unicode_is_repaired_without_loss() {
    let name = |raw: &[u8]| {
        let mut document = b"{\"exception\":{\"name\":\"".to_vec();
        document.extend_from_slice(raw);
        document.extend_from_slice(b"\"}}");
        let r = read(document);
        assert_eq!(r.status, ReadStatus::Ok, "{raw:?}");
        r.handoff.exception.name
    };
    // Lone surrogates, as escapes.
    assert_eq!(name(br"a\udcffb"), "a\u{fffd}b");
    assert_eq!(name(br"\ud800"), "\u{fffd}");
    assert_eq!(name(br"\ud800x"), "\u{fffd}x");
    assert_eq!(name(br"\ud800\n"), "\u{fffd}\n");
    assert_eq!(name(br"\ud800\u0041"), "\u{fffd}A");
    assert_eq!(name(br"\ud800\ud83d\ude00"), "\u{fffd}\u{1f600}");
    assert_eq!(name(br"\udc00\ud800"), "\u{fffd}\u{fffd}");
    assert_eq!(name(br"\ud83d\ude00"), "\u{1f600}");
    assert_eq!(
        name(br#"\"\\\/\b\f\n\r\t\u00e9"#),
        "\"\\/\u{8}\u{c}\n\r\t\u{e9}"
    );
    // Bytes: truncated sequences, an encoded surrogate, stray bytes.
    assert_eq!(name(b"a\xe2\x82"), "a\u{fffd}");
    assert_eq!(name(b"\xf0\x9f\x98b"), "\u{fffd}b");
    assert_eq!(name(b"\xed\xa0\x80"), "\u{fffd}\u{fffd}\u{fffd}");
    assert_eq!(name(b"\xff\xff"), "\u{fffd}\u{fffd}");
    assert_eq!(name(br"a\u0000b"), "a\u{fffd}b");
}

#[test]
fn handled_false_is_refused_for_an_error_only() {
    let document = br#"{"exception":{"name":"E"},"handled":false}"#;
    assert_eq!(
        read_error(document, ReadContext::default()),
        Err(Refused::Unhandled)
    );
    let r = read_fatal(document, ReadContext::default());
    assert_eq!(
        (r.status, r.handoff.exception.name.as_str()),
        (ReadStatus::Ok, "E")
    );
    assert_eq!(
        read(r#"{"exception":{},"handled":true}"#).status,
        ReadStatus::Ok
    );
    // Broken further in: nobody can say what it says.
    assert_eq!(read(r#"{"handled":false"#).status, ReadStatus::Fallback);
}

#[test]
fn sizes() {
    let big = vec![b'x'; MAX_ERROR_DOCUMENT + 1];
    assert_eq!(
        read_error(&big, ReadContext::default()),
        Err(Refused::TooLarge)
    );
    assert!(read_error(&big[1..], ReadContext::default()).is_ok());

    let mut document = br#"{"exception":{"name":"E"}}"#.to_vec();
    document.resize(fatal::MAX_DOCUMENT, b' ');
    assert_eq!(
        read_fatal(&document, ReadContext::default()).status,
        ReadStatus::Ok
    );
    document.push(b' ');
    let r = read_fatal(&document, ReadContext::default());
    assert_eq!(r.status, ReadStatus::Fallback);
    assert_eq!(r.handoff.exception.reason.len(), fatal::MAX_CUT_TEXT);
}

#[test]
fn long_text_is_cut_between_code_points() {
    let long = "é".repeat(100_000);
    let r = read_fatal(
        json!({
            "exception": {"name": long, "reason": long,
                          "frames": [{"data": {"member": long}}]},
            "report": {"summary": long, "labels": [long], "user_identifier": long},
        })
        .to_string()
        .as_bytes(),
        ReadContext::default(),
    );
    assert_eq!(r.status, ReadStatus::Degraded);
    let h = r.handoff;
    assert_eq!(h.exception.name.chars().count(), 256);
    assert_eq!(h.exception.reason.len(), 65536);
    assert_eq!(
        h.exception.frames[0]
            .member
            .as_ref()
            .unwrap()
            .chars()
            .count(),
        4096
    );
    assert_eq!(h.report.summary.unwrap().len(), 4096);
    assert_eq!(h.report.labels[0].chars().count(), 256);
    assert_eq!(h.report.user_identifier, None);
}

#[test]
fn counts_are_bounded() {
    let many = |n: usize, item: &str| vec![item; n].join(",");
    let frame = r#"{"data":{"member":"f"}}"#;
    let r = read(format!(
        r#"{{"exception":{{"frames":[{}]}}}}"#,
        many(MAX_FRAMES + 5, frame)
    ));
    assert_eq!(r.status, ReadStatus::Degraded);
    let e = r.handoff.exception;
    assert_eq!((e.frames.len(), e.frames_dropped), (MAX_FRAMES, 5));

    let r = read(format!(
        r#"{{"exception":{{"aggregate":[{}]}}}}"#,
        many(MAX_AGGREGATE + 2, "{}")
    ));
    assert_eq!(r.status, ReadStatus::Degraded);
    let e = r.handoff.exception;
    assert_eq!((e.aggregate.len(), e.aggregate_dropped), (MAX_AGGREGATE, 2));

    // The whole tree: four siblings of ten.
    let node = format!(r#"{{"aggregate":[{}]}}"#, many(10, "{}"));
    let r = read(format!(
        r#"{{"exception":{{"aggregate":[{}]}}}}"#,
        many(4, &node)
    ));
    fn count(e: &Exception) -> usize {
        1 + e.cause.as_deref().map_or(0, count) + e.aggregate.iter().map(count).sum::<usize>()
    }
    assert_eq!(count(&r.handoff.exception), MAX_EXCEPTIONS);

    let r = read(format!(
        r#"{{"exception":{{}},"threads":[{}]}}"#,
        many(MAX_THREADS + 1, "{}")
    ));
    assert_eq!(
        (r.status, r.handoff.threads.len()),
        (ReadStatus::Degraded, MAX_THREADS)
    );
    let r = read(format!(
        r#"{{"exception":{{}},"report":{{"labels":[{}]}}}}"#,
        many(MAX_LABELS + 1, "\"l\"")
    ));
    assert_eq!(
        (r.status, r.handoff.report.labels.len()),
        (ReadStatus::Degraded, MAX_LABELS)
    );
}

#[test]
fn attributes_keep_the_limits_of_the_sdk() {
    let attributes = |body: String| {
        let r = read(format!(
            r#"{{"exception":{{}},"report":{{"attributes":{{{body}}}}}}}"#
        ));
        (r.status, r.handoff.report.attributes)
    };
    let fits = "v".repeat(MAX_ATTRIBUTE_VALUE);
    let (status, map) = attributes(format!(r#""a":"{fits}""#));
    assert_eq!((status, map.len()), (ReadStatus::Ok, 1));
    let (status, map) = attributes(format!(r#""a":"{fits}x","b":1"#));
    assert_eq!((status, map.len()), (ReadStatus::Degraded, 1));
    // A key that is too long is not cut into another one.
    let key = "k".repeat(MAX_ATTRIBUTE_VALUE);
    let (status, map) = attributes(format!(r#""{key}":1,"{key}x":2"#));
    assert_eq!(
        (status, map[&key].clone()),
        (ReadStatus::Degraded, json!(1))
    );
    // The total: 25 values of 1024 do not fit with their keys.
    let body: Vec<String> = (10..35).map(|i| format!(r#""{i}":"{fits}""#)).collect();
    let (status, map) = attributes(body.join(","));
    assert_eq!((status, map.len()), (ReadStatus::Degraded, 24));
    // A replaced value gives its room back.
    let body: Vec<String> = (0..100).map(|_| format!(r#""a":"{fits}""#)).collect();
    assert_eq!(attributes(body.join(",")).0, ReadStatus::Ok);
    let (status, map) = attributes(r#""o":{"x":[1]},"n":null"#.into());
    assert_eq!(status, ReadStatus::Degraded);
    assert_eq!(Value::Object(map), json!({"o": r#"{"x":[1]}"#}));
}

#[test]
fn a_document_cut_at_any_byte_is_filed_as_text() {
    let document = FULL.replace("bad input", "bad é € 😀 \\ud83d\\ude00");
    let whole = document.trim_end().len();
    for len in 0..whole {
        let r = read(&document.as_bytes()[..len]);
        assert_eq!(r.status, ReadStatus::Fallback, "{len}");
    }
    assert_eq!(read(&document.as_bytes()[..whole]).status, ReadStatus::Ok);
}

fn stored(document: &[u8]) -> Vec<u8> {
    let stamp = Stamp {
        pid: 7,
        thread_id: 8,
        wall_ms: 1000,
        clock: ClockKind::Boot,
        boot_id: b"ab-12",
        clock_ms: 2000,
        fork: Some((6, 500)),
    };
    let (header, payload) = fatal::encode_header(&stamp, document);
    [&header[..], payload].concat()
}

#[test]
fn stored_evidence_is_read() {
    let s = read_stored(&stored(FULL.as_bytes()), Some("host")).unwrap();
    assert_eq!(
        s.reading,
        read_fatal(FULL.as_bytes(), ReadContext::new(Some("host"), Some(8)))
    );
    assert_eq!(s.timestamp_ms, 1_766_400_412_345);
    assert!(s.complete);
    assert_eq!((s.pid, s.thread_id, s.wall_ms), (7, 8, 1000));
    assert_eq!(
        (s.clock.kind, s.clock.boot_id.as_str(), s.clock.ms),
        (ClockKind::Boot, "ab-12", 2000)
    );
    assert_eq!(s.fork, Some((6, 500)));
    // The time of the call, when the document has none.
    let s = read_stored(&stored(b"die at line 3"), None).unwrap();
    assert_eq!(s.timestamp_ms, 1000);
    assert_eq!(s.reading.status, ReadStatus::Fallback);
    assert_eq!(s.reading.handoff.exception.reason, "die at line 3");
}

#[test]
fn stored_evidence_cut_at_any_byte() {
    let document = r#"{"exception":{"reason":"é€😀"}}"#;
    let file = stored(document.as_bytes());
    for len in 0..file.len() {
        match read_stored(&file[..len], None) {
            Err(e) => {
                assert!(len < fatal::HEADER_LEN, "{len}");
                assert_eq!(e, Invalid::Incomplete);
            }
            Ok(s) => {
                assert!(!s.complete);
                assert_eq!(s.reading.status, ReadStatus::Fallback, "{len}");
                let text = &s.reading.handoff.exception.reason;
                // Never a replacement character for the code point cut into.
                assert!(document.starts_with(text.as_str()), "{len}: {text}");
            }
        }
    }
    // Cut after the document's last byte but short of the declared length.
    let mut padded = stored(format!("{document}  ").as_bytes());
    padded.pop();
    let s = read_stored(&padded, None).unwrap();
    assert!(!s.complete);
    assert_eq!(s.reading.status, ReadStatus::Degraded);
    assert_eq!(s.reading.note, Some("the stored report was cut off"));
}

#[test]
fn stored_evidence_of_an_oversize_document_is_filed_as_text() {
    let mut document = vec![b'{'];
    // The head ends inside a two-byte character.
    while document.len() <= fatal::MAX_DOCUMENT {
        document.extend_from_slice("é".as_bytes());
    }
    let s = read_stored(&stored(&document), None).unwrap();
    assert!(s.complete);
    assert_eq!(s.reading.status, ReadStatus::Fallback);
    let reason = s.reading.handoff.exception.reason;
    assert!(reason.starts_with("{é"));
    assert_eq!(reason.len(), fatal::MAX_CUT_TEXT - 1);
    assert!(!reason.contains('\u{fffd}'));
}

proptest! {
    #[test]
    fn arbitrary_bytes_are_read(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        let _ = read_error(&bytes, ReadContext::default());
        let _ = read_stored(&stored(&bytes), None);
        let _ = read_stored(&bytes, None);
    }

    /// Damage to a good document reaches every branch of the reader.
    #[test]
    fn a_damaged_document_is_read(
        edits in proptest::collection::vec((any::<proptest::sample::Index>(), any::<u8>()), 1..8),
    ) {
        let mut document = FULL.as_bytes().to_vec();
        for (at, byte) in edits {
            let at = at.index(document.len());
            document[at] = byte;
        }
        let _ = read_error(&document, ReadContext::default());
    }

    #[test]
    fn the_grammar_check_agrees_with_serde(body in r#"[\{\}\[\]:,"0-9a-z \\.+\-\n]{0,24}"#) {
        // `e` would make numbers serde refuses for their size, `u` escapes it refuses.
        prop_assume!(!body.contains(['e', 'E', 'u']));
        for document in [format!("{{{body}}}"), format!("{{\"k\":{body}}}")] {
            let serde = serde_json::from_str::<Value>(&document).is_ok_and(|v| v.is_object());
            prop_assert_eq!(is_object(document.as_bytes()), serde, "{}", document);
        }
    }

    #[test]
    fn strings_decode_as_serde_does(text in any::<String>()) {
        let encoded = serde_json::to_string(&text).unwrap();
        let (decoded, cut) = Cursor::new(encoded.as_bytes()).string(Cap::Bytes(usize::MAX));
        prop_assert_eq!(decoded, text.replace('\0', "\u{fffd}"));
        prop_assert!(!cut);
    }
}

#[test]
fn the_order_of_the_keys_costs_no_cause() {
    let group = format!(r#"{{"aggregate":[{}]}}"#, ["{}"; 10].join(","));
    let groups = vec![group; 4].join(",");
    let chain = r#"{"name":"second","cause":{"name":"root"}}"#;
    for document in [
        format!(r#"{{"exception":{{"aggregate":[{groups}],"cause":{chain}}}}}"#),
        format!(r#"{{"exception":{{"cause":{chain},"aggregate":[{groups}]}}}}"#),
    ] {
        let e = exception(&document);
        let cause = e.cause.unwrap();
        assert_eq!(cause.cause.unwrap().name, "root");
        assert!(!e.cause_dropped);
    }
    // A repeated key: only the last one counts.
    let long = format!("{}{}{}", r#"{"cause":"#.repeat(40), "{}", "}".repeat(40));
    let r = read(format!(
        r#"{{"exception":{long},"exception":{{"cause":{{"name":"c"}}}}}}"#
    ));
    assert_eq!(r.status, ReadStatus::Ok);
    assert_eq!(r.handoff.exception.cause.unwrap().name, "c");
}

#[test]
fn a_cause_that_is_not_kept_is_marked() {
    let document = format!("{}{}{}", r#"{"cause":"#.repeat(12), "{}", "}".repeat(12));
    let mut e = exception(format!(r#"{{"exception":{document}}}"#));
    while let Some(cause) = e.cause.take() {
        assert!(!e.cause_dropped);
        e = *cause;
    }
    assert!(e.cause_dropped);
}

#[test]
fn the_hosts_own_cuts_are_counted() {
    let r = read(
        r#"{"exception":{"frames_dropped":9488,"aggregate_dropped":3,"aggregate":[{}]},
            "threads":[{"frames_dropped":-1}]}"#,
    );
    assert_eq!(r.status, ReadStatus::Ok);
    let h = r.handoff;
    assert_eq!(h.exception.frames_dropped, 9488);
    assert_eq!(h.exception.aggregate_dropped, 3);
    assert_eq!(h.threads[0].frames_dropped, -1);
    let frames = vec![r#"{"data":{"member":"f"}}"#; MAX_FRAMES + 2].join(",");
    let e = exception(format!(
        r#"{{"exception":{{"frames":[{frames}],"frames_dropped":10}}}}"#
    ));
    assert_eq!(e.frames_dropped, 12);
    let r = read(r#"{"exception":{"frames_dropped":-2}}"#);
    assert_eq!(r.status, ReadStatus::Degraded);
}

#[test]
fn the_raising_thread_is_kept_wherever_it_is() {
    let threads: Vec<String> = (0..300).map(|i| format!(r#"{{"id":{i}}}"#)).collect();
    let threads = threads.join(",");
    for document in [
        format!(r#"{{"exception":{{}},"threads":[{threads}],"os_thread_id":299}}"#),
        format!(r#"{{"exception":{{}},"os_thread_id":299,"threads":[{threads}]}}"#),
    ] {
        let h = read(document).handoff;
        assert_eq!((h.threads.len(), h.threads_dropped), (MAX_THREADS, 44));
        assert_eq!(h.threads[MAX_THREADS - 1].id, Some(299));
    }
    // Among the first: nothing else is displaced.
    let h = read(format!(
        r#"{{"exception":{{}},"os_thread_id":3,"threads":[{threads}]}}"#
    ))
    .handoff;
    assert_eq!(h.threads[MAX_THREADS - 1].id, Some(255));
}

#[test]
fn every_thread_has_a_number_of_its_own() {
    let numbers = |threads: &str| {
        let r = read(format!(r#"{{"exception":{{}},"threads":[{threads}]}}"#));
        let numbers: Vec<u32> = r.handoff.threads.iter().map(|t| t.number).collect();
        (r.status, numbers)
    };
    assert_eq!(
        numbers(r#"{"number":1},{},{},{"number":0}"#),
        (ReadStatus::Ok, vec![1, 2, 3, 0])
    );
    assert_eq!(
        numbers(r#"{"number":5},{"number":5}"#),
        (ReadStatus::Degraded, vec![5, 0])
    );
}

#[test]
fn what_would_mislead_if_kept_is_dropped() {
    let id = "u".repeat(MAX_ATTRIBUTE_VALUE + 1);
    let r = read(format!(
        r#"{{"exception":{{}},"report":{{"user_identifier":"{id}"}}}}"#
    ));
    assert_eq!(r.status, ReadStatus::Degraded);
    assert_eq!(r.handoff.report.user_identifier, None);
    let r = read(r#"{"exception":{},"timestamp":9223372036854775807}"#);
    assert_eq!(
        (r.status, r.handoff.timestamp_ms),
        (ReadStatus::Degraded, None)
    );
    let r = read(r#"{"exception":{"cause":{"mechanism":"m","uncaught":true}}}"#);
    let cause = r.handoff.exception.cause.unwrap();
    assert_eq!((cause.mechanism, cause.uncaught), (None, None));
}

#[test]
fn a_file_of_zeros_for_a_payload_is_filed_as_text() {
    let mut file = stored(&[b'x'; 4096]);
    file[fatal::HEADER_LEN..].fill(0);
    let s = read_stored(&file, None).unwrap();
    assert_eq!(s.reading.status, ReadStatus::Fallback);
}

#[test]
fn the_calling_thread_of_stored_evidence_is_kept() {
    let threads: Vec<String> = (0..300).map(|i| format!(r#"{{"id":{i}}}"#)).collect();
    let threads = threads.join(",");
    let ids = |document: String, calling: u64| {
        let context = ReadContext::new(None, Some(calling));
        let h = read_fatal(document.as_bytes(), context).handoff;
        assert_eq!(h.threads.len(), MAX_THREADS);
        h.threads.iter().filter_map(|t| t.id).collect::<Vec<_>>()
    };
    let plain = format!(r#"{{"exception":{{}},"threads":[{threads}]}}"#);
    assert_eq!(ids(plain, 299).last(), Some(&299));
    // Both, in either order.
    for (raising, calling) in [(270, 299), (299, 270), (299, 299)] {
        let document =
            format!(r#"{{"exception":{{}},"os_thread_id":{raising},"threads":[{threads}]}}"#);
        let kept = ids(document, calling);
        assert!(kept.contains(&raising) && kept.contains(&calling));
    }
    // The header's id reaches the reader.
    let document = format!(r#"{{"exception":{{}},"threads":[{threads},{{"id":8}}]}}"#);
    let file = stored(document.replace(r#"{"id":8},"#, "").as_bytes());
    let h = read_stored(&file, None).unwrap().reading.handoff;
    assert_eq!(h.threads.last().unwrap().id, Some(8));
}

#[test]
fn an_empty_array_is_an_empty_map() {
    let r = read(
        r#"{"exception":{"runtime_thread":[],"frames":[{"trace":"t","data":[ ]}]},
            "report":{"attributes":[]}}"#,
    );
    assert_eq!((r.status, r.note), (ReadStatus::Ok, None));
    assert_eq!(
        read(r#"{"exception":{},"report":[]}"#).status,
        ReadStatus::Ok
    );
    for lost in [r#"[1]"#, r#"[[]]"#] {
        let r = read(format!(r#"{{"exception":{{}},"report":{lost}}}"#));
        assert_eq!(r.status, ReadStatus::Degraded, "{lost}");
    }
    assert_eq!(read(r#"{"exception":[]}"#).status, ReadStatus::Degraded);
}

#[test]
fn a_cut_path_names_no_file() {
    let long = format!("/{}/x.py", "a".repeat(5000));
    for data in [
        format!(r#"{{"member":"f","full_path":"{long}","line":3}}"#),
        format!(r#"{{"member":"f","source":"{long}","line":3}}"#),
    ] {
        let r = read(format!(
            r#"{{"exception":{{"frames":[{{"data":{data}}}]}}}}"#
        ));
        assert_eq!(r.status, ReadStatus::Degraded);
        let f = &r.handoff.exception.frames[0];
        assert_eq!((f.source.as_deref(), f.trace.as_str()), (None, "f"));
    }
    let r = read(format!(
        r#"{{"frames":[{{"function":"f","file":"{long}"}}]}}"#
    ));
    assert_eq!(r.handoff.exception.frames[0].source, None);
}

#[test]
fn flat_causes_that_are_not_kept_are_marked() {
    let causes = ["{}"; 12].join(",");
    let mut e = exception(format!(r#"{{"causes":[{causes}]}}"#));
    while let Some(cause) = e.cause.take() {
        assert!(!e.cause_dropped);
        e = *cause;
    }
    assert!(e.cause_dropped);
}

#[test]
fn the_last_of_a_repeated_key_wins_when_it_is_null() {
    let r = read(r#"{"exception":{"name":"E"},"exception":null}"#);
    assert_eq!(r.status, ReadStatus::Degraded);
    let r = read(r#"{"exception":{},"report":{"attributes":{"a":1,"a":null,"b":2}}}"#);
    assert_eq!(Value::Object(r.handoff.report.attributes), json!({"b": 2}));
}

#[test]
fn an_empty_string_says_nothing() {
    let r = read(r#"{"exception":{},"domain":"","report":{"summary":"","user_identifier":""}}"#);
    assert_eq!(r.status, ReadStatus::Ok);
    assert_eq!(r.handoff.domain, None);
    assert_eq!(r.handoff.report, ReportSettings::default());
}

#[test]
fn repeated_ids_do_not_pass_the_thread_limit() {
    let threads = |id: u32, n: usize| vec![format!(r#"{{"id":{id}}}"#); n].join(",");
    let document = format!(
        r#"{{"exception":{{}},"os_thread_id":1,"threads":[{},{},{}]}}"#,
        threads(1, MAX_THREADS),
        threads(2, 1),
        threads(3, 1000)
    );
    let h = read_fatal(document.as_bytes(), ReadContext::new(None, Some(2))).handoff;
    assert_eq!((h.threads.len(), h.threads_dropped), (MAX_THREADS, 1001));
    assert_eq!(h.threads[0].id, Some(1));
    assert_eq!(h.threads[MAX_THREADS - 1].id, Some(2));
}

#[test]
fn the_first_sibling_is_not_crowded_out_by_the_causes() {
    let group = |item: &str| format!(r#"{{"aggregate":[{}]}}"#, [item; 10].join(","));
    let large = group(&group("{}"));
    let e = exception(format!(
        r#"{{"exception":{{"cause":{large},"aggregate":[{{"name":"first"}}]}}}}"#
    ));
    assert_eq!(e.aggregate[0].name, "first");
    assert!(e.cause.is_some());
    // Nor by a large first sibling's own.
    let e = exception(format!(
        r#"{{"exception":{{"aggregate":[{{"name":"first"}},{large}],"cause":{large}}}}}"#
    ));
    assert_eq!(e.aggregate[0].name, "first");
}

/// No caller walks a document that is not JSON; one that did would still return.
#[test]
fn walking_what_is_not_json_returns() {
    for bytes in [&b"{]"[..], b"{,}", b"{:", b"[}", b"[,", b"{\"a\"]", b"[:]"] {
        let mut c = Cursor::new(bytes);
        match bytes[0] {
            b'{' => c.object(|c, _| c.skip()),
            _ => c.array(|c| c.skip()),
        }
    }
}

/// A `null` is no element, so one past a count limit is no loss either.
#[test]
fn a_null_past_a_count_limit_is_not_a_loss() {
    let full = |element: &str, count: usize| vec![element; count].join(",");
    for document in [
        format!(
            r#"{{"exception":{{"frames":[{},null]}}}}"#,
            full("{\"trace\":\"f\"}", MAX_FRAMES)
        ),
        format!(
            r#"{{"exception":{{}},"threads":[{},null]}}"#,
            full("{}", MAX_THREADS)
        ),
        format!(
            r#"{{"exception":{{}},"report":{{"labels":[{},null]}}}}"#,
            full("\"l\"", MAX_LABELS)
        ),
    ] {
        let r = read(&document);
        assert_eq!((r.status, r.note), (ReadStatus::Ok, None));
    }
}
