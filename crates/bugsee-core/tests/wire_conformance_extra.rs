//
//  wire_conformance_extra.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Golden serialization coverage the primary `wire_format` suite lacks:
//!   1. an APM `Transaction` with a nested `Span` (report-bundle spec §4.12);
//!   2. the recovery `crash.json` variants (§4.14) — native (thin, with a
//!      `signal` object) and abnormal-exit (managed `AppExit`).
//!
//! The crash shapes are asserted against the RUST-visible recovery path
//! (`recovery::find_pending` + `recovery::build_report`) driven off a seeded
//! temp data dir, mirroring the harness style in `recovery_e2e.rs`.

use std::path::{Path, PathBuf};

use bugsee_core::model::perf::{Span, Status, Transaction};
use bugsee_core::recovery::{build_report, find_pending};
use serde_json::{json, Map, Value};

mod common;

// ---------------------------------------------------------------------------
// §4.12 — APM transaction + nested span golden shape.
// ---------------------------------------------------------------------------

#[test]
fn transaction_with_nested_span_serializes_to_contract_shape() {
    let span = Span {
        span_id: "span-1".into(),
        parent_span_id: Some("root-span".into()),
        operation: "db.query".into(),
        description: Some("SELECT * FROM cart".into()),
        status: Status::Ok,
        start_timestamp_ms: 1_720_531_200_000,
        end_timestamp_ms: 1_720_531_200_005,
        duration_nanos: 5_000_000,
        start_offset_ns: None,
        finished: true,
        attributes: Map::new(),
    };
    let txn = Transaction {
        timestamp: 1_720_531_200_000,
        trace_id: Some("trace-abc123".into()),
        name: Some("GET /checkout".into()),
        operation: Some("http.server".into()),
        status: Status::Ok,
        start_timestamp_ms: 1_720_531_200_000,
        end_timestamp_ms: 1_720_531_200_005,
        duration_nanos: 5_000_000,
        is_snapshot: false,
        app_version: Some("1.2.3".into()),
        app_build: 100,
        spans: vec![span],
    };

    let v = serde_json::to_value(&txn).expect("serialize transaction");

    // Full golden shape — camelCase field names, SCREAMING_SNAKE status,
    // absent-when-None keys omitted (startOffsetNs, empty attributes).
    assert_eq!(
        v,
        json!({
            "timestamp": 1_720_531_200_000i64,
            "traceId": "trace-abc123",
            "name": "GET /checkout",
            "operation": "http.server",
            "status": "OK",
            "startTimestampMs": 1_720_531_200_000i64,
            "endTimestampMs": 1_720_531_200_005i64,
            "durationNanos": 5_000_000,
            "isSnapshot": false,
            "appVersion": "1.2.3",
            "appBuild": 100,
            "spans": [{
                "spanId": "span-1",
                "parentSpanId": "root-span",
                "operation": "db.query",
                "description": "SELECT * FROM cart",
                "status": "OK",
                "startTimestampMs": 1_720_531_200_000i64,
                "endTimestampMs": 1_720_531_200_005i64,
                "durationNanos": 5_000_000,
                "finished": true
            }]
        })
    );

    // Explicit spot-checks the review called out.
    assert!(v.get("traceId").is_some(), "camelCase traceId present");
    assert_eq!(
        v["startTimestampMs"],
        json!(1_720_531_200_000i64),
        "camelCase startTimestampMs"
    );
    assert_eq!(
        v["durationNanos"],
        json!(5_000_000),
        "camelCase durationNanos"
    );
    assert_eq!(v["status"], json!("OK"), "SCREAMING_SNAKE status");
    let span0 = &v["spans"][0];
    assert_eq!(
        span0["parentSpanId"],
        json!("root-span"),
        "camelCase parentSpanId"
    );
    assert_eq!(span0["finished"], json!(true), "finished present");
    assert!(
        span0.get("startOffsetNs").is_none(),
        "startOffsetNs omitted when None"
    );
    assert!(
        span0.get("attributes").is_none(),
        "empty attributes omitted"
    );
}

#[test]
fn span_error_status_uses_screaming_snake_case() {
    let span = Span {
        span_id: "s".into(),
        parent_span_id: None,
        operation: "op".into(),
        description: None,
        status: Status::DeadlineExceeded,
        start_timestamp_ms: 1,
        end_timestamp_ms: 2,
        duration_nanos: 1_000_000,
        start_offset_ns: Some(42),
        finished: false,
        attributes: Map::new(),
    };
    let v = serde_json::to_value(&span).expect("serialize span");
    assert_eq!(v["status"], json!("DEADLINE_EXCEEDED"));
    assert!(
        v.get("parentSpanId").is_none(),
        "parentSpanId omitted when None"
    );
    assert_eq!(
        v["startOffsetNs"],
        json!(42),
        "startOffsetNs present when Some"
    );
    assert_eq!(v["finished"], json!(false));
}

// ---------------------------------------------------------------------------
// §4.14 — recovery crash.json variants, via the RUST-visible recovery path.
// ---------------------------------------------------------------------------

struct TempDir {
    path: PathBuf,
}
impl TempDir {
    fn new() -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "bugsee-wire-extra-{}",
            bugsee_core::util::random_hex(8)
        ));
        std::fs::create_dir_all(&path).unwrap();
        TempDir { path }
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Write the liveness marker for an abnormally-ended generation. The marker
/// records the (now-dead) owning pid; `"0"` is a portable "owner gone" sentinel
/// (recovery's `process_is_alive` treats pid 0 as dead), so recovery does not
/// mistake the seeded generation for a still-running peer.
fn seed_alive_marker(data: &Path, generation: u64) {
    common::seed_marker(data, generation, "0");
}

/// An abnormal exit with an exit observer's record: the domain is the class, the
/// exit code and signal are numeric attributes (and only when recorded), and the
/// signature is the reason's own (the record-less one is the `Unknown` one).
#[test]
fn abnormal_exit_with_a_record_names_its_class_and_carries_numbers() {
    let plain = {
        let dir = TempDir::new();
        seed_alive_marker(&dir.path, 1);
        let pending = find_pending(&dir.path, None);
        build_report(&pending[0], 1_720_531_200_000)
    };
    for (text, domain, code, signal) in [
        (
            "class=FastFail\nexit_code=3221226505\n",
            "AppExit::FastFail",
            Some(3_221_226_505_u64),
            None,
        ),
        (
            "class=Signaled\nsignal=11\n",
            "AppExit::Signaled",
            None,
            Some(11_i64),
        ),
        (
            "class=ExitCode\nexit_code=7\n",
            "AppExit::ExitCode",
            Some(7),
            None,
        ),
        (
            "class=Terminated\nsignal=15\n",
            "AppExit::Terminated",
            None,
            Some(15),
        ),
    ] {
        let dir = TempDir::new();
        seed_alive_marker(&dir.path, 1);
        std::fs::write(
            common::crash_dir(&dir.path, 1).join("crash_exit.bgsfile"),
            text,
        )
        .unwrap();
        let pending = find_pending(&dir.path, None);
        let report = build_report(&pending[0], 1_720_531_200_000);
        let crash: Value = serde_json::from_slice(&report.crash_json).unwrap();
        assert_eq!(crash["exception"]["name"], json!("AppExit"));
        assert_eq!(crash["exception"]["domain"], json!(domain), "{text}");
        assert!(crash.get("signal").is_none(), "no top-level signal object");
        // One signature per reason: different from the record-less (Unknown) one.
        assert_eq!(report.meta.signatures.len(), 1, "{text}");
        assert_ne!(report.meta.signatures, plain.meta.signatures, "{text}");
        let attrs = &report.meta.attrs;
        assert_eq!(
            attrs.get("bugsee.exit.code"),
            code.map(Value::from).as_ref()
        );
        assert_eq!(
            attrs.get("bugsee.exit.signal"),
            signal.map(Value::from).as_ref()
        );
    }
}

#[test]
fn native_crash_json_matches_contract_4_14() {
    let dir = TempDir::new();
    seed_alive_marker(&dir.path, 1);

    // Native fault: a crash-info marker + a (fake) minidump under the part dir.
    let gen_dir = common::crash_dir(&dir.path, 1);
    std::fs::create_dir_all(&gen_dir).unwrap();
    std::fs::write(
        gen_dir.join("crash_info.bgsfile"),
        "signal=11\ncode=1\naddress=0xdeadbeef\n",
    )
    .unwrap();
    std::fs::write(gen_dir.join("minidump.bgsfile"), b"MDMP\x00fake-bytes").unwrap();

    let pending = find_pending(&dir.path, None);
    assert_eq!(pending.len(), 1, "the crashed generation is pending");
    let report = build_report(&pending[0], 1_720_531_200_000);
    let crash: Value = serde_json::from_slice(&report.crash_json).expect("parse crash.json");

    // Thin native variant.
    assert_eq!(crash["ndkCrash"], json!(true));
    assert_eq!(crash["exception_type"], json!("native"));
    assert_eq!(crash["handled"], json!(false));
    assert_eq!(crash["obfuscated"], json!(false));
    assert_eq!(
        crash["signatures"],
        json!([]),
        "the native variant sends no client signature here"
    );
    assert!(
        crash.get("exception").is_none(),
        "native variant carries no exception"
    );

    // Signal object per §4.14.
    assert_eq!(crash["signal"]["number"], json!(11));
    assert_eq!(crash["signal"]["name"], json!("SIGSEGV"));
    assert_eq!(crash["signal"]["code"], json!(1));
    assert_eq!(crash["signal"]["addr"], json!("0xdeadbeef"));
    assert_eq!(crash["signal"]["code_name"], json!("SEGV_MAPERR"));
    assert_eq!(crash["signal"]["cause"], json!("access to unmapped memory"));
    // No abort message: nothing aborted.
    assert!(crash["signal"]["abort_message"].is_null());

    // The minidump is carried as an extra file.
    assert!(
        report.extra_files.iter().any(|f| f.file_type == "minidump"),
        "minidump bundled as an extra file"
    );
}

/// The native `signal` object of a recovered marker `text`, and the report's
/// attributes (the crashing thread is not one of them: the document has no place
/// for it).
fn recover_native(text: &str) -> (Value, serde_json::Map<String, Value>) {
    let (crash, attrs) = recover_native_document(text);
    (crash["signal"].clone(), attrs)
}

/// The whole crash document of the report recovered from a marker.
fn recover_native_document(text: &str) -> (Value, serde_json::Map<String, Value>) {
    let dir = TempDir::new();
    seed_alive_marker(&dir.path, 1);
    let gen_dir = common::crash_dir(&dir.path, 1);
    std::fs::create_dir_all(&gen_dir).unwrap();
    std::fs::write(gen_dir.join("crash_info.bgsfile"), text).unwrap();
    let pending = find_pending(&dir.path, None);
    assert_eq!(pending.len(), 1);
    let report = build_report(&pending[0], 1_720_531_200_000);
    let crash: Value = serde_json::from_slice(&report.crash_json).expect("parse crash.json");
    (crash, report.meta.attrs)
}

/// The fields of the document that name the crash (the kind of crash):
/// not the free-text `cause`, nor the `code` details. The hedge of a sent or
/// indeterminate signal lives only in `signal.cause`.
fn crash_title_fields(doc: &Value) -> (Value, Value, Value) {
    (
        doc["exception_type"].clone(),
        doc["signal"]["number"].clone(),
        doc["signal"]["name"].clone(),
    )
}

#[test]
fn the_title_of_a_signal_is_the_same_sent_unproven_or_a_fault() {
    // Apple: the same signal as a proven-sent one (arm64), an unproven one (x86_64,
    // code 0) and a fault. The hedge goes in `signal.cause` only.
    if !cfg!(target_vendor = "apple") {
        return;
    }
    for (number, name, hedged) in [(6, "SIGABRT", true), (11, "SIGSEGV", false)] {
        let sent = recover_native_document(&format!(
            "signal={number}\ncode=0\naddress=0x0\ntid=3\nsent=1\n"
        ))
        .0;
        let unproven =
            recover_native_document(&format!("signal={number}\ncode=0\naddress=0x0\ntid=3\n")).0;
        let fault = recover_native_document(&format!(
            "signal={number}\ncode=2\naddress=0xdead0000\ntid=3\n"
        ))
        .0;
        for doc in [&sent, &unproven, &fault] {
            assert_eq!(doc["exception_type"], json!("native"));
            assert_eq!(doc["signal"]["name"], json!(name));
            assert_eq!(doc["signal"]["number"], json!(number));
            // The hedge never reaches a title-like field.
            let named = [&doc["exception_type"], &doc["signal"]["name"]];
            for field in named {
                let text = field.as_str().unwrap();
                assert!(!text.contains("sent") && !text.contains("raise"), "{text}");
            }
        }
        assert_eq!(crash_title_fields(&sent), crash_title_fields(&unproven));
        assert_eq!(crash_title_fields(&sent), crash_title_fields(&fault));
        if hedged {
            assert_eq!(
                sent["signal"]["cause"],
                json!("SIGABRT sent by syscall (abort, raise or kill)")
            );
            assert_eq!(
                unproven["signal"]["cause"],
                json!("SIGABRT (abort, raise or kill)")
            );
        } else {
            assert_eq!(
                sent["signal"]["cause"],
                json!("SIGSEGV sent by syscall (raise or kill)")
            );
            // A real fault: described as one, with its address and subcode, never hedged.
            assert_eq!(
                fault["signal"]["cause"],
                json!("memory protection violation")
            );
        }
    }
}

#[test]
fn an_unreadable_address_is_not_a_null_dereference() {
    let (s, _) = recover_native("signal=11\ncode=2\naddress=\n");
    assert_eq!(s["cause"], json!(null));
    let (s, _) = recover_native("signal=11\ncode=1\naddress=0x0\n");
    assert_eq!(s["cause"], json!("null pointer dereference"));
}

#[test]
fn a_windows_access_violation_without_an_address_is_not_a_null_dereference() {
    // The marker's header holds a placeholder 0 and a later line says no address
    // was recorded; a real address of 0 is still a null dereference.
    let (s, _) = recover_native(
        "signal=11\ncode=0\naddress=0x0\ntime=5\nexception=0xc0000005\ntid=3\naddress=unknown\n",
    );
    assert_eq!(s["code_name"], json!("EXCEPTION_ACCESS_VIOLATION"));
    assert_eq!(s["cause"], json!("invalid memory access"));
    assert_eq!(s["addr"], json!("0x0"));
    let (s, _) =
        recover_native("signal=11\ncode=0\naddress=0x0\ntime=5\nexception=0xc0000005\ntid=3\n");
    assert_eq!(s["cause"], json!("null pointer dereference"));
    let (s, _) = recover_native(
        "signal=7\ncode=0\naddress=0x0\ntime=5\nexception=0xc0000006\ntid=3\naddress=unknown\n",
    );
    assert_eq!(s["code_name"], json!("EXCEPTION_IN_PAGE_ERROR"));
    assert_eq!(s["cause"], json!("failed read of a mapped file"));
    assert_eq!(s["addr"], json!("0x0"));
    // With an address, a page-in error reports it.
    let (s, _) =
        recover_native("signal=7\ncode=0\naddress=0x5678\ntime=5\nexception=0xc0000006\ntid=3\n");
    assert_eq!(s["addr"], json!("0x5678"));
    // A cut-short `address=unknown` is still no address.
    let (s, _) = recover_native(
        "signal=11\ncode=0\naddress=0x0\ntime=5\nexception=0xc0000005\ntid=3\naddress=unkn\n",
    );
    assert_eq!(s["cause"], json!("invalid memory access"));
    assert_eq!(s["addr"], json!("0x0"));
}

#[test]
fn native_signal_names_the_code_and_the_cause() {
    // A null dereference with a field offset, a stack overflow (the fault is at
    // the stack pointer), a bad pointer elsewhere and a protection fault.
    let (s, _) = recover_native("signal=11\ncode=1\naddress=0x18\n");
    assert_eq!(s["code_name"], json!("SEGV_MAPERR"));
    assert_eq!(s["cause"], json!("null pointer dereference"));
    let (s, _) = recover_native("signal=11\ncode=2\naddress=0x7ffe00001000\nsp=0x7ffe00001010\n");
    assert_eq!(s["code_name"], json!("SEGV_ACCERR"));
    assert_eq!(s["cause"], json!("stack overflow"));
    let (s, _) = recover_native("signal=11\ncode=2\naddress=0xdead0000\nsp=0x7ffe00001010\n");
    assert_eq!(s["cause"], json!("memory protection violation"));
    // `SIGBUS` is 7 on Linux and 10 on Apple, so name it by what the host says.
    let bus = if cfg!(target_vendor = "apple") { 10 } else { 7 };
    let (s, _) = recover_native(&format!("signal={bus}\ncode=1\naddress=0xdead0001\n"));
    assert_eq!(s["code_name"], json!("BUS_ADRALN"));
    // Darwin gives every bus error that code, so there it says nothing.
    if cfg!(target_vendor = "apple") {
        assert_eq!(s["cause"], json!("invalid memory access"));
    } else {
        assert_eq!(s["cause"], json!("misaligned memory access"));
    }
    // A code with no name stays null rather than guessed.
    let (s, _) = recover_native("signal=11\ncode=77\naddress=0xdead0000\n");
    assert!(s["code_name"].is_null());
}

#[test]
fn native_apple_sigbus_recorded_as_sigsegv_is_named_by_its_real_signal() {
    // The marker records the fault as `SIGSEGV` but keeps the real number; the
    // code is a bus code (2 is `BUS_ADRERR`, not `SEGV_ACCERR`). Only Apple writes
    // `native_signal=`, and only its host reads one.
    if !cfg!(target_vendor = "apple") {
        return;
    }
    let (s, _) = recover_native("signal=11\ncode=2\naddress=0xdead0000\nnative_signal=10\n");
    assert_eq!(s["number"], json!(11));
    assert_eq!(s["code_name"], json!("BUS_ADRERR"));
}

#[test]
fn native_windows_exception_is_named() {
    let (s, _) = recover_native("signal=11\ncode=0\naddress=0x0\nexception=0xc0000005\ntid=3\n");
    assert_eq!(s["code_name"], json!("EXCEPTION_ACCESS_VIOLATION"));
    assert_eq!(s["cause"], json!("null pointer dereference"));
    let (s, _) = recover_native("signal=11\ncode=0\naddress=0x0\nexception=0xc00000fd\n");
    assert_eq!(s["code_name"], json!("EXCEPTION_STACK_OVERFLOW"));
    assert_eq!(s["cause"], json!("stack overflow"));
    // An exception the SDK does not know has no name and no cause.
    let (s, _) = recover_native("signal=0\ncode=0\naddress=0x0\nexception=0xdeadbeef\n");
    assert!(s["code_name"].is_null());
    assert!(s["cause"].is_null());
}

#[test]
fn native_abort_message_and_thread_identity() {
    // `-6` is Linux's `SI_TKILL`, how `abort()` signals its own thread.
    // (Darwin delivers it with no code.)
    let code = if cfg!(target_vendor = "apple") { 0 } else { -6 };
    let (s, attrs) = recover_native(&format!(
        "signal=6\ncode={code}\naddress=0x0\ntid=4242\nthread=worker-3\n\
         abort_message=prog: a.c:3: main: Assertion `x' failed.\n"
    ));
    // Darwin has no name for `abort()`'s code; Linux (and a Windows host, which
    // reads the Linux numbering) does.
    if cfg!(target_vendor = "apple") {
        assert!(s["code_name"].is_null());
    } else {
        assert_eq!(s["code_name"], json!("SI_TKILL"));
    }
    assert_eq!(
        s["abort_message"],
        json!("prog: a.c:3: main: Assertion `x' failed.")
    );
    // Darwin gives `abort()`, `raise` and an external `kill` the same code 0.
    let aborted = if cfg!(target_vendor = "apple") {
        "SIGABRT (abort, raise or kill)"
    } else {
        "abort() or raise(SIGABRT) called"
    };
    assert_eq!(s["cause"], json!(aborted));
    assert!(attrs.is_empty(), "{attrs:?}");
    // No abort message recorded: none reported.
    let (s, attrs) = recover_native("signal=6\ncode=-6\naddress=0x0\n");
    assert!(s["abort_message"].is_null());
    assert!(attrs.is_empty());
}

#[test]
fn a_thread_name_that_is_not_utf8_costs_only_the_name() {
    // A 15-byte kernel name cut inside a multi-byte character.
    let dir = TempDir::new();
    seed_alive_marker(&dir.path, 1);
    let gen_dir = common::crash_dir(&dir.path, 1);
    std::fs::create_dir_all(&gen_dir).unwrap();
    let mut bytes = b"signal=11\ncode=1\naddress=0x10\ntid=5\nthread=ab".to_vec();
    bytes.push(0xE2);
    bytes.extend_from_slice(b"\n");
    std::fs::write(gen_dir.join("crash_info.bgsfile"), bytes).unwrap();
    let pending = find_pending(&dir.path, None);
    let report = build_report(&pending[0], 1_720_531_200_000);
    let crash: Value = serde_json::from_slice(&report.crash_json).unwrap();
    assert_eq!(crash["signal"]["number"], json!(11));
    assert_eq!(crash["signal"]["code_name"], json!("SEGV_MAPERR"));
}

#[test]
fn native_crash_signature_from_module_offsets() {
    let dir = TempDir::new();
    seed_alive_marker(&dir.path, 1);
    let gen_dir = common::crash_dir(&dir.path, 1);
    std::fs::create_dir_all(&gen_dir).unwrap();

    // Crashing thread frames (absolute PCs) + the install-time module map.
    std::fs::write(
        gen_dir.join("crash_info.bgsfile"),
        "signal=11\ncode=1\naddress=0x0\ntime=0\nframe=0x1100\nframe=0x2200\n",
    )
    .unwrap();
    // base<TAB>size<TAB>name — 0x1100 falls in MyApp [0x1000,0x2000) at offset
    // 0x100; 0x2200 falls in libsystem [0x2000,0x3000) at offset 0x200.
    std::fs::write(
        gen_dir.join("crash_modules.bgsfile"),
        "1000\t1000\tMyApp\n2000\t1000\tlibsystem.dylib\n",
    )
    .unwrap();

    let pending = find_pending(&dir.path, None);
    let report = build_report(&pending[0], 1_720_531_200_000);
    let crash: Value = serde_json::from_slice(&report.crash_json).expect("parse crash.json");

    let sigs = crash["signatures"].as_array().expect("signatures array");
    assert_eq!(sigs.len(), 1, "one client-side native dedup signature");
    let sig = sigs[0].as_str().unwrap();
    assert_eq!(sig.len(), 40, "lowercase SHA-1 hex");
    assert!(sig
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

    // Deterministic: the same crash on the next launch yields the same signature.
    let report2 = build_report(&find_pending(&dir.path, None)[0], 999);
    let crash2: Value = serde_json::from_slice(&report2.crash_json).unwrap();
    assert_eq!(crash2["signatures"][0].as_str().unwrap(), sig, "stable");

    // A different crash site (different frame offsets) yields a different sig.
    std::fs::write(
        gen_dir.join("crash_info.bgsfile"),
        "signal=11\ncode=1\naddress=0x0\ntime=0\nframe=0x1900\n",
    )
    .unwrap();
    let other: Value =
        serde_json::from_slice(&build_report(&find_pending(&dir.path, None)[0], 1).crash_json)
            .unwrap();
    assert_ne!(
        other["signatures"][0].as_str().unwrap(),
        sig,
        "distinct site"
    );
}

/// Persist a panic snapshot the way the observer's hook does, with one hidden
/// SDK frame ahead of the application frame.
fn seed_panic_info(gen_dir: &Path, reason: &str) {
    use bugsee_core::model::crash::{Frame, FrameData};
    use bugsee_core::panic_info::{PanicInfo, PANIC_INFO_NAME};

    let frame = |trace: &str, hidden: bool| Frame {
        trace: trace.into(),
        hidden,
        data: FrameData {
            source: Some("src/main.rs".into()),
            member_class: None,
            member: None,
            line: 25,
        },
    };
    let info = PanicInfo {
        reason: reason.to_string(),
        file: Some("src/main.rs".into()),
        line: 25,
        column: 13,
        timestamp: 1_720_531_200_000,
        frames: vec![
            frame("bugsee_panic::capture_frames", true),
            frame("app::checkout::pay", false),
        ],
    };
    info.write_to(&gen_dir.join(PANIC_INFO_NAME)).unwrap();
}

#[test]
fn every_crash_json_variant_identifies_its_source_sdk() {
    // `source_sdk` makes crash.json self-describing. This matters because the
    // two documents do NOT always travel together. Every variant must carry it:
    // a single one that doesn't is a document that cannot say where it came from.
    /// Seeds one generation's on-disk state to produce a given crash variant.
    type SeedFn = Box<dyn Fn(&Path)>;

    let variants: Vec<(&str, SeedFn)> = vec![
        (
            "native",
            Box::new(|gen_dir: &Path| {
                std::fs::write(
                    gen_dir.join("crash_info.bgsfile"),
                    "signal=11\ncode=1\naddress=0x0\ntime=0\n",
                )
                .unwrap();
            }),
        ),
        (
            "correlated aborting panic",
            Box::new(|gen_dir: &Path| {
                std::fs::write(
                    gen_dir.join("crash_info.bgsfile"),
                    "signal=6\ncode=0\naddress=0x0\ntime=1720531200000\n",
                )
                .unwrap();
                seed_panic_info(gen_dir, "aborted");
            }),
        ),
        (
            "fatal unwinding panic",
            Box::new(|gen_dir: &Path| seed_panic_info(gen_dir, "unwound")),
        ),
        ("abnormal exit", Box::new(|_gen_dir: &Path| {})),
    ];

    for (label, seed) in variants {
        let dir = TempDir::new();
        seed_alive_marker(&dir.path, 1);
        let gen_dir = common::crash_dir(&dir.path, 1);
        std::fs::create_dir_all(&gen_dir).unwrap();
        seed(&gen_dir);

        let report = build_report(&find_pending(&dir.path, None)[0], 1_720_531_200_000);
        let crash: Value = serde_json::from_slice(&report.crash_json).unwrap();
        assert_source_provenance(&crash, label);
    }

    // The live (non-recovery) paths too.
    for (label, built) in [
        (
            "handled error",
            bugsee_core::errors::build_handled_error("E", "boom", &[], vec![], 1),
        ),
        (
            "caught panic",
            bugsee_core::errors::build_panic("boom", vec![], true, 1),
        ),
        (
            "uncaught panic",
            bugsee_core::errors::build_panic("boom", vec![], false, 1),
        ),
        (
            "message",
            bugsee_core::errors::build_message("looked off", vec![], 1),
        ),
    ] {
        let crash: Value = serde_json::from_slice(&built.crash_json).unwrap();
        assert_source_provenance(&crash, label);
    }
}

/// The three self-describing provenance fields every `crash.json` must carry.
fn assert_source_provenance(crash: &Value, label: &str) {
    assert_eq!(
        crash["source_sdk"], "rust",
        "{label} must identify its source SDK"
    );

    let platform = crash["source_platform"].as_str().unwrap_or_default();
    assert!(
        ["linux", "windows", "macos", "android", "ios"].contains(&platform),
        "{label} must identify its source platform, got {platform:?}"
    );
    // Same source of truth as the environment, so the two cannot disagree.
    assert_eq!(
        platform,
        bugsee_core::model::environment::source_platform(),
        "{label} source_platform must match environment.platform.type"
    );

    let arch = crash["source_arch"].as_str().unwrap_or_default();
    assert!(!arch.is_empty(), "{label} must identify its source arch");
    assert_eq!(
        arch,
        bugsee_core::model::environment::source_arch(),
        "{label} source_arch must match environment.hardware.arch"
    );
    // The symbol pipeline (via `symbolic`) spells 64-bit ARM `arm64`; reporting
    // Rust's `aarch64` would mean a crash never string-matched its own symbols.
    assert_ne!(
        arch, "aarch64",
        "{label} must use the symbol-pipeline spelling"
    );
}

#[test]
fn lone_panic_snapshot_is_recovered_as_a_fatal_panic() {
    // An uncaught UNWINDING panic (the Rust default): the hook persisted a
    // snapshot, nothing caught it (a contained panic's snapshot is deleted by
    // `report_caught`), and the liveness marker survived because Recorder::drop
    // saw `thread::panicking()`. That must surface as the panic itself, NOT as a
    // generic abnormal exit — previously this case went entirely unreported.
    let dir = TempDir::new();
    seed_alive_marker(&dir.path, 1);
    let gen_dir = common::crash_dir(&dir.path, 1);
    std::fs::create_dir_all(&gen_dir).unwrap();
    seed_panic_info(&gen_dir, "checkout exploded");

    let report = build_report(&find_pending(&dir.path, None)[0], 1_720_531_200_000);
    let crash: Value = serde_json::from_slice(&report.crash_json).expect("parse crash.json");

    assert_eq!(
        crash["exception_type"],
        json!("exception"),
        "managed variant"
    );
    assert_eq!(crash["handled"], json!(false), "a fatal panic is unhandled");
    assert_eq!(crash["ndkCrash"], json!(false));
    assert_eq!(crash["exception"]["name"], json!("panic"));
    assert!(
        crash["exception"]["reason"]
            .as_str()
            .unwrap()
            .contains("checkout exploded"),
        "the panic message is preserved: {:?}",
        crash["exception"]["reason"]
    );
    assert_ne!(
        crash["exception"]["name"], "AppExit",
        "must not degrade to the generic abnormal-exit report"
    );
    assert_eq!(
        crash["signatures"].as_array().map(|s| s.len()),
        Some(1),
        "carries a client dedup signature"
    );
}

#[test]
fn no_panic_snapshot_still_reports_an_abnormal_exit() {
    // Regression guard for the other half of the branch: a session that died
    // with neither a native signal nor a panic snapshot (OOM kill, SIGKILL) is
    // still the generic abnormal-exit report.
    let dir = TempDir::new();
    seed_alive_marker(&dir.path, 1);

    let report = build_report(&find_pending(&dir.path, None)[0], 1);
    let crash: Value = serde_json::from_slice(&report.crash_json).unwrap();
    assert_eq!(crash["exception"]["name"], json!("AppExit"));
}

#[test]
fn native_crash_json_carries_modules_with_code_id_and_relative_frames() {
    // The symbolication contract: symbols are matched on a module's
    // code id (Mach-O LC_UUID / GNU build-id), and `reladdr` is resolved within it.
    // Without these fields a native crash can never be symbolicated, no matter
    // what symbols the user uploads.
    let dir = TempDir::new();
    seed_alive_marker(&dir.path, 1);
    let gen_dir = common::crash_dir(&dir.path, 1);
    std::fs::create_dir_all(&gen_dir).unwrap();
    std::fs::write(
        gen_dir.join("crash_info.bgsfile"),
        "signal=11\ncode=1\naddress=0x0\ntime=0\nframe=0x1100\nframe=0x2200\n",
    )
    .unwrap();
    // base <TAB> size <TAB> code_id <TAB> name
    std::fs::write(
        gen_dir.join("crash_modules.bgsfile"),
        "1000\t1000\tabcdef0123456789abcdef0123456789\tMyApp\n\
         2000\t1000\t\tlibnoid.so\n",
    )
    .unwrap();

    let report = build_report(&find_pending(&dir.path, None)[0], 1);
    let crash: Value = serde_json::from_slice(&report.crash_json).unwrap();

    let modules = crash["modules"].as_array().expect("modules array");
    assert_eq!(modules.len(), 2);
    assert_eq!(modules[0]["filename"], "MyApp");
    assert_eq!(modules[0]["base_addr"], "0x1000");
    assert_eq!(modules[0]["end_addr"], "0x2000");
    assert_eq!(
        modules[0]["code_id"], "abcdef0123456789abcdef0123456789",
        "the code id used to match symbols must reach the wire"
    );
    // A module with no build-id is still reported (address context) but carries
    // no code_id — it simply cannot resolve.
    assert!(
        modules[1].get("code_id").is_none(),
        "an empty code id must be omitted, not sent as \"\": {:?}",
        modules[1]
    );

    let frames = crash["frames"].as_array().expect("frames array");
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0]["addr"], "0x1100");
    assert_eq!(frames[0]["module"], "MyApp");
    assert_eq!(frames[0]["reladdr"], 0x100, "module-relative offset");
    assert_eq!(frames[1]["module"], "libnoid.so");
    assert_eq!(frames[1]["reladdr"], 0x200);
}

#[test]
fn legacy_module_map_formats_still_recover() {
    // The older module-map shapes must still produce a report (no code_id, and
    // for the 2-field form no bounds).
    for map in [
        "1000\t1000\tMyApp\n", // base, size, name
        "1000\tMyApp\n",       // base, name
    ] {
        let dir = TempDir::new();
        seed_alive_marker(&dir.path, 1);
        let gen_dir = common::crash_dir(&dir.path, 1);
        std::fs::create_dir_all(&gen_dir).unwrap();
        std::fs::write(
            gen_dir.join("crash_info.bgsfile"),
            "signal=11\ncode=1\naddress=0x0\ntime=0\nframe=0x1100\n",
        )
        .unwrap();
        std::fs::write(gen_dir.join("crash_modules.bgsfile"), map).unwrap();

        let report = build_report(&find_pending(&dir.path, None)[0], 1);
        let crash: Value = serde_json::from_slice(&report.crash_json).unwrap();
        let modules = crash["modules"].as_array().expect("modules array");
        assert_eq!(modules[0]["filename"], "MyApp", "map: {map:?}");
        assert!(modules[0].get("code_id").is_none(), "map: {map:?}");
        // Still signs, so the crash-loop blacklist keeps working.
        assert!(crash["signatures"]
            .as_array()
            .is_some_and(|s| !s.is_empty()));
    }
}

#[test]
fn native_signature_skips_pc_outside_every_module_range() {
    // A PC that falls outside every module's [base, base+size) range (e.g. a
    // frame from a module that did not fit the handler's table) must be
    // SKIPPED, not misattributed to the nearest-below module with a bogus,
    // ASLR-unstable offset (F25).
    let module_map = "1000\t1000\tMyApp\n"; // MyApp spans [0x1000, 0x2000)

    let sig_for = |frames: &str| -> String {
        let dir = TempDir::new();
        seed_alive_marker(&dir.path, 1);
        let gen_dir = common::crash_dir(&dir.path, 1);
        std::fs::create_dir_all(&gen_dir).unwrap();
        std::fs::write(
            gen_dir.join("crash_info.bgsfile"),
            format!("signal=11\ncode=1\naddress=0x0\ntime=0\n{frames}"),
        )
        .unwrap();
        std::fs::write(gen_dir.join("crash_modules.bgsfile"), module_map).unwrap();
        let report = build_report(&find_pending(&dir.path, None)[0], 1);
        let crash: Value = serde_json::from_slice(&report.crash_json).unwrap();
        crash["signatures"][0].as_str().unwrap().to_string()
    };

    // 0x1500 is in range (offset 0x500); 0x9999 is above MyApp's end (0x2000) and
    // resolves to nothing, so it contributes nothing to the signature.
    let with_out_of_range = sig_for("frame=0x1500\nframe=0x9999\n");
    let in_range_only = sig_for("frame=0x1500\n");
    assert_eq!(
        with_out_of_range, in_range_only,
        "an out-of-module PC must be skipped, not fold into the signature"
    );
}

/// An uncaught C++ exception: the type and `what()` text recorded by the handler
/// go in the existing `signal.abort_message` field; no key is added.
#[test]
fn native_crash_json_carries_an_uncaught_cxx_exception_in_abort_message() {
    let report_for = |marker: &str| {
        let dir = TempDir::new();
        seed_alive_marker(&dir.path, 1);
        let gen_dir = common::crash_dir(&dir.path, 1);
        std::fs::create_dir_all(&gen_dir).unwrap();
        std::fs::write(gen_dir.join("crash_info.bgsfile"), marker).unwrap();
        let pending = find_pending(&dir.path, None);
        assert_eq!(pending.len(), 1);
        let report = build_report(&pending[0], 1_720_531_200_000);
        serde_json::from_slice::<Value>(&report.crash_json).expect("parse crash.json")
    };
    let head = "signal=0\ncode=0\naddress=0x0\ntime=1700000000000\n";

    let both = report_for(&format!(
        "{head}cxx_type=.?AVruntime_error@std@@\ncxx_what=disk on fire\n"
    ));
    assert_eq!(
        both["signal"]["abort_message"],
        json!("std::runtime_error: disk on fire")
    );
    assert_eq!(both["signal"]["number"], json!(0));
    let keys: Vec<_> = both["signal"].as_object().unwrap().keys().collect();
    assert_eq!(
        keys,
        [
            "abort_message",
            "addr",
            "cause",
            "code",
            "code_name",
            "name",
            "number"
        ],
        "no key is added to the signal object"
    );

    let type_only = report_for(&format!("{head}cxx_type=.?AVMyError@app@@\n"));
    assert_eq!(type_only["signal"]["abort_message"], json!("app::MyError"));
    let thrown_string = report_for(&format!("{head}cxx_type=.PEBD\ncxx_what=oops\n"));
    assert_eq!(
        thrown_string["signal"]["abort_message"],
        json!("const char *: oops")
    );
    let what_only = report_for(&format!("{head}cxx_what=oops\n"));
    assert_eq!(what_only["signal"]["abort_message"], json!("oops"));
    // Any other crash is as before.
    let plain = report_for(&format!("{head}frame=0x10\n"));
    assert!(plain["signal"]["abort_message"].is_null());
}

/// The marker carries text of the crashed host's making; a byte that is not
/// UTF-8 in it must not cost the signal, the address or the frames.
#[test]
fn a_marker_with_text_that_is_not_utf8_is_still_read() {
    let dir = TempDir::new();
    seed_alive_marker(&dir.path, 1);
    let gen_dir = common::crash_dir(&dir.path, 1);
    std::fs::create_dir_all(&gen_dir).unwrap();
    std::fs::write(
        gen_dir.join("crash_info.bgsfile"),
        b"signal=11\ncode=1\naddress=0x10\ncxx_what=caf\xe9\nframe=0x10\n",
    )
    .unwrap();
    let pending = find_pending(&dir.path, None);
    assert_eq!(pending.len(), 1);
    let report = build_report(&pending[0], 1_720_531_200_000);
    let crash: Value = serde_json::from_slice(&report.crash_json).expect("parse crash.json");
    assert_eq!(crash["signal"]["number"], json!(11));
    assert_eq!(crash["signal"]["addr"], json!("0x10"));
    assert_eq!(crash["frames"][0]["addr"], json!("0x10"));
}

#[test]
fn native_crash_json_without_crash_info_still_emits_signal() {
    // A minidump-only session (no crash-info marker) must not produce an
    // under-specified native payload — the `signal` object is always present,
    // with unknown/nulled fields.
    let dir = TempDir::new();
    seed_alive_marker(&dir.path, 1);
    let gen_dir = common::crash_dir(&dir.path, 1);
    std::fs::create_dir_all(&gen_dir).unwrap();
    std::fs::write(gen_dir.join("minidump.bgsfile"), b"MDMP\x00only").unwrap();

    let pending = find_pending(&dir.path, None);
    assert_eq!(pending.len(), 1);
    let report = build_report(&pending[0], 1_720_531_200_000);
    let crash: Value = serde_json::from_slice(&report.crash_json).expect("parse crash.json");

    assert_eq!(crash["exception_type"], json!("native"));
    assert!(
        crash.get("signal").is_some(),
        "native variant always carries a signal object"
    );
    assert_eq!(crash["signal"]["number"], json!(0));
    assert_eq!(crash["signal"]["name"], json!("UNKNOWN"));
    assert!(crash["signal"]["cause"].is_null());
}

#[test]
fn correlated_panic_crash_json_matches_contract_4_14() {
    use bugsee_core::model::crash::{Frame, FrameData};
    use bugsee_core::panic_info::PanicInfo;

    let dir = TempDir::new();
    seed_alive_marker(&dir.path, 1);
    let gen_dir = common::crash_dir(&dir.path, 1);
    std::fs::create_dir_all(&gen_dir).unwrap();

    // A SIGABRT native marker (with a fresh `time=`) + a panic snapshot whose
    // timestamp is within the correlation window: the two fold into ONE managed
    // crash event carrying the panic frames (not a thin native variant).
    std::fs::write(
        gen_dir.join("crash_info.bgsfile"),
        "signal=6\ncode=0\naddress=0x0\ntime=1000\n",
    )
    .unwrap();
    let info = PanicInfo {
        reason: "index out of bounds".into(),
        file: Some("src/checkout.rs".into()),
        line: 42,
        column: 9,
        timestamp: 1000,
        frames: vec![Frame {
            trace: "app::checkout::settle".into(),
            hidden: false,
            data: FrameData {
                source: Some("src/checkout.rs".into()),
                member_class: Some("app::checkout".into()),
                member: Some("settle".into()),
                line: 42,
            },
        }],
    };
    info.write_to(&gen_dir.join("panic_info.bgsfile")).unwrap();

    let pending = find_pending(&dir.path, None);
    assert_eq!(pending.len(), 1);
    let report = build_report(&pending[0], 1_720_531_200_000);
    let crash: Value = serde_json::from_slice(&report.crash_json).expect("parse crash.json");

    // Managed variant: exception object, no top-level `signal`, `domain` null
    // (the SCREAMING inventory reserves domain for AppHang::*/AppExit::*/null),
    // and no off-contract `mechanism` key.
    assert_eq!(crash["handled"], json!(false));
    assert_eq!(crash["ndkCrash"], json!(false));
    assert_eq!(crash["exception_type"], json!("exception"));
    assert!(crash.get("signal").is_none(), "no signal object on managed");
    assert!(
        crash.get("mechanism").is_none(),
        "no off-contract mechanism"
    );
    assert_eq!(crash["exception"]["name"], json!("panic"));
    assert!(
        crash["exception"]["domain"].is_null(),
        "domain null (Signal::* is off the contract inventory)"
    );
    let reason = crash["exception"]["reason"].as_str().unwrap();
    assert!(
        reason.contains("index out of bounds") && reason.contains("checkout.rs:42:9"),
        "reason carries message + panic location: {reason}"
    );
    assert_eq!(
        crash["exception"]["frames"][0]["trace"],
        json!("app::checkout::settle")
    );
    assert_eq!(
        crash["signatures"].as_array().expect("signatures").len(),
        1,
        "one dedup signature"
    );
}

#[test]
fn abnormal_exit_crash_json_matches_contract_4_14() {
    let dir = TempDir::new();
    // Only the liveness marker survived — no native marker, minidump, or panic
    // snapshot — so this is an abnormal termination.
    seed_alive_marker(&dir.path, 1);

    let pending = find_pending(&dir.path, None);
    assert_eq!(pending.len(), 1);
    let report = build_report(&pending[0], 1_720_531_200_000);
    let crash: Value = serde_json::from_slice(&report.crash_json).expect("parse crash.json");

    assert_eq!(crash["ndkCrash"], json!(false));
    assert_eq!(crash["handled"], json!(true));
    assert_eq!(crash["exception_type"], json!("exception"));
    assert_eq!(crash["exception"]["name"], json!("AppExit"));
    assert_eq!(crash["exception"]["domain"], json!("AppExit::Unknown"));
    assert_eq!(
        crash["exception"]["reason"],
        json!("Application terminated abnormally")
    );
    assert_eq!(crash["exception"]["frames"], json!([]));
    assert!(
        crash.get("signal").is_none(),
        "managed variant emits no top-level signal object"
    );
    assert_eq!(
        crash["signatures"]
            .as_array()
            .expect("signatures array")
            .len(),
        1,
        "abnormal-exit carries a single dedup signature"
    );
    assert!(
        report.extra_files.is_empty(),
        "no native artifacts for an abnormal exit"
    );
}
