//
//  handoff.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Hostile handoff documents against the public readers, on a thread with a
//! small stack.

use std::time::{Duration, Instant};

use bugsee_core::handoff::{read_fatal, ReadContext, ReadStatus, MAX_EXCEPTION_DEPTH};
use bugsee_evidence::fatal;

/// Hostile documents of the largest size are read in bounded time, with no
/// recursion that depends on the input.
#[test]
fn hostile_documents_are_bounded() {
    let size = fatal::MAX_DOCUMENT;
    let repeat = move |head: &str, unit: &str, tail: &str| {
        let n = (size - head.len() - tail.len()) / unit.len();
        format!("{head}{}{tail}", unit.repeat(n))
    };
    let deep_arrays = {
        let n = (size - 40) / 2;
        format!(
            r#"{{"x":{}{},"exception":{{"name":"E"}}}}"#,
            "[".repeat(n),
            "]".repeat(n)
        )
    };
    let deep_causes = {
        let n = (size - 40) / 11;
        format!(
            r#"{{"exception":{}{{}}{}}}"#,
            r#"{"cause":"#.repeat(n),
            "}".repeat(n)
        )
    };
    // On a small stack: recursion over the input would end the process.
    std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(move || {
            let documents = [
                deep_arrays,
                deep_causes,
                "[".repeat(size),
                "{\"a\":".repeat(size / 5),
                repeat(r#"{"exception":{"reason":""#, r"\udcff", r#""}}"#),
                repeat(r#"{""#, "k", r#"":1}"#),
                repeat(r#"{"exception":{"frames":[{}"#, ",{}", "]}}"),
                repeat(r#"{"exception":{"aggregate":[{}"#, ",{}", "]}}"),
                repeat(r#"{"threads":[{}"#, r#",{"frames":[{"kind":"k"}]}"#, "]}"),
                repeat(r#"{"report":{"attributes":{"a":1"#, r#","a":1"#, "}}}"),
                repeat(r#"{"exception":{}"#, r#","exception":{"cause":{}}"#, "}"),
                repeat(r#"{"os_thread_id":1,"threads":[{}"#, r#",{"id":2}"#, "]}"),
                {
                    // A deep chain whose every level holds most of the document.
                    let pad = "0,".repeat(size / 2 - 200);
                    format!(
                        r#"{{"exception":{}{{"x":[{pad}0]}}{}}}"#,
                        r#"{"cause":"#.repeat(9),
                        "}".repeat(9)
                    )
                },
            ];
            for document in &documents {
                assert!(document.len() <= size + 40);
                let started = Instant::now();
                let _ = read_fatal(document.as_bytes(), ReadContext::default());
                // Generous: an unoptimised build on a busy machine.
                assert!(started.elapsed() < Duration::from_secs(30));
            }
            let mut causes = read_fatal(documents[1].as_bytes(), ReadContext::default());
            assert_eq!(causes.status, ReadStatus::Degraded);
            let mut levels = 1;
            while let Some(cause) = causes.handoff.exception.cause.take() {
                causes.handoff.exception = *cause;
                levels += 1;
            }
            assert_eq!(levels, MAX_EXCEPTION_DEPTH);
            assert_eq!(
                read_fatal(documents[0].as_bytes(), ReadContext::default()).status,
                ReadStatus::Ok
            );
        })
        .unwrap()
        .join()
        .unwrap();
}
