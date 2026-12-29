//
//  std_helper_frames.rs
//  bugsee-panic
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The panic observer's report of a panic raised inside the standard library
//! (`unwrap`, `expect`, an index out of range) leads with the application's own
//! line, not the library's helper. This file is the application here: the
//! observer hides the SDK's own crates by name, so the code under test has to
//! live outside them.

use std::sync::{Arc, Mutex};

use bugsee_panic::{guard, install, PanicReport, PanicReporter};

#[derive(Default)]
struct Collector {
    /// Per report: reason and the first frame that is not hidden.
    first_visible: Mutex<Vec<(String, String)>>,
}

impl PanicReporter for Collector {
    fn report_panic(&self, report: PanicReport) {
        let first = report.frames.iter().find(|f| !f.hidden);
        self.first_visible.lock().unwrap().push((
            report.reason,
            first
                .and_then(|f| f.data.member.clone())
                .unwrap_or_default(),
        ));
    }
}

#[inline(never)]
fn unwrap_a_none() -> u32 {
    let none: Option<u32> = std::hint::black_box(None);
    none.expect("marker-expect")
}

#[inline(never)]
fn index_out_of_range() -> i32 {
    let v: Vec<i32> = std::hint::black_box(vec![1, 2, 3]);
    v[std::hint::black_box(10)]
}

#[test]
fn the_first_visible_frame_is_the_applications_line() {
    let collector = Arc::new(Collector::default());
    install(collector.clone());
    assert!(guard(unwrap_a_none).is_err());
    assert!(guard(index_out_of_range).is_err());

    let seen = collector.first_visible.lock().unwrap().clone();
    for (reason, function) in [
        ("marker-expect", "unwrap_a_none"),
        ("index out of bounds", "index_out_of_range"),
    ] {
        let (_, first) = seen
            .iter()
            .find(|(r, _)| r.contains(reason))
            .unwrap_or_else(|| panic!("no report for {reason:?}: {seen:?}"));
        assert!(
            first.contains("std_helper_frames") && first.contains(function),
            "first visible frame for {reason:?} is {first:?}"
        );
    }
}
