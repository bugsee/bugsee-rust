//! Panics four ways under the panic observer and prints the first frame of each
//! report that is not hidden.

use std::sync::Arc;

use bugsee_panic::{guard, install, PanicReport, PanicReporter};

struct Print;

impl PanicReporter for Print {
    fn report_panic(&self, report: PanicReport) {
        let reason = report.reason.lines().next().unwrap_or("");
        // Every frame, so a failing test shows the real stack.
        for (i, f) in report.frames.iter().enumerate() {
            println!(
                "FRAME {reason} | {i} | hidden={} | {} | {}:{}",
                f.hidden,
                f.data.member.as_deref().unwrap_or("<none>"),
                f.data.source.as_deref().unwrap_or("<none>"),
                f.data.line
            );
        }
        let first = report.frames.iter().find(|f| !f.hidden);
        println!(
            "FIRST-VISIBLE {} => {}",
            report.reason.lines().next().unwrap_or(""),
            first
                .and_then(|f| f.data.member.as_deref())
                .unwrap_or("<none>")
        );
    }
}

#[inline(never)]
fn checkout_total(v: &[u32]) -> u32 {
    v[std::hint::black_box(9)]
}

#[inline(never)]
fn parse_amount(s: &str) -> u32 {
    s.parse::<u32>().unwrap()
}

/// An application function that happens to share its name with the capture
/// library's own frame.
#[inline(never)]
fn trace(n: u32) -> u32 {
    if std::hint::black_box(n) > 0 {
        panic!("trace-fn panic");
    }
    0
}

/// A panic that does not come through `panic!`: its stack has no
/// `rust_begin_unwind`, as on Windows for every panic.
#[inline(never)]
fn reject_order(n: u32) {
    if std::hint::black_box(n) > 0 {
        std::panic::panic_any(format!("order-rejected {n}"));
    }
}

fn main() {
    install(Arc::new(Print));
    let _ = guard(|| checkout_total(&[1, 2, 3]));
    let _ = guard(|| parse_amount("x"));
    let _ = guard(|| trace(1));
    let _ = guard(|| reject_order(1));
}
