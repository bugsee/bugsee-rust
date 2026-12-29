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

// The four functions below are exported under the names the compiler would give
// them (the legacy scheme, which demangles to `line_tables_app::<name>`), so that
// they have a public symbol. In a build with no debuginfo on Windows the symbol
// table holds public symbols only, and an ordinary function, internal to the
// executable, is named after whichever public symbol precedes it
// (`std::rt::lang_start`, `main`).
#[unsafe(export_name = "_ZN15line_tables_app14checkout_total17h0000000000000001E")]
#[inline(never)]
pub fn checkout_total(v: &[u32]) -> u32 {
    v[std::hint::black_box(9)]
}

#[unsafe(export_name = "_ZN15line_tables_app12parse_amount17h0000000000000002E")]
#[inline(never)]
pub fn parse_amount(s: &str) -> u32 {
    s.parse::<u32>().unwrap()
}

/// An application function that happens to share its name with the capture
/// library's own frame.
#[unsafe(export_name = "_ZN15line_tables_app5trace17h0000000000000003E")]
#[inline(never)]
pub fn trace(n: u32) -> u32 {
    if std::hint::black_box(n) > 0 {
        panic!("trace-fn panic");
    }
    0
}

/// A panic that does not come through `panic!`: its stack has no
/// `rust_begin_unwind`, as on Windows for every panic.
#[unsafe(export_name = "_ZN15line_tables_app12reject_order17h0000000000000004E")]
#[inline(never)]
pub fn reject_order(n: u32) {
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
