//! Reports handled errors through every entry point that captures a stack and
//! prints the frames of each report.

use std::io::{Cursor, Read};
use std::sync::Arc;
use std::time::Duration;

use bugsee::core::MockTransport;
use bugsee::{Bugsee, LaunchOptions, LogLevel, ResultExt};
use tracing_subscriber::layer::SubscriberExt;

#[derive(Debug)]
struct Failed(&'static str);

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Failed {}

#[inline(never)]
fn checkout_error() {
    Bugsee::capture_error(&Failed("case-error"));
    std::hint::black_box(());
}

#[inline(never)]
fn note_problem() {
    Bugsee::capture_message(LogLevel::Error, "case-message");
    std::hint::black_box(());
}

#[inline(never)]
fn load_config() {
    let _ = Err::<(), _>(Failed("case-result")).capture();
    std::hint::black_box(());
}

/// An application function that happens to share its name with the capture
/// library's own frame.
#[inline(never)]
fn trace() {
    Bugsee::capture_message(LogLevel::Error, "case-trace");
    std::hint::black_box(());
}

#[inline(never)]
fn report_all(errors: &[Failed]) {
    errors.iter().for_each(Bugsee::capture_error);
    std::hint::black_box(());
}

#[inline(never)]
fn guarded_work() {
    Bugsee::capture_message(LogLevel::Error, "case-guard");
    std::hint::black_box(());
}

/// The capture function passed as a callback, called by the application.
#[inline(never)]
fn call_back(report: &dyn Fn(&Failed), error: &Failed) {
    report(error);
    std::hint::black_box(());
}

#[inline(never)]
fn call_boxed(report: Box<dyn Fn(&Failed)>, error: &Failed) {
    report(error);
    std::hint::black_box(());
}

#[inline(never)]
fn log_problem() {
    log::error!("case-log");
    std::hint::black_box(());
}

#[inline(never)]
fn tracing_problem() {
    tracing::error!("case-tracing");
    std::hint::black_box(());
}

#[inline(never)]
fn from_c() {
    // SAFETY: both are NUL-terminated.
    unsafe { bugsee_ffi::bugsee_capture_exception(c"Host".as_ptr(), c"case-capi".as_ptr()) };
    std::hint::black_box(());
}

fn main() {
    let dir = std::path::PathBuf::from(std::env::args_os().nth(1).expect("data dir"));
    let mock = Arc::new(MockTransport::default());
    let guard = Bugsee::launch_with(
        LaunchOptions::new("T")
            .data_dir(&dir)
            .disable_rate_limiting()
            .with_transport(mock.clone()),
    )
    .expect("launch");
    bugsee_log::init_with(bugsee_log::BugseeLogger::new().capture_errors(true)).expect("logger");
    let subscriber = tracing_subscriber::registry()
        .with(bugsee_tracing::BugseeLayer::new().capture_errors(true));

    checkout_error();
    note_problem();
    load_config();
    trace();
    report_all(&[Failed("case-for-each")]);
    bugsee::guard(guarded_work).expect("no panic");
    call_back(&Bugsee::capture_error, &Failed("case-callback"));
    call_boxed(
        std::hint::black_box(Box::new(Bugsee::capture_error)),
        &Failed("case-boxed"),
    );
    log_problem();
    tracing::subscriber::with_default(subscriber, tracing_problem);
    from_c();

    assert!(Bugsee::flush(Duration::from_secs(30)), "flush");
    for bundle in mock.uploaded_bundles.lock().unwrap().iter() {
        let mut zip = zip::ZipArchive::new(Cursor::new(bundle.clone())).expect("zip");
        let mut bytes = Vec::new();
        let Ok(mut file) = zip.by_name("crash.json") else {
            continue;
        };
        file.read_to_end(&mut bytes).expect("read");
        let crash: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        // From the reason alone: the frames hold this checkout's paths.
        let case = crash["exception"]["reason"]
            .as_str()
            .and_then(|r| {
                r.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                    .find(|w| w.starts_with("case-"))
            })
            .expect("a case name")
            .to_string();
        for f in crash["exception"]["frames"].as_array().expect("frames") {
            println!(
                "FRAME {case} | {} | {} | {}",
                if f["hidden"] == true {
                    "hidden"
                } else {
                    "visible"
                },
                f["data"]["member"].as_str().unwrap_or("<none>"),
                f["data"]["source"].as_str().unwrap_or("<none>"),
            );
        }
    }
    drop(guard);
}
