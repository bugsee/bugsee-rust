//
//  actions.rs
//  bugsee-desktop-sample
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The SDK actions window: one tab per area of the SDK's API. Every button writes
//! what it did to the console, and the SDK's own callbacks show up there too.

use std::time::Duration;

use bugsee::{Attachment, Bugsee, LogLevel, Severity};
use gpui::{colors::Colors, div, prelude::*, Context, Div, Stateful, Window};

use crate::crash::{CrashKind, PanicKind};
use crate::values::{parse_list, parse_params, parse_value};
use crate::{console, net, ui};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Reports,
    Errors,
    Logs,
    Identity,
    Attachments,
    Network,
    Performance,
    Crashes,
}

impl Tab {
    const ALL: [(Tab, &'static str); 8] = [
        (Tab::Reports, "Reports"),
        (Tab::Errors, "Errors"),
        (Tab::Logs, "Logs & events"),
        (Tab::Identity, "Identity"),
        (Tab::Attachments, "Attachments"),
        (Tab::Network, "Network"),
        (Tab::Performance, "Performance"),
        (Tab::Crashes, "Crashes"),
    ];
}

/// Read a regular file of at most [`MAX_ATTACHMENT_BYTES`]. It runs on the UI
/// thread, so anything that could block or grow without bound (a FIFO, a device
/// such as `/dev/zero`, a file growing while it is read) is refused.
fn read_attachment(path: &str) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let describe = |e: std::io::Error| format!("could not read {path}: {e}");
    let meta = std::fs::metadata(path).map_err(describe)?;
    if !meta.is_file() {
        return Err(format!("{path} is not a regular file"));
    }
    if meta.len() > MAX_ATTACHMENT_BYTES {
        return Err(format!(
            "{path} is {} bytes; the sample attaches files up to {MAX_ATTACHMENT_BYTES} bytes",
            meta.len()
        ));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(describe)?
        .take(MAX_ATTACHMENT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(describe)?;
    if bytes.len() as u64 > MAX_ATTACHMENT_BYTES {
        return Err(format!(
            "{path} grew past {MAX_ATTACHMENT_BYTES} bytes while reading"
        ));
    }
    Ok(bytes)
}

/// The largest file the Attachments tab will queue.
const MAX_ATTACHMENT_BYTES: u64 = 5 << 20;

const LOG_LEVELS: [(&str, LogLevel); 5] = [
    ("error", LogLevel::Error),
    ("warning", LogLevel::Warning),
    ("info", LogLevel::Info),
    ("debug", LogLevel::Debug),
    ("verbose", LogLevel::Verbose),
];

const SEVERITIES: [(&str, Severity); 5] = [
    ("very low", Severity::VeryLow),
    ("medium", Severity::Medium),
    ("high", Severity::High),
    ("critical", Severity::Critical),
    ("blocker", Severity::Blocker),
];

/// A handled error with a source chain, to show that `capture_error` walks it.
#[derive(Debug)]
struct SampleError {
    message: String,
    source: std::io::Error,
}

impl std::fmt::Display for SampleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SampleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

pub struct Actions {
    tab: Tab,
    // Reports
    summary: ui::Input,
    description: ui::Input,
    labels: ui::Input,
    attributes: ui::Input,
    severity: usize,
    // Errors
    error_text: ui::Input,
    message_text: ui::Input,
    message_level: usize,
    // Logs & events
    log_text: ui::Input,
    log_level: usize,
    event_name: ui::Input,
    event_params: ui::Input,
    trace_name: ui::Input,
    trace_value: ui::Input,
    crumb_text: ui::Input,
    // Identity
    email: ui::Input,
    attr_key: ui::Input,
    attr_value: ui::Input,
    // Attachments
    att_name: ui::Input,
    att_mime: ui::Input,
    att_text: ui::Input,
    att_path: ui::Input,
    pending: Vec<Attachment>,
    // Network
    url: ui::Input,
    // Performance
    txn_name: ui::Input,
    // Crashes
    armed: bool,
    on_worker: bool,
}

impl Actions {
    pub fn new(_window: &mut Window, cx: &mut Context<Self>) -> Self {
        Actions {
            tab: Tab::Reports,
            summary: ui::new_input(cx, "Something looks wrong"),
            description: ui::new_input(cx, "Steps to reproduce..."),
            labels: ui::new_input(cx, "sample, manual"),
            attributes: ui::new_input(cx, "screen=actions\nattempt=1"),
            severity: 2,
            error_text: ui::new_input(cx, "could not load the settings file"),
            message_text: ui::new_input(cx, "something unexpected happened"),
            message_level: 1,
            log_text: ui::new_input(cx, "hello from the desktop sample"),
            log_level: 2,
            event_name: ui::new_input(cx, "button_clicked"),
            event_params: ui::new_input(cx, "screen=actions\ncount=3"),
            trace_name: ui::new_input(cx, "queue_depth"),
            trace_value: ui::new_input(cx, "42"),
            crumb_text: ui::new_input(cx, "opened the settings dialog"),
            email: ui::new_input(cx, "tester@example.com"),
            attr_key: ui::new_input(cx, "plan"),
            attr_value: ui::new_input(cx, "premium"),
            att_name: ui::new_input(cx, "notes.txt"),
            att_mime: ui::new_input(cx, "text/plain"),
            att_text: ui::new_input(cx, "Attachment contents."),
            att_path: ui::new_input(cx, ""),
            pending: Vec::new(),
            url: ui::new_input(cx, "https://example.com/"),
            txn_name: ui::new_input(cx, "load_dashboard"),
            armed: false,
            on_worker: false,
        }
    }

    // ---- small builders -------------------------------------------------

    fn act(
        &self,
        colors: &Colors,
        id: &'static str,
        label: &'static str,
        cx: &mut Context<Self>,
        f: impl Fn(&mut Self, &mut Context<Self>) + 'static,
    ) -> Stateful<Div> {
        ui::button(colors, id, label).on_click(cx.listener(move |this, _, _, cx| {
            f(this, cx);
            cx.notify();
        }))
    }

    fn choice(
        &self,
        colors: &Colors,
        prefix: &'static str,
        labels: Vec<&'static str>,
        selected: usize,
        cx: &mut Context<Self>,
        set: fn(&mut Self, usize),
    ) -> Div {
        ui::row().children(labels.into_iter().enumerate().map(|(ix, label)| {
            ui::chip(colors, (prefix, ix), label, ix == selected).on_click(cx.listener(
                move |this, _, _, cx| {
                    set(this, ix);
                    cx.notify();
                },
            ))
        }))
    }

    fn text(&self, input: &ui::Input, cx: &gpui::App) -> String {
        ui::value(input, cx)
    }

    // ---- actions --------------------------------------------------------

    fn upload_quick(&mut self, _cx: &mut Context<Self>) {
        Bugsee::upload();
        console::action("Bugsee::upload()");
    }

    fn build_report(&self, cx: &gpui::App) -> bugsee::Report {
        let mut report = Bugsee::create_report();
        report
            .set_summary(self.text(&self.summary, cx))
            .set_description(self.text(&self.description, cx))
            .set_labels(parse_list(&self.text(&self.labels, cx)))
            .set_severity(SEVERITIES[self.severity].1);
        for (key, value) in parse_params(&self.text(&self.attributes, cx)) {
            report.set_attribute(key, value);
        }
        report
    }

    fn upload_composed(&mut self, cx: &mut Context<Self>) {
        let report = self.build_report(cx);
        report.upload();
        console::action("create_report() ... upload()");
    }

    fn discard_composed(&mut self, cx: &mut Context<Self>) {
        let report = self.build_report(cx);
        report.discard();
        console::action("create_report() ... discard()");
    }

    fn upload_deferred(&mut self, cx: &mut Context<Self>) {
        let report = self.build_report(cx);
        console::action("report snapshot taken now; uploading in 3 s");
        let _ = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(3));
            report.upload();
            console::action("deferred report uploaded");
        });
    }

    fn handled_error(&mut self, cx: &mut Context<Self>) {
        let err = SampleError {
            message: self.text(&self.error_text, cx),
            source: std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "settings.json: no such file",
            ),
        };
        Bugsee::capture_error(&err);
        console::action(format!("capture_error({err}) with a source chain"));
    }

    fn result_capture(&mut self, _cx: &mut Context<Self>) {
        use bugsee::ResultExt as _;
        let parsed: Result<u32, _> = "not a number".parse::<u32>().capture();
        console::action(format!("Result::capture() on a failed parse: {parsed:?}"));
    }

    fn message(&mut self, cx: &mut Context<Self>) {
        let (name, level) = LOG_LEVELS[self.message_level];
        Bugsee::capture_message(level, self.text(&self.message_text, cx));
        console::action(format!("capture_message({name})"));
    }

    fn log(&mut self, cx: &mut Context<Self>) {
        let (name, level) = LOG_LEVELS[self.log_level];
        let text = self.text(&self.log_text, cx);
        Bugsee::log(level, text);
        console::action(format!("Bugsee::log({name})"));
    }

    /// Through the `log` and `tracing` adapters rather than the SDK directly.
    ///
    /// The adapters are installed at `info` (see `sdk::install_logging`): below that
    /// they would also forward every debug line of the UI toolkit and the HTTP stack
    /// into the SDK. So `debug` and `verbose` are sent here as `info`.
    fn log_via_adapters(&mut self, cx: &mut Context<Self>) {
        let text = self.text(&self.log_text, cx);
        let level = match LOG_LEVELS[self.log_level].1 {
            LogLevel::Debug | LogLevel::Verbose => LogLevel::Info,
            other => other,
        };
        match level {
            LogLevel::Error => {
                log::error!("{text}");
                tracing::error!("{text}");
            }
            LogLevel::Warning => {
                log::warn!("{text}");
                tracing::warn!("{text}");
            }
            _ => {
                log::info!("{text}");
                tracing::info!("{text}");
            }
        }
        console::action(if level == LogLevel::Error {
            "emitted the line through log:: and tracing:: (an error event also raises an error report)"
        } else {
            "emitted the line through log:: and tracing::"
        });
    }

    fn burst(&mut self, _cx: &mut Context<Self>) {
        for i in 0..200 {
            Bugsee::log(LogLevel::Info, format!("burst line {i}"));
        }
        console::action("200 log lines in a burst");
    }

    fn event(&mut self, cx: &mut Context<Self>) {
        let name = self.text(&self.event_name, cx);
        let params = parse_params(&self.text(&self.event_params, cx));
        console::action(format!("event_with({name}, {} param(s))", params.len()));
        Bugsee::event_with(name, params);
    }

    fn trace(&mut self, cx: &mut Context<Self>) {
        let name = self.text(&self.trace_name, cx);
        let value = parse_value(&self.text(&self.trace_value, cx));
        console::action(format!("trace({name}, {value})"));
        Bugsee::trace(name, value);
    }

    fn breadcrumb(&mut self, cx: &mut Context<Self>) {
        let message = self.text(&self.crumb_text, cx);
        Bugsee::capture_breadcrumb(bugsee::core::model::entry::Breadcrumb {
            timestamp: bugsee::core::util::epoch_ms(),
            crumb_type: Some("user".into()),
            category: Some("ui".into()),
            level: bugsee::BreadcrumbLevel::Info,
            message: Some(message.clone()),
            data: None,
        });
        console::action(format!("breadcrumb: {message}"));
    }

    fn set_email(&mut self, cx: &mut Context<Self>) {
        let email = self.text(&self.email, cx);
        console::action(format!("set_email({email})"));
        Bugsee::set_email(email);
    }

    fn set_attribute(&mut self, cx: &mut Context<Self>) {
        let key = self.text(&self.attr_key, cx);
        let value = parse_value(&self.text(&self.attr_value, cx));
        console::action(format!("set_attribute({key}, {value})"));
        Bugsee::set_attribute(key, value);
    }

    fn clear_attribute(&mut self, cx: &mut Context<Self>) {
        let key = self.text(&self.attr_key, cx);
        console::action(format!("clear_attribute({key})"));
        Bugsee::clear_attribute(&key);
    }

    fn add_attachment(&mut self, cx: &mut Context<Self>) {
        let name = self.text(&self.att_name, cx);
        let mime = self.text(&self.att_mime, cx);
        let path = self.text(&self.att_path, cx);
        let data = if path.trim().is_empty() {
            self.text(&self.att_text, cx).into_bytes()
        } else {
            match read_attachment(path.trim()) {
                Ok(bytes) => bytes,
                Err(e) => {
                    console::error(e);
                    return;
                }
            }
        };
        console::action(format!("queued attachment {name} ({} bytes)", data.len()));
        self.pending.push(Attachment { data, name, mime });
    }

    fn upload_with_attachments(&mut self, _cx: &mut Context<Self>) {
        // Without a launched SDK the upload does nothing: keep the queue for a retry.
        if !Bugsee::is_launched() {
            console::warn("the SDK is not launched; the queued attachments are kept");
            return;
        }
        let mut report = Bugsee::create_report();
        report.set_summary("Report with attachments");
        for a in self.pending.drain(..) {
            report.add_attachment(a.data, a.name, a.mime);
        }
        report.upload();
        console::action("uploaded a report with the queued attachments");
    }

    fn request(&mut self, cx: &mut Context<Self>) {
        net::get(self.text(&self.url, cx));
    }

    fn transaction(&mut self, cx: &mut Context<Self>) {
        let name = self.text(&self.txn_name, cx);
        console::action(format!("transaction {name}: running on a worker thread"));
        let _ = std::thread::spawn(move || {
            let tx = Bugsee::start_transaction(name, "ui.load");
            let mut fetch = tx.start_span("http.fetch");
            fetch.set_description("GET /dashboard");
            std::thread::sleep(Duration::from_millis(180));
            fetch.finish();
            let parse = tx.start_span("json.parse");
            std::thread::sleep(Duration::from_millis(60));
            parse.finish();
            tx.finish();
            console::sdk("transaction finished");
        });
    }

    fn run_crash(&mut self, kind: CrashKind) {
        console::warn(format!("triggering {}: the process will end", kind.label()));
        // Give the line (and the SDK's writer) a moment to land before dying.
        let go = move || {
            std::thread::sleep(Duration::from_millis(150));
            kind.trigger();
            // Only reached when the process survived (a host handler swallowed it,
            // or the fault could not be set up).
            console::error(format!("{} returned: the process survived", kind.label()));
        };
        if self.on_worker {
            let _ = std::thread::Builder::new()
                .name("sample-crash-worker".into())
                .spawn(go);
        } else {
            go();
        }
    }

    fn run_panic(&mut self, kind: PanicKind) {
        console::warn(format!("triggering: {}", kind.label()));
        kind.trigger();
    }

    // ---- tabs -----------------------------------------------------------

    fn reports_tab(&mut self, colors: &Colors, cx: &mut Context<Self>) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                ui::card(colors, "Quick report")
                    .child(ui::hint(
                        colors,
                        "A manual report with the capture window, no details.",
                    ))
                    .child(self.act(colors, "upload", "Bugsee::upload()", cx, Self::upload_quick)),
            )
            .child(
                ui::card(colors, "Composed report")
                    .child(ui::labeled(
                        colors,
                        "Summary",
                        ui::field("summary", &self.summary, "summary", colors),
                    ))
                    .child(ui::labeled(
                        colors,
                        "Description",
                        ui::area(
                            "description",
                            &self.description,
                            "description",
                            64.0,
                            colors,
                        ),
                    ))
                    .child(ui::labeled(
                        colors,
                        "Labels (comma separated)",
                        ui::field("labels", &self.labels, "a, b", colors),
                    ))
                    .child(ui::labeled(
                        colors,
                        "Attributes (key=value per line)",
                        ui::area("attributes", &self.attributes, "key=value", 52.0, colors),
                    ))
                    .child(ui::labeled(
                        colors,
                        "Severity",
                        self.choice(
                            colors,
                            "severity",
                            SEVERITIES.iter().map(|s| s.0).collect(),
                            self.severity,
                            cx,
                            |this, ix| this.severity = ix,
                        ),
                    ))
                    .child(
                        ui::row()
                            .child(self.act(
                                colors,
                                "create-upload",
                                "Create and upload",
                                cx,
                                Self::upload_composed,
                            ))
                            .child(self.act(
                                colors,
                                "create-discard",
                                "Create, then discard",
                                cx,
                                Self::discard_composed,
                            ))
                            .child(self.act(
                                colors,
                                "create-deferred",
                                "Snapshot now, upload in 3 s",
                                cx,
                                Self::upload_deferred,
                            )),
                    ),
            )
    }

    fn errors_tab(&mut self, colors: &Colors, cx: &mut Context<Self>) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                ui::card(colors, "Handled error")
                    .child(ui::labeled(
                        colors,
                        "Error message",
                        ui::field("error-text", &self.error_text, "message", colors),
                    ))
                    .child(
                        ui::row()
                            .child(self.act(
                                colors,
                                "capture-error",
                                "capture_error (with cause)",
                                cx,
                                Self::handled_error,
                            ))
                            .child(self.act(
                                colors,
                                "capture-result",
                                "Result::capture()",
                                cx,
                                Self::result_capture,
                            )),
                    ),
            )
            .child(
                ui::card(colors, "Message")
                    .child(ui::labeled(
                        colors,
                        "Message",
                        ui::field("message-text", &self.message_text, "message", colors),
                    ))
                    .child(self.choice(
                        colors,
                        "message-level",
                        LOG_LEVELS.iter().map(|l| l.0).collect(),
                        self.message_level,
                        cx,
                        |this, ix| this.message_level = ix,
                    ))
                    .child(self.act(
                        colors,
                        "capture-message",
                        "capture_message",
                        cx,
                        Self::message,
                    )),
            )
    }

    fn logs_tab(&mut self, colors: &Colors, cx: &mut Context<Self>) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                ui::card(colors, "Logs")
                    .child(ui::labeled(
                        colors,
                        "Line",
                        ui::field("log-text", &self.log_text, "log line", colors),
                    ))
                    .child(self.choice(
                        colors,
                        "log-level",
                        LOG_LEVELS.iter().map(|l| l.0).collect(),
                        self.log_level,
                        cx,
                        |this, ix| this.log_level = ix,
                    ))
                    .child(
                        ui::row()
                            .child(self.act(colors, "log", "Bugsee::log", cx, Self::log))
                            .child(self.act(
                                colors,
                                "log-adapters",
                                "log:: and tracing::",
                                cx,
                                Self::log_via_adapters,
                            ))
                            .child(self.act(colors, "burst", "Burst of 200", cx, Self::burst)),
                    ),
            )
            .child(
                ui::card(colors, "Events, traces and breadcrumbs")
                    .child(ui::labeled(
                        colors,
                        "Event name",
                        ui::field("event-name", &self.event_name, "event", colors),
                    ))
                    .child(ui::labeled(
                        colors,
                        "Event parameters (key=value per line)",
                        ui::area(
                            "event-params",
                            &self.event_params,
                            "key=value",
                            52.0,
                            colors,
                        ),
                    ))
                    .child(self.act(colors, "event", "Send event", cx, Self::event))
                    .child(
                        ui::row()
                            .child(div().w(gpui::px(180.)).child(ui::field(
                                "trace-name",
                                &self.trace_name,
                                "trace name",
                                colors,
                            )))
                            .child(div().w(gpui::px(120.)).child(ui::field(
                                "trace-value",
                                &self.trace_value,
                                "value",
                                colors,
                            )))
                            .child(self.act(colors, "trace", "Send trace", cx, Self::trace)),
                    )
                    .child(
                        ui::row()
                            .child(div().w(gpui::px(300.)).child(ui::field(
                                "crumb-text",
                                &self.crumb_text,
                                "breadcrumb",
                                colors,
                            )))
                            .child(self.act(
                                colors,
                                "crumb",
                                "Add breadcrumb",
                                cx,
                                Self::breadcrumb,
                            )),
                    ),
            )
    }

    fn identity_tab(&mut self, colors: &Colors, cx: &mut Context<Self>) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                ui::card(colors, "User")
                    .child(ui::labeled(
                        colors,
                        "Email",
                        ui::field("email", &self.email, "email", colors),
                    ))
                    .child(self.act(colors, "set-email", "set_email", cx, Self::set_email)),
            )
            .child(
                ui::card(colors, "Attributes")
                    .child(ui::hint(
                        colors,
                        "Values that parse as JSON keep their type (42, true, null).",
                    ))
                    .child(ui::labeled(
                        colors,
                        "Key",
                        ui::field("attr-key", &self.attr_key, "key", colors),
                    ))
                    .child(ui::labeled(
                        colors,
                        "Value",
                        ui::field("attr-value", &self.attr_value, "value", colors),
                    ))
                    .child(
                        ui::row()
                            .child(self.act(
                                colors,
                                "set-attr",
                                "set_attribute",
                                cx,
                                Self::set_attribute,
                            ))
                            .child(self.act(
                                colors,
                                "clear-attr",
                                "clear_attribute",
                                cx,
                                Self::clear_attribute,
                            ))
                            .child(self.act(
                                colors,
                                "clear-all",
                                "clear_all_attributes",
                                cx,
                                |_, _| {
                                    Bugsee::clear_all_attributes();
                                    console::action("clear_all_attributes()");
                                },
                            )),
                    ),
            )
    }

    fn attachments_tab(&mut self, colors: &Colors, cx: &mut Context<Self>) -> Div {
        let names = self
            .pending
            .iter()
            .map(|a| format!("{} ({} bytes)", a.name, a.data.len()))
            .collect::<Vec<_>>()
            .join(", ");
        div().flex().flex_col().gap_3().child(
            ui::card(colors, "Attachments")
                .child(ui::labeled(
                    colors,
                    "File name",
                    ui::field("att-name", &self.att_name, "name", colors),
                ))
                .child(ui::labeled(
                    colors,
                    "MIME type",
                    ui::field("att-mime", &self.att_mime, "mime", colors),
                ))
                .child(ui::labeled(
                    colors,
                    "Text contents",
                    ui::area("att-text", &self.att_text, "contents", 64.0, colors),
                ))
                .child(ui::labeled(
                    colors,
                    "Or a file path (used when not empty)",
                    ui::field("att-path", &self.att_path, "/path/to/file", colors),
                ))
                .child(
                    ui::row()
                        .child(self.act(
                            colors,
                            "att-add",
                            "Queue attachment",
                            cx,
                            Self::add_attachment,
                        ))
                        .child(self.act(
                            colors,
                            "att-upload",
                            "Upload report with queued",
                            cx,
                            Self::upload_with_attachments,
                        ))
                        .child(self.act(colors, "att-clear", "Clear queue", cx, |this, _| {
                            this.pending.clear()
                        })),
                )
                .child(ui::hint(
                    colors,
                    if names.is_empty() {
                        "Nothing queued.".to_string()
                    } else {
                        format!("Queued: {names}")
                    },
                )),
        )
    }

    fn network_tab(&mut self, colors: &Colors, cx: &mut Context<Self>) -> Div {
        div().flex().flex_col().gap_3().child(
            ui::card(colors, "Network capture")
                .child(ui::hint(
                    colors,
                    "A reqwest client with the Bugsee middleware. The request and response land in the next report's network log.",
                ))
                .child(ui::labeled(colors, "URL", ui::field("url", &self.url, "https://...", colors)))
                .child(
                    ui::row()
                        .child(self.act(colors, "get", "GET", cx, Self::request))
                        .child(self.act(colors, "get-report", "Upload report", cx, |_, _| {
                            Bugsee::upload();
                            console::action("Bugsee::upload() (carries the captured requests)");
                        })),
                ),
        )
    }

    fn performance_tab(&mut self, colors: &Colors, cx: &mut Context<Self>) -> Div {
        div().flex().flex_col().gap_3().child(
            ui::card(colors, "Transaction")
                .child(ui::hint(
                    colors,
                    "Starts a transaction with two spans on a worker thread.",
                ))
                .child(ui::labeled(
                    colors,
                    "Name",
                    ui::field("txn-name", &self.txn_name, "name", colors),
                ))
                .child(self.act(colors, "txn", "Run transaction", cx, Self::transaction)),
        )
    }

    fn crashes_tab(&mut self, colors: &Colors, cx: &mut Context<Self>) -> Div {
        let armed = self.armed;
        let mut panics = ui::row();
        for kind in PanicKind::ALL.iter().copied() {
            let fatal = kind.is_fatal();
            let live = !fatal || armed;
            let mut button = if fatal {
                ui::danger_button(kind.id(), kind.label(), armed)
            } else {
                ui::button(colors, kind.id(), kind.label())
            };
            if live {
                button = button.on_click(cx.listener(move |this, _, _, _| this.run_panic(kind)));
            }
            panics = panics.child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(button)
                    .child(ui::hint(colors, kind.note())),
            );
        }

        let mut natives = ui::row();
        for kind in CrashKind::ALL.iter().copied() {
            let live = armed && kind.is_effective();
            let mut button = ui::danger_button(kind.id(), kind.label(), live);
            if live {
                button = button.on_click(cx.listener(move |this, _, _, _| this.run_crash(kind)));
            }
            let mut cell = div().flex().flex_col().gap_1().child(button);
            if let Some(note) = kind.note() {
                cell = cell.child(ui::hint(colors, note));
            }
            natives = natives.child(cell);
        }

        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .p_3()
                    .rounded_lg()
                    .border_1()
                    .border_color(ui::danger())
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_sm()
                            .text_color(ui::danger())
                            .child("Destructive: the red buttons end this process, and every window, immediately."),
                    )
                    .child(ui::hint(
                        colors,
                        "The crash is reported on the next launch. Relaunch with the same data directory and let the SDK flush.",
                    ))
                    .child(
                        ui::checkbox(colors, "arm", "I understand, enable the red buttons", armed)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.armed = !this.armed;
                                cx.notify();
                            })),
                    ),
            )
            .child(ui::card(colors, "Panics").child(panics))
            .child(
                ui::card(colors, "Native crashes")
                    .child(
                        ui::checkbox(colors, "worker", "Crash on a worker thread instead of the UI thread", self.on_worker)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.on_worker = !this.on_worker;
                                cx.notify();
                            })),
                    )
                    .child(natives),
            )
    }
}

impl Render for Actions {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let colors = Colors::for_appearance(window);
        let tabs = Tab::ALL
            .iter()
            .map(|(tab, label)| {
                let tab = *tab;
                ui::tab(&colors, *label, label, self.tab == tab).on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.tab = tab;
                        cx.notify();
                    },
                ))
            })
            .collect::<Vec<_>>();
        let body = match self.tab {
            Tab::Reports => self.reports_tab(&colors, cx),
            Tab::Errors => self.errors_tab(&colors, cx),
            Tab::Logs => self.logs_tab(&colors, cx),
            Tab::Identity => self.identity_tab(&colors, cx),
            Tab::Attachments => self.attachments_tab(&colors, cx),
            Tab::Network => self.network_tab(&colors, cx),
            Tab::Performance => self.performance_tab(&colors, cx),
            Tab::Crashes => self.crashes_tab(&colors, cx),
        };
        ui::window_root(&colors)
            .child(div().flex().flex_wrap().px_2().pt_2().children(tabs))
            .child(
                div()
                    .id("actions-body")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p_3()
                    .child(body),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_small_regular_file() {
        let path = std::env::temp_dir().join(format!("bugsee-sample-att-{}", std::process::id()));
        std::fs::write(&path, b"abc").unwrap();
        assert_eq!(read_attachment(path.to_str().unwrap()).unwrap(), b"abc");
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn refuses_directories_and_missing_files() {
        let dir = std::env::temp_dir();
        assert!(read_attachment(dir.to_str().unwrap())
            .unwrap_err()
            .contains("regular"));
        assert!(read_attachment("/definitely/not/here").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_device_file() {
        assert!(read_attachment("/dev/zero")
            .unwrap_err()
            .contains("regular"));
    }
}
