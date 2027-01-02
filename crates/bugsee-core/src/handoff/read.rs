//
//  read.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The tolerant reader.

use bugsee_evidence::fatal;
use serde_json::{Number, Value};

use super::json::{self, Cap, Cursor, Kind};
use super::*;

const NAME: Cap = Cap::Chars(256);
const REASON: Cap = Cap::Bytes(fatal::MAX_CUT_TEXT);
const PATH: Cap = Cap::Chars(4096);
const LABEL: Cap = Cap::Chars(256);
const SUMMARY: Cap = Cap::Bytes(4096);

/// The name of an exception that has none.
const DEFAULT_NAME: &str = "Error";

/// Read the document of an error the host caught. `language` is the host's, for
/// a document that names none.
pub fn read_error(document: &[u8], language: Option<&str>) -> Result<Reading, Refused> {
    if document.len() > MAX_ERROR_DOCUMENT {
        return Err(Refused::TooLarge);
    }
    let (reading, handled) = read_document(document, language);
    if handled == Some(false) {
        return Err(Refused::Unhandled);
    }
    Ok(reading)
}

/// Read the document of an error about to end the host's process. Nothing is
/// refused: a document over [`fatal::MAX_DOCUMENT`] is filed as text.
pub fn read_fatal(document: &[u8], language: Option<&str>) -> Reading {
    if document.len() > fatal::MAX_DOCUMENT {
        return fallback(&document[..fatal::MAX_CUT_TEXT], true, language);
    }
    read_document(document, language).0
}

/// The report of a document that cannot be read: its text. `cut_short` says
/// `text` is the head of something longer.
pub(super) fn fallback(text: &[u8], cut_short: bool, language: Option<&str>) -> Reading {
    let (reason, _) = json::lossy_text(text, REASON, cut_short);
    Reading {
        status: ReadStatus::Fallback,
        note: Some("not a JSON object: filed as text"),
        handoff: Handoff {
            exception: Exception {
                language: language.map(str::to_owned),
                name: DEFAULT_NAME.to_owned(),
                reason,
                ..Exception::default()
            },
            ..Handoff::default()
        },
    }
}

/// The reading, and `handled` if it is a boolean.
fn read_document(document: &[u8], language: Option<&str>) -> (Reading, Option<bool>) {
    if !json::is_object(document) {
        return (fallback(document, false, language), None);
    }
    let mut reader = Reader {
        note: None,
        exceptions: 1,
    };
    let (mut handoff, handled) = reader.document(document);
    if handoff.exception.language.is_none() {
        handoff.exception.language = language.map(str::to_owned);
    }
    let reading = Reading {
        status: match reader.note {
            None => ReadStatus::Ok,
            Some(_) => ReadStatus::Degraded,
        },
        note: reader.note,
        handoff,
    };
    (reading, handled)
}

struct Reader {
    note: Option<&'static str>,
    /// Exception nodes taken so far.
    exceptions: usize,
}

impl Reader {
    fn lose(&mut self, what: &'static str) {
        self.note.get_or_insert(what);
    }

    /// Skip a value of the wrong type. `null` is the same as absent.
    fn wrong(&mut self, c: &mut Cursor<'_>, what: &'static str) {
        if c.kind() != Kind::Null {
            self.lose(what);
        }
        c.skip();
    }

    fn text(&mut self, c: &mut Cursor<'_>, cap: Cap, what: &'static str) -> Option<String> {
        if c.kind() != Kind::String {
            self.wrong(c, what);
            return None;
        }
        let (text, cut) = c.string(cap);
        if cut {
            self.lose(what);
        }
        Some(text)
    }

    fn flag(&mut self, c: &mut Cursor<'_>, what: &'static str) -> Option<bool> {
        if c.kind() != Kind::Bool {
            self.wrong(c, what);
            return None;
        }
        Some(c.raw() == b"true")
    }

    /// An integer of the type asked for; a fraction or an exponent is not one.
    fn int<T: std::str::FromStr>(&mut self, c: &mut Cursor<'_>, what: &'static str) -> Option<T> {
        if c.kind() != Kind::Number {
            self.wrong(c, what);
            return None;
        }
        let value = std::str::from_utf8(c.raw()).ok()?.parse().ok();
        if value.is_none() {
            self.lose(what);
        }
        value
    }

    fn open(&mut self, c: &mut Cursor<'_>, kind: Kind, what: &'static str) -> bool {
        let found = c.kind() == kind;
        if !found {
            self.wrong(c, what);
        }
        found
    }

    fn document(&mut self, document: &[u8]) -> (Handoff, Option<bool>) {
        let mut structured = false;
        Cursor::new(document).object(|c, key| {
            structured |= key == "exception" && c.kind() != Kind::Null;
            c.skip();
        });

        let mut handoff = Handoff::default();
        let mut handled = None;
        // The older flat shape, read only when there is no `exception`.
        let mut flat = Exception::default();
        let mut causes = Vec::new();
        let mut is_flat = false;
        Cursor::new(document).object(|c, key| match key {
            "exception" => {
                if self.open(c, Kind::Object, "`exception` is not an object") {
                    handoff.exception = self.exception(c, 1);
                }
            }
            "handled" => match c.kind() {
                Kind::Bool => handled = Some(c.raw() == b"true"),
                _ => {
                    handled = None;
                    c.skip();
                }
            },
            "timestamp" => {
                let what = "`timestamp` is not a time";
                handoff.timestamp_ms = self.int::<i64>(c, what);
                if handoff.timestamp_ms.is_some_and(|t| t <= 0) {
                    handoff.timestamp_ms = None;
                    self.lose(what);
                }
            }
            "domain" => handoff.domain = self.text(c, NAME, "`domain` is not a short string"),
            "os_thread_id" => {
                handoff.os_thread_id = self.int(c, "`os_thread_id` is not a thread id")
            }
            "threads" => handoff.threads = self.threads(c),
            "report" => handoff.report = self.report(c),
            "name" if !structured => {
                is_flat = true;
                flat.name = self
                    .text(c, NAME, "`name` is not a short string")
                    .unwrap_or_default();
            }
            "reason" if !structured => {
                is_flat = true;
                flat.reason = self
                    .text(c, REASON, "`reason` is not a string")
                    .unwrap_or_default();
            }
            "frames" if !structured => {
                is_flat = true;
                (flat.frames, flat.frames_dropped) = self.frames(c, Shape::Flat);
            }
            "causes" if !structured => {
                is_flat = true;
                causes = self.flat_causes(c);
            }
            _ => c.skip(),
        });

        if is_flat {
            // Outermost first: nest from the innermost out.
            let mut cause = None;
            while let Some(mut node) = causes.pop() {
                node.cause = cause;
                cause = Some(Box::new(node));
            }
            flat.cause = cause;
            handoff.exception = flat;
            self.lose("the flat shape: no `exception` object");
        } else if !structured {
            self.lose("no `exception`");
        }
        if handoff.exception.name.is_empty() {
            handoff.exception.name = DEFAULT_NAME.to_owned();
        }
        (handoff, handled)
    }

    /// Whether another exception node fits at `depth`.
    fn take_node(&mut self, depth: usize) -> bool {
        let fits = depth <= MAX_EXCEPTION_DEPTH && self.exceptions < MAX_EXCEPTIONS;
        if fits {
            self.exceptions += 1;
        } else {
            self.lose("more chained exceptions than are kept");
        }
        fits
    }

    fn exception(&mut self, c: &mut Cursor<'_>, depth: usize) -> Exception {
        let mut e = Exception::default();
        c.object(|c, key| match key {
            "language" => e.language = self.ident(c, "`language` is not a short string"),
            "runtime" => e.runtime = self.ident(c, "`runtime` is not a short string"),
            "name" => {
                e.name = self
                    .text(c, NAME, "`name` is not a short string")
                    .unwrap_or_default()
            }
            "reason" => {
                e.reason = self
                    .text(c, REASON, "`reason` is not a string")
                    .unwrap_or_default()
            }
            "mechanism" => e.mechanism = self.ident(c, "`mechanism` is not a short string"),
            "uncaught" if depth == 1 => e.uncaught = self.flag(c, "`uncaught` is not a boolean"),
            "relation" if depth > 1 => {
                e.relation = self.ident(c, "`relation` is not a short string")
            }
            "runtime_thread" => e.runtime_thread = self.runtime_thread(c),
            "frames" => (e.frames, e.frames_dropped) = self.frames(c, Shape::Structured),
            "cause" => {
                e.cause = None;
                if self.open(c, Kind::Object, "`cause` is not an object") {
                    if self.take_node(depth + 1) {
                        e.cause = Some(Box::new(self.exception(c, depth + 1)));
                    } else {
                        c.skip();
                    }
                }
            }
            "aggregate" => {
                e.aggregate.clear();
                e.aggregate_dropped = 0;
                if self.open(c, Kind::Array, "`aggregate` is not an array") {
                    c.array(|c| {
                        if !self.open(c, Kind::Object, "an `aggregate` element is not an object") {
                            return;
                        }
                        let room = e.aggregate.len() < MAX_AGGREGATE;
                        if !room {
                            self.lose("more aggregate elements than are kept");
                        }
                        if room && self.take_node(depth + 1) {
                            e.aggregate.push(self.exception(c, depth + 1));
                        } else {
                            e.aggregate_dropped += 1;
                            c.skip();
                        }
                    });
                }
            }
            _ => c.skip(),
        });
        if e.name.is_empty() {
            e.name = DEFAULT_NAME.to_owned();
        }
        e
    }

    /// A short optional string; an empty one says nothing.
    fn ident(&mut self, c: &mut Cursor<'_>, what: &'static str) -> Option<String> {
        self.text(c, NAME, what).filter(|s| !s.is_empty())
    }

    fn path(&mut self, c: &mut Cursor<'_>, what: &'static str) -> Option<String> {
        self.text(c, PATH, what).filter(|s| !s.is_empty())
    }

    /// An id the runtime writes as a number or as a string.
    fn id(&mut self, c: &mut Cursor<'_>, what: &'static str) -> Option<Value> {
        match c.kind() {
            Kind::Number => self.int::<u64>(c, what).map(Value::from),
            _ => self.ident(c, what).map(Value::from),
        }
    }

    fn runtime_thread(&mut self, c: &mut Cursor<'_>) -> Option<RuntimeThread> {
        if !self.open(c, Kind::Object, "`runtime_thread` is not an object") {
            return None;
        }
        let mut thread = RuntimeThread::default();
        c.object(|c, key| match key {
            "name" => thread.name = self.ident(c, "`runtime_thread.name` is not a short string"),
            "id" => {
                thread.id = self
                    .id(c, "`runtime_thread.id` is not an id")
                    .map(|id| match id {
                        Value::String(s) => s,
                        other => other.to_string(),
                    })
            }
            _ => c.skip(),
        });
        Some(thread)
    }

    fn frames(&mut self, c: &mut Cursor<'_>, shape: Shape) -> (Vec<Frame>, usize) {
        let mut frames = Vec::new();
        let mut dropped = 0;
        if self.open(c, Kind::Array, "`frames` is not an array") {
            c.array(|c| {
                if frames.len() == MAX_FRAMES {
                    dropped += 1;
                    self.lose("more frames than are kept");
                    c.skip();
                } else if self.open(c, Kind::Object, "a frame is not an object") {
                    frames.extend(self.frame(c, shape));
                }
            });
        }
        (frames, dropped)
    }

    fn frame(&mut self, c: &mut Cursor<'_>, shape: Shape) -> Option<Frame> {
        let mut f = Frame {
            trace: String::new(),
            member: None,
            member_class: None,
            package: None,
            source: None,
            full_path: None,
            line: -1,
            column: None,
            in_app: true,
            hidden: false,
            kind: None,
        };
        c.object(|c, key| match (shape, key) {
            (_, "in_app") => f.in_app = self.flag(c, "`in_app` is not a boolean").unwrap_or(true),
            (Shape::Structured, "trace") => {
                f.trace = self.path(c, "`trace` is not a string").unwrap_or_default()
            }
            (Shape::Structured, "hidden") => {
                f.hidden = self.flag(c, "`hidden` is not a boolean").unwrap_or(false)
            }
            (Shape::Structured, "kind") => f.kind = self.ident(c, "`kind` is not a short string"),
            (Shape::Structured, "data") => {
                if self.open(c, Kind::Object, "`data` is not an object") {
                    c.object(|c, key| self.frame_field(c, key, &mut f));
                }
            }
            (Shape::Flat, "function") => f.member = self.path(c, "`function` is not a string"),
            (Shape::Flat, "module") => f.member_class = self.path(c, "`module` is not a string"),
            (Shape::Flat, "file") => f.full_path = self.path(c, "`file` is not a string"),
            (Shape::Flat, "line") => self.frame_field(c, "line", &mut f),
            _ => c.skip(),
        });

        // A binding may give only a path, or a path as the file name.
        if let Some(source) = f.source.take() {
            let base = basename(&source);
            if base.len() < source.len() {
                f.full_path.get_or_insert_with(|| source.clone());
            }
            f.source = Some(base.to_owned()).filter(|s| !s.is_empty());
        }
        if f.source.is_none() {
            f.source = f
                .full_path
                .as_deref()
                .map(|p| basename(p).to_owned())
                .filter(|s| !s.is_empty());
        }

        if f.trace.is_empty() && f.kind.is_none() {
            if f.member.is_none() && f.member_class.is_none() && f.source.is_none() {
                self.lose("a frame names nothing");
                return None;
            }
            f.trace = trace(&f);
        }
        Some(f)
    }

    fn frame_field(&mut self, c: &mut Cursor<'_>, key: &str, f: &mut Frame) {
        match key {
            "member" => f.member = self.path(c, "`member` is not a string"),
            "member_class" => f.member_class = self.path(c, "`member_class` is not a string"),
            "package" => f.package = self.path(c, "`package` is not a string"),
            "source" => f.source = self.path(c, "`source` is not a string"),
            "full_path" => f.full_path = self.path(c, "`full_path` is not a string"),
            "line" => {
                let what = "`line` is not a line number";
                f.line = self.int::<i64>(c, what).unwrap_or(-1);
                if f.line < -2 {
                    f.line = -1;
                    self.lose(what);
                }
            }
            "column" => f.column = self.int(c, "`column` is not a column number"),
            _ => c.skip(),
        }
    }

    fn flat_causes(&mut self, c: &mut Cursor<'_>) -> Vec<Exception> {
        let mut causes = Vec::new();
        if self.open(c, Kind::Array, "`causes` is not an array") {
            c.array(|c| {
                if !self.open(c, Kind::Object, "a cause is not an object") {
                    return;
                }
                // The root is the first level.
                if !self.take_node(causes.len() + 2) {
                    return c.skip();
                }
                let mut node = Exception::default();
                c.object(|c, key| match key {
                    "name" => {
                        node.name = self
                            .text(c, NAME, "a cause `name` is not a short string")
                            .unwrap_or_default()
                    }
                    "reason" => {
                        node.reason = self
                            .text(c, REASON, "a cause `reason` is not a string")
                            .unwrap_or_default()
                    }
                    _ => c.skip(),
                });
                if node.name.is_empty() {
                    node.name = DEFAULT_NAME.to_owned();
                }
                causes.push(node);
            });
        }
        causes
    }

    fn threads(&mut self, c: &mut Cursor<'_>) -> Vec<Thread> {
        let mut threads = Vec::new();
        if !self.open(c, Kind::Array, "`threads` is not an array") {
            return threads;
        }
        c.array(|c| {
            if threads.len() == MAX_THREADS {
                self.lose("more threads than are kept");
                return c.skip();
            }
            if !self.open(c, Kind::Object, "a thread is not an object") {
                return;
            }
            let mut t = Thread {
                number: threads.len() as u32,
                ..Thread::default()
            };
            c.object(|c, key| match key {
                "number" => {
                    if let Some(n) = self.int(c, "a thread `number` is not a number") {
                        t.number = n;
                    }
                }
                "id" => t.id = self.int(c, "a thread `id` is not a thread id"),
                "runtime_id" => t.runtime_id = self.id(c, "`runtime_id` is not an id"),
                "name" => t.name = self.ident(c, "a thread `name` is not a short string"),
                "state" => t.state = self.ident(c, "a thread `state` is not a short string"),
                "frames" => (t.frames, t.frames_dropped) = self.frames(c, Shape::Structured),
                _ => c.skip(),
            });
            threads.push(t);
        });
        threads
    }

    fn report(&mut self, c: &mut Cursor<'_>) -> ReportSettings {
        let mut report = ReportSettings::default();
        if !self.open(c, Kind::Object, "`report` is not an object") {
            return report;
        }
        c.object(|c, key| match key {
            "summary" => report.summary = self.text(c, SUMMARY, "`summary` is not a short string"),
            "user_identifier" => {
                report.user_identifier = self.text(
                    c,
                    Cap::Bytes(MAX_ATTRIBUTE_VALUE),
                    "`user_identifier` is not a short string",
                )
            }
            "severity" => {
                let what = "`severity` is not 1 to 5";
                report.severity = self.int::<u8>(c, what).and_then(|n| {
                    let severity = serde_json::from_value(Value::from(n)).ok();
                    if severity.is_none() {
                        self.lose(what);
                    }
                    severity
                });
            }
            "labels" => {
                report.labels.clear();
                if self.open(c, Kind::Array, "`labels` is not an array") {
                    c.array(|c| {
                        if report.labels.len() == MAX_LABELS {
                            self.lose("more labels than are kept");
                            c.skip();
                        } else {
                            report.labels.extend(self.text(
                                c,
                                LABEL,
                                "a label is not a short string",
                            ));
                        }
                    });
                }
            }
            "attributes" => self.attributes(c, &mut report),
            _ => c.skip(),
        });
        report
    }

    /// Attributes, with the limits of the ones set through the SDK: a value that
    /// does not fit is left out, and an object or an array is kept as its text.
    fn attributes(&mut self, c: &mut Cursor<'_>, report: &mut ReportSettings) {
        report.attributes.clear();
        if !self.open(c, Kind::Object, "`attributes` is not an object") {
            return;
        }
        let mut total = 0;
        c.members(Cap::Bytes(MAX_ATTRIBUTE_VALUE), |c, key, key_cut| {
            if key_cut {
                // A cut key could be taken for another one.
                self.lose("an attribute over the limits");
                return c.skip();
            }
            let value = match c.kind() {
                Kind::String => {
                    let (s, cut) = c.string(Cap::Bytes(MAX_ATTRIBUTE_VALUE));
                    (!cut).then_some(Value::String(s))
                }
                Kind::Number => std::str::from_utf8(c.raw())
                    .ok()
                    .and_then(|s| s.parse::<Number>().ok())
                    .map(Value::Number),
                Kind::Bool => Some(Value::Bool(c.raw() == b"true")),
                Kind::Null => return c.skip(),
                Kind::Object | Kind::Array => {
                    self.lose("an attribute that is not a scalar is kept as text");
                    let (s, cut) =
                        json::lossy_text(c.raw(), Cap::Bytes(MAX_ATTRIBUTE_VALUE), false);
                    (!cut).then_some(Value::String(s))
                }
            };
            if let Some(old) = report.attributes.remove(key) {
                total -= key.len() + size_of_value(&old);
            }
            match value {
                Some(value)
                    if total + key.len() + size_of_value(&value) <= MAX_ATTRIBUTES_TOTAL =>
                {
                    total += key.len() + size_of_value(&value);
                    report.attributes.insert(key.to_owned(), value);
                }
                _ => self.lose("an attribute over the limits"),
            }
        });
    }
}

fn size_of_value(value: &Value) -> usize {
    match value {
        Value::String(s) => s.len(),
        other => other.to_string().len(),
    }
}

#[derive(Clone, Copy)]
enum Shape {
    /// `{trace, data{…}, in_app}`.
    Structured,
    /// `{function, module, file, line, in_app}`.
    Flat,
}

/// The last component of a path written with either separator.
fn basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// `<member_class>::<member> (<file>:<line>)`, with what there is.
fn trace(f: &Frame) -> String {
    let member = f.member.as_deref().unwrap_or("<unknown>");
    let name = match &f.member_class {
        Some(class) => format!("{class}::{member}"),
        None => member.to_owned(),
    };
    let line = match &f.source {
        Some(file) if f.line >= 0 => format!("{name} ({file}:{})", f.line),
        Some(file) => format!("{name} ({file})"),
        None => name,
    };
    // Parts at their limits make a line several times the limit.
    match line.char_indices().nth(4096) {
        Some((end, _)) => line[..end].to_owned(),
        None => line,
    }
}
