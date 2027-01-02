//
//  read.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The tolerant reader.

use std::collections::BTreeSet;

use bugsee_evidence::fatal;
use serde_json::{Number, Value};

use super::json::{self, Cap, Cursor, Kind};
use super::*;

const NAME: Cap = Cap::Chars(256);
const REASON: Cap = Cap::Bytes(fatal::MAX_CUT_TEXT);
const PATH: Cap = Cap::Chars(4096);
const LABEL: Cap = Cap::Chars(256);
const SUMMARY: Cap = Cap::Bytes(4096);

/// The name of an exception that has none, whatever the shape of the document.
/// [`flat`](super::flat) still says "Exception": what it accepts stays as it is
/// until its caller moves to this reader.
const DEFAULT_NAME: &str = "Error";
/// The last millisecond of the year 9999: a later time is not one.
const MAX_TIME_MS: i64 = 253_402_300_799_999;
const OVERSIZE: &str = "over the size limit: filed as text";

/// Whether a value is `null`, an empty string or an empty array.
fn says_nothing(raw: &[u8]) -> bool {
    match raw {
        b"null" | b"\"\"" => true,
        [b'[', inner @ .., b']'] => inner.iter().all(u8::is_ascii_whitespace),
        _ => false,
    }
}

/// Read the document of an error the host caught.
pub fn read_error(document: &[u8], context: ReadContext<'_>) -> Result<Reading, Refused> {
    if document.len() > MAX_ERROR_DOCUMENT {
        return Err(Refused::TooLarge);
    }
    let (reading, handled) = read_document(document, context);
    if handled == Some(false) {
        return Err(Refused::Unhandled);
    }
    Ok(reading)
}

/// Read the document of an error about to end the host's process. Nothing is
/// refused: a document over [`fatal::MAX_DOCUMENT`] is filed as text.
pub fn read_fatal(document: &[u8], context: ReadContext<'_>) -> Reading {
    if document.len() > fatal::MAX_DOCUMENT {
        return oversize(&document[..fatal::MAX_CUT_TEXT], context.language);
    }
    read_document(document, context).0
}

/// The report of a document too large to parse, from its head.
pub(super) fn oversize(head: &[u8], language: Option<&str>) -> Reading {
    let mut reading = fallback(head, true, language);
    reading.note = Some(OVERSIZE);
    reading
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
fn read_document(document: &[u8], context: ReadContext<'_>) -> (Reading, Option<bool>) {
    let language = context.language;
    if !json::is_object(document) {
        return (fallback(document, false, language), None);
    }
    let mut reader = Reader {
        note: None,
        exceptions: 1,
        calling_thread: context.calling_thread,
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
    calling_thread: Option<u64>,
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

    /// Pass over a member that is not read: a loss if it holds anything.
    fn unread(&mut self, c: &mut Cursor<'_>, what: &'static str) {
        if !says_nothing(c.raw()) {
            self.lose(what);
        }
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

    /// [`Reader::open`] for an object. An empty array says the same as an empty
    /// object: it is how PHP writes an empty map.
    fn map(&mut self, c: &mut Cursor<'_>, what: &'static str) -> bool {
        if c.kind() == Kind::Array && is_empty_array(c.clone().raw()) {
            c.skip();
            return false;
        }
        self.open(c, Kind::Object, what)
    }

    fn document(&mut self, document: &[u8]) -> (Handoff, Option<bool>) {
        let mut structured = false;
        let mut os_thread_id = None;
        Cursor::new(document).object(|c, key| {
            if key == "exception" {
                structured = c.kind() == Kind::Object;
            }
            match key {
                "os_thread_id" => os_thread_id = thread_id(c),
                _ => c.skip(),
            }
        });

        let mut handoff = Handoff::default();
        let mut handled = None;
        // The older flat shape, read only when there is no `exception` object.
        let mut flat = Exception::default();
        let mut causes: Vec<Exception> = Vec::new();
        let mut is_flat = false;
        let mut exception = None;
        Cursor::new(document).object(|c, key| match key {
            "exception" => {
                exception = None;
                if self.open(c, Kind::Object, "`exception` is not an object") {
                    exception = Some(c.clone());
                    c.skip();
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
                if handoff
                    .timestamp_ms
                    .is_some_and(|t| !(1..=MAX_TIME_MS).contains(&t))
                {
                    handoff.timestamp_ms = None;
                    self.lose(what);
                }
            }
            "domain" => handoff.domain = self.ident(c, "`domain` is not a short string"),
            "os_thread_id" => {
                handoff.os_thread_id = self.int(c, "`os_thread_id` is not a thread id")
            }
            "threads" => (handoff.threads, handoff.threads_dropped) = self.threads(c, os_thread_id),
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
                let (frames, dropped) = self.frames(c, Shape::Flat);
                (flat.frames, flat.frames_dropped) = (frames, dropped as i64);
            }
            "causes" if !structured => {
                is_flat = true;
                causes = self.flat_causes(c);
            }
            // The flat shape's members beside an `exception`: not read.
            "name" | "reason" | "frames" | "causes" => self.unread(
                c,
                "members of the flat shape beside `exception` are not read",
            ),
            _ => c.skip(),
        });

        if let Some(mut c) = exception {
            handoff.exception = self.exception(&mut c, 1);
        }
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

    /// The cause chain is read before any sibling, so that neither the order of
    /// the keys nor a large aggregate costs a cause.
    fn exception(&mut self, c: &mut Cursor<'_>, depth: usize) -> Exception {
        let mut e = Exception::default();
        let mut cause = None;
        let mut aggregate = None;
        let (mut frames_dropped, mut said_dropped, mut said_siblings) = (0, None, 0);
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
            "mechanism" if depth == 1 => {
                e.mechanism = self.ident(c, "`mechanism` is not a short string")
            }
            "uncaught" if depth == 1 => e.uncaught = self.flag(c, "`uncaught` is not a boolean"),
            "relation" if depth > 1 => {
                e.relation = self.ident(c, "`relation` is not a short string")
            }
            "runtime_thread" => e.runtime_thread = self.runtime_thread(c),
            "causes" => self.unread(c, "`causes` is not read: the chain is `cause`"),
            "frames" => (e.frames, frames_dropped) = self.frames(c, Shape::Structured),
            "frames_dropped" => said_dropped = self.dropped(c),
            "aggregate_dropped" => {
                said_siblings = self
                    .int(c, "`aggregate_dropped` is not a count")
                    .unwrap_or(0)
            }
            "cause" => {
                cause = None;
                if self.open(c, Kind::Object, "`cause` is not an object") {
                    cause = Some(c.clone());
                    c.skip();
                }
            }
            "aggregate" => {
                aggregate = None;
                if self.open(c, Kind::Array, "`aggregate` is not an array") {
                    aggregate = Some(c.clone());
                    c.skip();
                }
            }
            _ => c.skip(),
        });
        e.frames_dropped = add_dropped(said_dropped, frames_dropped);
        e.aggregate_dropped = said_siblings;
        // A place for the first sibling, which stands for the aggregate when
        // reports are grouped, before the causes can take the last one.
        let mut reserved = aggregate.clone().is_some_and(has_object) && self.take_node(depth + 1);
        if let Some(mut c) = cause {
            if self.take_node(depth + 1) {
                e.cause = Some(Box::new(self.exception(&mut c, depth + 1)));
            } else {
                e.cause_dropped = true;
            }
        }
        if let Some(mut c) = aggregate {
            c.array(|c| {
                if !self.open(c, Kind::Object, "an `aggregate` element is not an object") {
                    return;
                }
                let room = e.aggregate.len() < MAX_AGGREGATE;
                if !room {
                    self.lose("more aggregate elements than are kept");
                }
                if room && (std::mem::take(&mut reserved) || self.take_node(depth + 1)) {
                    e.aggregate.push(self.exception(c, depth + 1));
                } else {
                    e.aggregate_dropped = e.aggregate_dropped.saturating_add(1);
                    c.skip();
                }
            });
        }
        if e.name.is_empty() {
            e.name = DEFAULT_NAME.to_owned();
        }
        e
    }

    /// The host's own count of cut frames.
    fn dropped(&mut self, c: &mut Cursor<'_>) -> Option<i64> {
        let what = "`frames_dropped` is not a count";
        let n = self.int::<i64>(c, what)?;
        if n < -1 {
            self.lose(what);
            return None;
        }
        Some(n)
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
        if !self.map(c, "`runtime_thread` is not an object") {
            return None;
        }
        let mut thread = RuntimeThread::default();
        c.object(|c, key| match key {
            "name" => thread.name = self.ident(c, "`runtime_thread.name` is not a short string"),
            "id" => thread.id = self.id(c, "`runtime_thread.id` is not an id"),
            _ => c.skip(),
        });
        Some(thread)
    }

    fn frames(&mut self, c: &mut Cursor<'_>, shape: Shape) -> (Vec<Frame>, usize) {
        let mut frames = Vec::new();
        let mut dropped = 0;
        if self.open(c, Kind::Array, "`frames` is not an array") {
            c.array(|c| {
                if c.kind() == Kind::Null {
                    c.skip();
                } else if frames.len() == MAX_FRAMES {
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
        let mut cut = Cut::default();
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
                if self.map(c, "`data` is not an object") {
                    c.object(|c, key| self.frame_field(c, key, &mut f, &mut cut));
                }
            }
            (Shape::Flat, "function") => f.member = self.path(c, "`function` is not a string"),
            (Shape::Flat, "module") => f.member_class = self.path(c, "`module` is not a string"),
            (Shape::Flat, "file") => {
                f.full_path = self.whole_path(c, "`file` is not a string", &mut cut.full_path)
            }
            (Shape::Flat, "line") => self.frame_field(c, "line", &mut f, &mut cut),
            _ => c.skip(),
        });

        // A binding may give only a path, or a path as the file name.
        // The end of a path is its file's name, so a cut one names no file.
        if let Some(source) = f.source.take().filter(|_| !cut.source) {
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
                .filter(|_| !cut.full_path)
                .map(|p| basename(p).to_owned())
                .filter(|s| !s.is_empty());
        }

        if f.trace.is_empty() && f.kind.is_none() {
            if f.member.is_none()
                && f.member_class.is_none()
                && f.source.is_none()
                && f.full_path.is_none()
            {
                self.lose("a frame names nothing");
                return None;
            }
            f.trace = trace(&f);
        }
        Some(f)
    }

    /// [`Reader::path`], saying whether it was cut.
    fn whole_path(
        &mut self,
        c: &mut Cursor<'_>,
        what: &'static str,
        cut: &mut bool,
    ) -> Option<String> {
        *cut = c.kind() == Kind::String && c.clone().string(PATH).1;
        self.path(c, what)
    }

    fn frame_field(&mut self, c: &mut Cursor<'_>, key: &str, f: &mut Frame, cut: &mut Cut) {
        match key {
            "member" => f.member = self.path(c, "`member` is not a string"),
            "member_class" => f.member_class = self.path(c, "`member_class` is not a string"),
            "package" => f.package = self.path(c, "`package` is not a string"),
            "source" => f.source = self.whole_path(c, "`source` is not a string", &mut cut.source),
            "full_path" => {
                f.full_path = self.whole_path(c, "`full_path` is not a string", &mut cut.full_path)
            }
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
        let mut causes: Vec<Exception> = Vec::new();
        if self.open(c, Kind::Array, "`causes` is not an array") {
            c.array(|c| {
                if !self.open(c, Kind::Object, "a cause is not an object") {
                    return;
                }
                // The root is the first level.
                if !self.take_node(causes.len() + 2) {
                    if let Some(last) = causes.last_mut() {
                        last.cause_dropped = true;
                    }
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

    /// The first [`MAX_THREADS`], with the raising and the calling thread
    /// wherever they are. Also the number of those left out.
    fn threads(&mut self, c: &mut Cursor<'_>, raising: Option<u64>) -> (Vec<Thread>, usize) {
        let mut threads: Vec<Thread> = Vec::new();
        // The number each thread gave itself, if it did.
        let mut numbers: Vec<Option<u32>> = Vec::new();
        let mut dropped = 0;
        if !self.open(c, Kind::Array, "`threads` is not an array") {
            return (threads, dropped);
        }
        let calling = self.calling_thread;
        let special = |id: Option<u64>| id.is_some() && (id == raising || id == calling);
        c.array(|c| {
            if c.kind() == Kind::Null {
                return c.skip();
            }
            let full = threads.len() >= MAX_THREADS;
            if full {
                let id = own_id(c.clone());
                let wanted = special(id) && threads.iter().all(|t| t.id != id);
                self.lose("more threads than are kept");
                dropped += 1;
                if !wanted {
                    return c.skip();
                }
                // The last of the others makes room, or else a repeat of one
                // of the two: there are only two ids to be special.
                let spare = threads.iter().rposition(|t| !special(t.id)).or_else(|| {
                    (1..threads.len())
                        .rev()
                        .find(|&i| threads[..i].iter().any(|t| t.id == threads[i].id))
                });
                if let Some(at) = spare {
                    threads.remove(at);
                    numbers.remove(at);
                }
            }
            if !self.open(c, Kind::Object, "a thread is not an object") {
                return;
            }
            let mut t = Thread::default();
            let mut number = None;
            let (mut cut, mut said) = (0, None);
            c.object(|c, key| match key {
                "number" => number = self.int(c, "a thread `number` is not a number"),
                "id" => t.id = self.int(c, "a thread `id` is not a thread id"),
                "runtime_id" => t.runtime_id = self.id(c, "`runtime_id` is not an id"),
                "name" => t.name = self.ident(c, "a thread `name` is not a short string"),
                "state" => t.state = self.ident(c, "a thread `state` is not a short string"),
                "frames" => (t.frames, cut) = self.frames(c, Shape::Structured),
                "frames_dropped" => said = self.dropped(c),
                _ => c.skip(),
            });
            t.frames_dropped = add_dropped(said, cut);
            threads.push(t);
            numbers.push(number);
        });
        self.number(&mut threads, &numbers);
        (threads, dropped)
    }

    /// Give every thread a number of its own: the one it gave, unless another
    /// came first with it.
    fn number(&mut self, threads: &mut [Thread], numbers: &[Option<u32>]) {
        let mut taken = BTreeSet::new();
        let mut unnumbered = Vec::new();
        for (t, number) in threads.iter_mut().zip(numbers) {
            match number {
                Some(n) if taken.insert(*n) => t.number = *n,
                other => {
                    if other.is_some() {
                        self.lose("two threads with one number");
                    }
                    unnumbered.push(t);
                }
            }
        }
        let mut next = 0;
        for t in unnumbered {
            while !taken.insert(next) {
                next += 1;
            }
            t.number = next;
        }
    }

    fn report(&mut self, c: &mut Cursor<'_>) -> ReportSettings {
        let mut report = ReportSettings::default();
        if !self.map(c, "`report` is not an object") {
            return report;
        }
        c.object(|c, key| match key {
            "summary" => {
                report.summary = self
                    .text(c, SUMMARY, "`summary` is not a short string")
                    .filter(|s| !s.is_empty())
            }
            "user_identifier" => {
                // Cut, it could name somebody else.
                let what = "`user_identifier` is not a short string";
                report.user_identifier = None;
                if self.open(c, Kind::String, what) {
                    let (id, cut) = c.string(Cap::Bytes(MAX_ATTRIBUTE_VALUE));
                    if cut {
                        self.lose(what);
                    } else {
                        report.user_identifier = Some(id).filter(|id| !id.is_empty());
                    }
                }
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
                        if c.kind() == Kind::Null {
                            c.skip();
                        } else if report.labels.len() == MAX_LABELS {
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

    /// Attributes, with the limits the C interface puts on them: a value that
    /// does not fit is left out, and an object or an array is kept as its text.
    fn attributes(&mut self, c: &mut Cursor<'_>, report: &mut ReportSettings) {
        report.attributes.clear();
        if !self.map(c, "`attributes` is not an object") {
            return;
        }
        let mut total = 0;
        c.members(Cap::Bytes(MAX_ATTRIBUTE_VALUE), |c, key, key_cut| {
            if key_cut {
                // A cut key could be taken for another one.
                self.lose("an attribute over the limits");
                return c.skip();
            }
            if c.kind() == Kind::Null {
                if let Some(old) = report.attributes.remove(key) {
                    total -= key.len() + size_of_value(&old);
                }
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
                Kind::Null => None,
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

/// The thread id that starts here, if it is one.
fn thread_id(c: &mut Cursor<'_>) -> Option<u64> {
    match c.kind() {
        Kind::Number => std::str::from_utf8(c.raw()).ok()?.parse().ok(),
        _ => {
            c.skip();
            None
        }
    }
}

/// The `id` of the thread object that starts here.
fn own_id(mut c: Cursor<'_>) -> Option<u64> {
    let mut id = None;
    if c.kind() == Kind::Object {
        c.object(|c, key| match key {
            "id" => id = thread_id(c),
            _ => c.skip(),
        });
    }
    id
}

/// The host's count of cut frames and the reader's.
fn add_dropped(host: Option<i64>, here: usize) -> i64 {
    match host {
        Some(-1) => -1,
        host => host.unwrap_or(0).saturating_add(here as i64),
    }
}

/// Whether the array that starts here holds an object.
fn has_object(mut c: Cursor<'_>) -> bool {
    let mut found = false;
    c.array(|c| {
        found |= c.kind() == Kind::Object;
        c.skip();
    });
    found
}

fn is_empty_array(raw: &[u8]) -> bool {
    raw.iter()
        .all(|b| matches!(b, b'[' | b']' | b' ' | b'\t' | b'\r' | b'\n'))
        && raw.iter().filter(|b| **b == b'[').count() == 1
}

fn size_of_value(value: &Value) -> usize {
    match value {
        Value::String(s) => s.len(),
        other => other.to_string().len(),
    }
}

/// Which of a frame's paths did not fit.
#[derive(Default)]
struct Cut {
    source: bool,
    full_path: bool,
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
