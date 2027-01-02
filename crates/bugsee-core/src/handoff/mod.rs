//
//  mod.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The exception handoff: the JSON document in which another language's runtime
//! describes an error, the model it fills, and its readers.
//!
//! - [`read_error`] and [`read_fatal`]: the tolerant reader, of a document for
//!   an error the host caught and for one about to end its process;
//! - [`read_stored`]: the same, of the evidence a fatal report left behind
//!   ([`bugsee_evidence::fatal`]);
//! - [`flat`]: the strict reader of the older flat shape.
//!
//! Reading is tolerant: a field that is wrong costs that field and not the
//! report, and [`ReadStatus`] says what happened. The input is untrusted:
//! nothing here panics, recursion is bounded by the schema and memory by the
//! input and the limits below.
//!
//! Keys the model has no field for are ignored, so the reader can learn new
//! ones without refusing a document written for a newer SDK. The exception is
//! the flat shape's members beside an `exception`, and `causes` inside one:
//! they are not read either, and one that holds something is reported as a
//! loss. Among those not read yet are:
//!
//! - of the document: `modules`, `signature`, `exit_code`;
//! - of an exception: `thread`, `location`, `user_info`, `suppressed`,
//!   `original_stack_trace`, `frames_dropped_at`;
//! - of a thread: `queue`, `priority`, `lock_owner`, `frames_dropped_at`;
//! - of a frame: `context`, `variables` and what refers into `modules`.

use serde_json::{Map, Value};

use crate::model::enums::Severity;

pub mod flat;
mod json;
mod read;
mod stored;

pub use read::{read_error, read_fatal};
pub use stored::{read_stored, StoredFatal};

/// Largest document [`read_error`] accepts.
pub const MAX_ERROR_DOCUMENT: usize = 1 << 20;
/// Frames kept of one stack (the innermost).
pub const MAX_FRAMES: usize = 512;
/// Levels of exceptions, the root included.
pub const MAX_EXCEPTION_DEPTH: usize = 10;
/// Exceptions in one document, the root included. They are taken in this order:
/// an exception's first aggregate sibling is set aside, then its cause chain is
/// read, then the sibling and the others.
pub const MAX_EXCEPTIONS: usize = 32;
/// Siblings of one aggregate.
pub const MAX_AGGREGATE: usize = 10;
/// Threads kept.
pub const MAX_THREADS: usize = 256;
/// Labels kept of the `report` object.
pub const MAX_LABELS: usize = 64;
/// Bytes in one attribute value (and in one attribute key).
pub const MAX_ATTRIBUTE_VALUE: usize = 1024;
/// Bytes in the keys and values of all attributes together.
pub const MAX_ATTRIBUTES_TOTAL: usize = 25600;

/// What became of a document. Every value means a report can be filed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReadStatus {
    /// Read as given.
    Ok,
    /// Read, but something was dropped, cut or replaced. Text that was only
    /// made valid Unicode does not count: the host could not have done better.
    Degraded,
    /// Not a JSON object: filed as an error named `Error` with the text.
    Fallback,
}

/// Why [`read_error`] gave no report.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Over [`MAX_ERROR_DOCUMENT`] bytes.
    TooLarge,
    /// `"handled": false`: the caller wanted the fatal report.
    Unhandled,
}

/// What the reader is told by its caller, apart from the document.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct ReadContext<'a> {
    /// The host's language, for a document that names none.
    pub language: Option<&'a str>,
    /// The OS id of the thread that handed the document over. A thread with it
    /// is kept however many are listed.
    pub calling_thread: Option<u64>,
}

impl<'a> ReadContext<'a> {
    pub fn new(language: Option<&'a str>, calling_thread: Option<u64>) -> Self {
        ReadContext {
            language,
            calling_thread,
        }
    }
}

/// A document, read.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub struct Reading {
    pub status: ReadStatus,
    /// The first thing that was lost; `None` when `status` is `Ok`.
    pub note: Option<&'static str>,
    pub handoff: Handoff,
}

/// What a document says.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Handoff {
    pub exception: Exception,
    /// When the runtime raised or caught the error, epoch milliseconds.
    pub timestamp_ms: Option<i64>,
    pub domain: Option<String>,
    /// The OS id of the thread the runtime raised it on.
    pub os_thread_id: Option<u64>,
    pub threads: Vec<Thread>,
    /// Threads that were not kept. The one `os_thread_id` names and the calling
    /// one are always kept.
    pub threads_dropped: usize,
    /// Settings of this one report.
    pub report: ReportSettings,
}

/// One exception and those chained to it.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Exception {
    /// `None` on a cause or a sibling means its parent's.
    pub language: Option<String>,
    /// Like `language`.
    pub runtime: Option<String>,
    /// Never empty.
    pub name: String,
    pub reason: String,
    pub mechanism: Option<String>,
    /// No application code caught it. Root only.
    pub uncaught: Option<bool>,
    /// How a cause relates to its parent.
    pub relation: Option<String>,
    pub runtime_thread: Option<RuntimeThread>,
    /// Innermost first.
    pub frames: Vec<Frame>,
    /// Frames cut from `frames`, by the host or over [`MAX_FRAMES`]; `-1` when
    /// the host does not know how many.
    pub frames_dropped: i64,
    pub cause: Option<Box<Exception>>,
    /// There is a cause that was not kept.
    pub cause_dropped: bool,
    /// The siblings an aggregate holds.
    pub aggregate: Vec<Exception>,
    /// Siblings that were not kept, by the host or by the limits.
    pub aggregate_dropped: usize,
}

/// A thread as the runtime knows it.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RuntimeThread {
    pub name: Option<String>,
    /// A number or a string.
    pub id: Option<Value>,
}

/// One stack frame.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    /// The frame as one line: as given, else built from the fields. Empty only
    /// for a marker frame that has none.
    pub trace: String,
    pub member: Option<String>,
    pub member_class: Option<String>,
    /// The distribution the file belongs to.
    pub package: Option<String>,
    /// The file's base name.
    pub source: Option<String>,
    pub full_path: Option<String>,
    /// `-1` unknown, `-2` native.
    pub line: i64,
    pub column: Option<u32>,
    /// Application code; `true` unless the document says otherwise.
    pub in_app: bool,
    /// The binding's or the SDK's own plumbing.
    pub hidden: bool,
    /// Set on a frame that stands for something other than a call.
    pub kind: Option<String>,
}

/// A thread the runtime listed.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Thread {
    /// Its own: the one it gave, unless an earlier thread has it.
    pub number: u32,
    /// The OS thread id.
    pub id: Option<u64>,
    /// The runtime's own id: a number or a hex string.
    pub runtime_id: Option<Value>,
    pub name: Option<String>,
    pub state: Option<String>,
    pub frames: Vec<Frame>,
    /// As for an exception.
    pub frames_dropped: i64,
}

/// The `report` object: what the host set for this one report.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ReportSettings {
    pub summary: Option<String>,
    pub severity: Option<Severity>,
    pub labels: Vec<String>,
    /// Strings, numbers and booleans.
    pub attributes: Map<String, Value>,
    pub user_identifier: Option<String>,
}

#[cfg(test)]
mod tests;
