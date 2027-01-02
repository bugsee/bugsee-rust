//
//  lib.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Core capture, persistence, and export engine for the Bugsee Rust SDK.
//!
//! This crate is pure `std` with no host-integration dependencies. It owns the
//! wire-format data model, the disk-backed capture window, report export, the
//! report-bundle ZIP writer, crash-signature computation, and the transport
//! contract. Higher layers (`bugsee`, `bugsee-panic`, integrations) build on it.
//!
//! See `DESIGN.md` at the repository root for the full architecture.

#![forbid(unsafe_op_in_unsafe_fn)]

pub mod bundle;
pub mod capture;
pub mod claim;
pub mod context;
pub mod crash_flush;
pub mod early;
pub mod errors;
pub mod fork;
#[doc(hidden)]
pub mod health;
#[doc(hidden)]
pub mod main_thread;
pub mod model;
pub mod origin;
pub mod panic_info;
pub(crate) mod process;
pub mod queue;
pub mod ratelimit;
pub mod record_queue;
pub mod recovery;
pub mod reporting;
pub mod runtime;
pub mod scrub;
pub mod session;
pub mod signature;
pub mod thread;
pub mod transport;
pub mod util;
#[cfg(windows)]
mod win32;

/// The on-disk names and path helpers of the crash evidence, defined once in
/// `bugsee-evidence` (`GenerationId` is the type of a generation's id).
pub use bugsee_evidence::layout;
pub use model::{
    entry::{
        Breadcrumb, CaptureEntry, EventEntry, LogEntry, NetworkEntry, SystemEvent, TraceEntry,
    },
    enums::{BreadcrumbLevel, IssueType, LogLevel, LogSource, NetworkStage, Severity, TriggerType},
    envelope::Envelope,
    environment::Environment,
    perf::{Span, Status, Transaction},
    report::{FileDescriptor, IssueRequest, Manifest, Source, TimeWindow},
    scope::Scope,
};
pub use record_queue::{Record, RecordData, RecordOutcome, RecordQueue, RecordStats};
pub use reporting::{AssembledReport, ReportMeta};
pub use runtime::{Recorder, RecorderConfig, RecorderHandle, SnapshotHandle, TelemetrySampler};
pub use transport::{deliver, MockTransport, Transport, TransportError};
