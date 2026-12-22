//
//  lib.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The out-of-process crash monitor of the Bugsee SDK.
//!
//! A small companion process outlives the host, so a crash that leaves the host
//! unable to write anything (a stack overflow, a corrupted heap, an `abort`)
//! can still be recorded. This crate holds the monitor's building blocks; the
//! host side reaches them through the `out-of-process` feature of the `bugsee`
//! crate.
//!
//! This first piece carries the parts every later piece builds on:
//!
//! * [`engine`]: the [`OopEngine`] contract a dump engine implements, the
//!   per-dump size cap with its over-cap behaviour, and the [`NoopEngine`] that
//!   writes nothing;
//! * [`platform`]: which targets can run a monitor at all. Every other target
//!   compiles as an unsupported stub.
//!
//! `unsafe` is confined to a small, named set of `sys` modules that arrive with
//! the spawn and endpoint code. Until then the whole crate is
//! `forbid(unsafe_code)`; a crate-level `forbid` cannot be relaxed per module, so
//! when the first `sys` module lands the attribute moves onto every other module,
//! which is what keeps the `unsafe` confined.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod engine;
pub mod platform;

pub use engine::{
    run_capped, CappedFile, DumpDest, DumpOutcome, DumpRequest, DumpSizeCap, EngineError,
    NoProgress, NoopEngine, OopEngine, Progress, DEFAULT_DUMP_SIZE_CAP,
};
pub use platform::{support, Support};
