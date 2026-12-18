//! The on-disk crash evidence contract of the Bugsee Rust SDK.
//!
//! Everything a writer of crash evidence (the in-process handler, and later a
//! separate monitor or helper) and the recovery reader must agree on lives here,
//! defined once:
//!
//! - [`layout`]: file and directory names;
//! - [`parse`]: the readers of `crash_info.bgsfile` and `crash_modules.bgsfile`;
//! - [`format`]: their renderers, `core`-only and allocation-free so the crash
//!   handler can use them;
//! - [`signal`]: the signal vocabulary, including the Windows exception mapping.
//!
//! The crate depends on no other `bugsee-*` crate and contains no `unsafe` code.

#![forbid(unsafe_code)]

pub mod format;
pub mod layout;
pub mod parse;
pub mod signal;
