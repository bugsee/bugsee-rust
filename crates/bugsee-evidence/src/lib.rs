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
//! - [`signal`]: the signal vocabulary, including the Windows exception mapping;
//! - [`lock`]: the cross-process claim primitive (OS byte-range locks).
//!
//! The crate depends on no other `bugsee-*` crate and contains `unsafe` only in [`lock`].

#![deny(unsafe_code)]

pub mod format;
pub mod layout;
// The one `unsafe` module: OS lock FFI and the fork-safe registry. Every `unsafe`
// block in it carries a `// SAFETY:` comment.
#[allow(unsafe_code)]
pub mod lock;
pub mod parse;
pub mod signal;
