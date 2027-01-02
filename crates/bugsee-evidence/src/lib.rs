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
//! - [`fatal`]: the stored evidence of a fatal report a host made;
//! - [`cxx`]: the names of C++ exception types, as the Windows runtime spells them;
//! - [`signal`]: the signal vocabulary, including the Windows exception mapping;
//! - [`lock`]: the cross-process claim primitive (OS byte-range locks);
//! - [`bootclock`]: a clock a wall-clock step cannot move, for the stall caps;
//! - [`store`]: the writers of the handshake files, the dump claim and the
//!   `dump-<claimant>/` staging.
//!
//! The crate depends on no other `bugsee-*` crate and contains `unsafe` only in
//! [`lock`] and [`bootclock`].

#![deny(unsafe_code)]

// `unsafe` for the clock calls only.
#[allow(unsafe_code)]
pub mod bootclock;
pub mod cxx;
pub mod fatal;
pub mod format;
pub mod layout;
// The one `unsafe` module: OS lock FFI and the fork-safe registry. Every `unsafe`
// block in it carries a `// SAFETY:` comment.
#[allow(unsafe_code)]
pub mod lock;
pub mod parse;
pub mod signal;
pub mod store;
