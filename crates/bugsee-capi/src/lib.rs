//! The C interface of the Bugsee SDK, the library `libbugseesdk`.
//!
//! The contract is `include/bugsee.h`, with `include/bugsee.cdef.h` (its
//! declarations without macros, for loaders that parse C) and `bugsee.exports`
//! (the names the library exports, one per line). They are written by hand and
//! checked, not generated: `scripts/capi-check.sh` compares them with each other
//! and with the functions defined here, and `scripts/capi-build.sh` builds the
//! shipped files and compares the names they really export.
//!
//! Every function of the header is defined, with the type the header declares.
//! The ones that are not implemented yet answer `UNSUPPORTED`, and
//! `bugsee_has_capability` says so.
//!
//! No panic crosses the boundary: the bodies of the functions that do anything run
//! under `guard`, which turns a panic into `PANIC` (or the neutral value) and records
//! a message for `bugsee_last_error`. The few that only return a constant need none.

mod error;
mod exports;
mod guard;
mod info;
mod old_glibc;
mod out;
mod types;

pub use exports::*;
pub use info::*;
pub use types::*;
