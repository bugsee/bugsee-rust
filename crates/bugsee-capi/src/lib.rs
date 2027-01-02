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
//! Implemented are the options (keyed setters over the option keys of the
//! header), the lifecycle calls, the user identifier and attributes, and the
//! queries about the SDK. The rest answer `UNSUPPORTED`, and
//! `bugsee_has_capability` says what there is.
//!
//! No panic crosses the boundary: the bodies of the functions that do anything run
//! under `guard`, which turns a panic into `PANIC` (or the neutral value) and records
//! a message for `bugsee_last_error`. The few that only return a constant need none.

mod error;
mod exports;
mod guard;
mod handles;
mod info;
mod lifecycle;
mod options;
mod out;
mod pin;
mod registry;
mod scope;
mod status;
mod text;
mod types;

pub use exports::*;
pub use info::*;
pub use lifecycle::*;
pub use scope::*;
pub use status::*;
pub use types::*;
