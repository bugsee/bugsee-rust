//! The status values of the header, and the one way to answer with a failure.

use crate::error::set_last_error;
use crate::types::BugseeStatus;

macro_rules! statuses {
    ($($name:ident = $value:literal),* $(,)?) => {
        $(pub const $name: BugseeStatus = $value;)*
    };
}

statuses! {
    OK = 0,
    NOT_LAUNCHED = 1,
    NOOP = 2,
    ALREADY_LAUNCHED = 3,
    DEGRADED = 5,
    TRUNCATED = 7,
    INVALID_ARGUMENT = -1,
    INVALID_HANDLE = -2,
    INVALID_STATE = -3,
    ABI_MISMATCH = -4,
    UNSUPPORTED = -5,
    UNKNOWN_KEY = -6,
    TYPE_MISMATCH = -7,
    LIMIT_EXCEEDED = -8,
    TIMEOUT = -9,
    IO = -10,
    PANIC = -12,
    INTERNAL = -13,
}

/// A failure on its way out: the status and the message for `bugsee_last_error`.
#[derive(Debug)]
pub(crate) struct Fail {
    pub status: BugseeStatus,
    pub message: String,
}

impl Fail {
    pub fn new(status: BugseeStatus, message: impl Into<String>) -> Self {
        Fail {
            status,
            message: message.into(),
        }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(INVALID_ARGUMENT, message)
    }

    pub fn out_of_memory() -> Self {
        Self::new(INTERNAL, "out of memory")
    }
}

/// The status of a call: a failure records its message, prefixed with the
/// function's name, for the calling thread.
pub(crate) fn answer(function: &str, result: Result<BugseeStatus, Fail>) -> BugseeStatus {
    result.unwrap_or_else(|fail| {
        set_last_error(&format!("{function}: {}", fail.message));
        fail.status
    })
}
