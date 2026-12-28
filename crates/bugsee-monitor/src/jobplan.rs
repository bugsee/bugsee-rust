//
//  jobplan.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! What to do about the Windows job object the host may already run in.
//!
//! A host inside a job (a service manager, a test harness, a container, a
//! launcher that kills its children with it) hands that job to every process it
//! starts, the monitor included. A job with `KILL_ON_JOB_CLOSE` ends all its
//! processes the moment its last handle closes, which is usually the moment the
//! host dies: a monitor inside it would die with the host and record nothing. The
//! decision is kept apart from the system calls so that it can be tested
//! everywhere.
//!
//! * Not in a job: nothing to do.
//! * The job allows breakaway (`JOB_OBJECT_LIMIT_BREAKAWAY_OK`): the job's owner
//!   has said a child may leave it, and the monitor asks to
//!   (`CREATE_BREAKAWAY_FROM_JOB`), so it survives the host's job.
//! * The job lets children out silently (`SILENT_BREAKAWAY_OK`): the monitor is
//!   outside it already.
//! * The job's limits are unknown (they could not be read): ask to break away and,
//!   if the system refuses, go on inside the job.
//! * The job forbids breakaway and kills on close: a monitor started inside it
//!   would die together with the host, so none is started and the host keeps its
//!   in-process handler. The monitor never breaks out of a job that forbids it.
//! * The job forbids breakaway and does not kill on close (limits on memory or
//!   CPU, accounting): the monitor stays inside, which is harmless.

#![forbid(unsafe_code)]

/// `JOB_OBJECT_LIMIT_BREAKAWAY_OK`.
pub(crate) const LIMIT_BREAKAWAY_OK: u32 = 0x0800;
/// `JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK`.
pub(crate) const LIMIT_SILENT_BREAKAWAY_OK: u32 = 0x1000;
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
pub(crate) const LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;

/// How the monitor is to be created relative to the host's job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) enum JobPlan {
    /// The host is in no job, or its job lets children out silently.
    Outside,
    /// Ask to break away from the host's job; it said it allows it.
    Breakaway,
    /// Ask to break away, and stay in the job if the system refuses.
    TryBreakaway,
    /// Stay in the host's job: it does not end its processes on close.
    StayInJob,
    /// Do not start a monitor: it would die with the host.
    Refuse,
}

/// The plan for a host that is (`in_job`) or is not in a job whose limit flags are
/// `limit_flags` (`None` when they could not be read).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn plan(in_job: bool, limit_flags: Option<u32>) -> JobPlan {
    if !in_job {
        return JobPlan::Outside;
    }
    let Some(flags) = limit_flags else {
        return JobPlan::TryBreakaway;
    };
    if flags & LIMIT_BREAKAWAY_OK != 0 {
        JobPlan::Breakaway
    } else if flags & LIMIT_SILENT_BREAKAWAY_OK != 0 {
        JobPlan::Outside
    } else if flags & LIMIT_KILL_ON_JOB_CLOSE != 0 {
        JobPlan::Refuse
    } else {
        JobPlan::StayInJob
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_plan_follows_what_the_hosts_job_allows() {
        assert_eq!(plan(false, None), JobPlan::Outside);
        assert_eq!(plan(false, Some(LIMIT_KILL_ON_JOB_CLOSE)), JobPlan::Outside);
        assert_eq!(plan(true, None), JobPlan::TryBreakaway);
        assert_eq!(
            plan(true, Some(LIMIT_KILL_ON_JOB_CLOSE | LIMIT_BREAKAWAY_OK)),
            JobPlan::Breakaway
        );
        assert_eq!(
            plan(
                true,
                Some(LIMIT_KILL_ON_JOB_CLOSE | LIMIT_SILENT_BREAKAWAY_OK)
            ),
            JobPlan::Outside
        );
        assert_eq!(plan(true, Some(LIMIT_KILL_ON_JOB_CLOSE)), JobPlan::Refuse);
        assert_eq!(plan(true, Some(0)), JobPlan::StayInJob);
    }
}
