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
//! processes the moment its last handle closes: when its owner closes it, which
//! may be the moment the host dies, and a monitor inside it would then die with
//! the host and record nothing. The decision is kept apart from the system calls
//! so that it can be tested everywhere.
//!
//! Only the host's own (innermost) job is looked at. With nested jobs a parent job
//! that forbids breakaway still holds the monitor, whatever the inner one allows;
//! that is the job's owner's rule and is not worked around.
//!
//! * Not in a job: nothing to do.
//! * The job allows breakaway (`JOB_OBJECT_LIMIT_BREAKAWAY_OK`): the job's owner
//!   has said a child may leave it, and the monitor asks to
//!   (`CREATE_BREAKAWAY_FROM_JOB`), so it survives the host's job.
//! * The job lets children out silently (`SILENT_BREAKAWAY_OK`): the monitor is
//!   outside it already.
//! * The job's limits are unknown (they could not be read): ask to break away and,
//!   if the system refuses, go on inside the job.
//! * The job forbids breakaway: the monitor stays inside and never breaks out of a
//!   job that forbids it. If that job kills on close, the monitor dies with the
//!   job, which is when the job's owner closes it: usually after the host's
//!   death (a build tool, a remote shell and a test harness keep a job over the
//!   processes they run, and cargo and OpenSSH do) but possibly with it, and then
//!   the host's in-process evidence is all there is, exactly as without a
//!   monitor. Refusing to start a monitor there would switch it off for all of
//!   those hosts to protect a case that costs nothing worse than a process.

#![forbid(unsafe_code)]

/// `JOB_OBJECT_LIMIT_BREAKAWAY_OK`.
pub(crate) const LIMIT_BREAKAWAY_OK: u32 = 0x0800;
/// `JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK`.
pub(crate) const LIMIT_SILENT_BREAKAWAY_OK: u32 = 0x1000;
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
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
    /// Stay in the host's job (it forbids breakaway).
    StayInJob,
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
        // Forbidden: the monitor stays inside, killing on close or not.
        assert_eq!(
            plan(true, Some(LIMIT_KILL_ON_JOB_CLOSE)),
            JobPlan::StayInJob
        );
        assert_eq!(plan(true, Some(0)), JobPlan::StayInJob);
    }
}
