/*
 * bugsee.h - Bugsee Native C API, ABI 1.0 (DRAFT, not frozen)
 *
 * Copyright (c) 2026 Bugsee. All rights reserved.
 *
 * The stable C interface of Bugsee Native, the crash and error reporting core
 * that SDKs for C, C++ and interpreted languages are built on.
 *
 * ---------------------------------------------------------------------------
 * CONVENTIONS (they hold for every function unless its comment says otherwise)
 * ---------------------------------------------------------------------------
 *
 * Shape of the interface
 *   - Only scalars, pointers and opaque handles cross the boundary. No struct
 *     is passed or returned by value, no struct layout is public, there are
 *     no variadic functions, no bit-fields, no `long`, no `bool` and no enum
 *     types in signatures. Constants are anonymous enums of `int` values.
 *   - Every function and callback uses the C calling convention
 *     (BUGSEE_CALL: `__cdecl` on every Windows target, also where it is the
 *     only convention, so that a host compiled with another default still
 *     declares it; `cdecl` and `regparm(0)` on other 32-bit x86, so that a
 *     host built with -mregparm does not pass arguments in registers; nothing
 *     elsewhere).
 *   - Booleans are `int32_t`: 0 is false, anything else is true.
 *   - Times are `int64_t` milliseconds since the Unix epoch, UTC. 0 means
 *     "now, by the SDK's clock". Durations are `uint32_t` milliseconds.
 *
 * Text and bytes
 *   - Text, JSON text included, is a `const char *`; data that may be binary
 *     (a report document, a batch, a body, an attachment) is a `const void *`.
 *     No parameter is a pointer to `uint8_t` or `unsigned char`: some FFIs
 *     accept their native string only for `char *` and `void *`.
 *   - Text is passed as a pointer and a byte length; no terminator is needed
 *     and none is read. The length BUGSEE_NTS means "NUL-terminated: measure
 *     it yourself". It is accepted for every `const char *` parameter and for
 *     the documents of `bugsee_report_error` and `bugsee_report_fatal`, which
 *     are measured only up to their size limit; for any other `const void *`
 *     parameter it is BUGSEE_STATUS_INVALID_ARGUMENT. Nothing is ever read
 *     past the terminator of an NTS buffer.
 *   - Text is expected to be UTF-8 and is NEVER refused for not being so: each
 *     ill-formed sequence becomes U+FFFD, and so does an embedded NUL.
 *   - A file-system path is the exception: on Unix its bytes are used as they
 *     are; on Windows it is UTF-8 and is converted to UTF-16, and an unpaired
 *     surrogate encoded as in WTF-8 is accepted and becomes the matching
 *     UTF-16 unit, so that any file name can be given. A path that contains
 *     a NUL byte is BUGSEE_STATUS_INVALID_ARGUMENT. A path that is
 *     read back (an option value, BUGSEE_INFO_DATA_DIR) is copied out as text,
 *     so a Unix path that is not UTF-8 does not survive the round trip.
 *   - A NULL pointer means "absent" where a parameter is documented as
 *     optional (or as clearing or resetting something), whatever the length
 *     passed with it, BUGSEE_NTS included. Elsewhere a NULL pointer is
 *     BUGSEE_STATUS_INVALID_ARGUMENT, whatever the length, with two
 *     exceptions: the two report calls (`bugsee_report_error`,
 *     `bugsee_report_fatal`) take NULL with length 0 as an empty document, and
 *     the `body` of `bugsee_request_respond`, which is optional but where NULL
 *     with a non-zero length is INVALID_ARGUMENT (the request stays open).
 *
 * Ownership
 *   - Every input is BORROWED for the duration of the call. The SDK copies
 *     what it keeps and never holds a pointer into caller memory afterwards.
 *     The exceptions are the function pointer and the `user_data` of a
 *     callback registration, which must both stay valid for as long as the
 *     registration does (see Callbacks). The SDK never reads `user_data`: it
 *     is handed back as given, and may be NULL.
 *   - The SDK never returns memory the caller must free. Text comes back in
 *     one of two ways: a pointer to a static string that lives as long as the
 *     library is loaded, or a copy into a caller buffer (`buf`, `cap`,
 *     `out_len`): at most `cap` bytes are written including a terminating
 *     NUL, `*out_len` receives the full length without the NUL, and the status
 *     is BUGSEE_STATUS_TRUNCATED when it did not fit (text is then cut
 *     between two characters, never inside one; `bugsee_last_error`
 *     cuts the same way). `buf` may be NULL when
 *     `cap` is 0, to ask for the length. Every out-parameter that is not
 *     NULL is written on every return: with NULL, 0 or the empty string
 *     where the call has nothing to give (a failure, NOOP, NOT_LAUNCHED).
 *     In every such function a NULL
 *     `out_len`, or a NULL `buf` with a `cap` above 0, is
 *     BUGSEE_STATUS_INVALID_ARGUMENT, whether or not its comment lists it.
 *   - A handle (`BugseeOptions *`, `BugseeReport *`, `BugseeSpan *`,
 *     `BugseeEntry *`, `BugseeRequest *`) is owned
 *     by whoever its creating function says, and released only by the function
 *     named there. A handle is a token, not an address the caller may read.
 *     Report, span, entry and request handles are validated on every use, and no
 *     value passed as one causes undefined behaviour. A stale or released
 *     handle yields BUGSEE_STATUS_INVALID_HANDLE; so does a live handle of
 *     another of those four kinds (a span given where a report is
 *     expected), always; and
 *     so does a value that was never a handle, unless it happens to equal
 *     a live one. (The check is
 *     a counter kept with each handle: it can miss a stale handle only
 *     after very many later handles, at least 65536 on a 32-bit target and
 *     four thousand million elsewhere, have reused the same place.) A
 *     token is never a small number (it is at least 4096), and on a
 *     64-bit target its top 16 bits are not zero and bit 63 is clear (it stays
 *     positive as an int64_t), which keeps it out of
 *     the range a garbage collector takes for its heap; on a 32-bit
 *     target it may equal an address, so a host whose
 *     garbage collector scans pointers keeps handles in integer-typed
 *     fields. A
 *     handle the SDK lends to a callback dies when the callback's turn ends
 *     (the callback returns, unless it is a report handler returning
 *     BUGSEE_HANDLER_PENDING or a transport callback returning
 *     BUGSEE_TRANSPORT_PENDING for a SEND (for an UPLOAD or a LIST the handle
 *     dies at the return, whatever the value); a pending turn is completed; or
 *     the deadline passes) and is INVALID_HANDLE from
 *     then on. A handler that returned PENDING has returned: its thread is
 *     no longer inside a callback, and the pending turn ends only by
 *     `bugsee_report_handler_complete` (for a transport request,
 *     `bugsee_request_respond`), the deadline, or a stop or a shutdown (which
 *     waits for a running transport call 2 seconds at most, as a stop does). A function that takes a
 *     report or span handle does nothing for NULL and returns
 *     BUGSEE_STATUS_NOOP (a NULL entry or request handle is INVALID_HANDLE:
 *     both are lent by a callback and are never absent), so the code after a create or start that produced
 *     no handle (the SDK not launched, a feature off) needs no test. An
 *     options handle is plain memory: using it after `bugsee_options_free` is
 *     undefined, as with `free`.
 *
 * Status
 *   - 0 is success. A positive value is success with a note (the call did
 *     what it could, and the note says what that was). A negative value is
 *     failure. Test the sign: values this header does not list may appear in
 *     a newer library and follow the same rule. Numbers are never reused.
 *   - After a negative status, `bugsee_last_error` gives a message for humans
 *     (except after `bugsee_report_fatal`, which never sets it: the message is
 *     then whatever an earlier call left).
 *   - Where a function's comment lists what it returns, the list is of the
 *     statuses particular to it. Any function that returns a status may also
 *     return REENTRANT, PANIC and INTERNAL, and UNSUPPORTED where a build
 *     does not implement it (see Compatibility). The lists of
 *     `bugsee_report_fatal` and `bugsee_dispatch_wake` are complete but for
 *     UNSUPPORTED.
 *   - A selector this library does not know (a BUGSEE_INFO_*, BUGSEE_REPORT_*,
 *     BUGSEE_SPAN_* or BUGSEE_REQUEST_* value added by a later minor) is
 *     UNSUPPORTED, so that
 *     a binding can probe for it; INVALID_ARGUMENT is for a known selector
 *     used wrongly.
 *   - Bits this library does not know in a set of flags or a mask given to
 *     it (entry kinds, batch record flags, attachment flags, delete flags,
 *     crash signals) are ignored and the call goes on with the rest, so
 *     that a newer binding can talk to an older library. A later version
 *     that gives such a bit a meaning may refuse a value an older one
 *     accepted by ignoring the bit.
 *
 * Threads, signals, fork
 *   - Every function may be called from any thread at any time. One handle
 *     must not be used by two threads at once.
 *   - NO function may be called from a signal handler. Native crashes are
 *     captured by the SDK's own handlers; the host has nothing to call there.
 *   - From inside a Bugsee callback, on the callback's thread, only these may
 *     be called: the functions that return no status (`bugsee_abi_version`,
 *     `bugsee_version`, `bugsee_has_capability`, `bugsee_status_name`,
 *     `bugsee_last_error`, `bugsee_now_ms`, `bugsee_state`,
 *     `bugsee_log_enabled`); the options functions (`bugsee_options_new`,
 *     `_set_*`, `_get`, `_free`: plain memory that cannot recurse);
 *     `bugsee_dispatch_wake`;
 *     `bugsee_report_fatal`; `bugsee_transport_upload_finished`; the
 *     functions that act on the handle the callback was lent (named in each
 *     callback type's comment); and the
 *     TURN-ENDING calls: `bugsee_stop`, `bugsee_shutdown`, `bugsee_flush` and
 *     the five callback setters. A turn-ending call first ends the callback's
 *     turn as if its deadline had passed (the lent handle dies, the report
 *     goes on as it is, with the edits made so far) and then does its work.
 *     On an SDK thread (inside a DIRECT callback) these calls never wait for
 *     that thread itself: `bugsee_stop` and `bugsee_shutdown` let it end
 *     after the callback returns, and `bugsee_flush` does not wait and
 *     returns BUGSEE_STATUS_TIMEOUT if anything is still queued. That goes
 *     by the thread and not by the callback's turn: a pumping call made on
 *     an SDK thread never waits for that thread and never runs a polled
 *     callback there, also after the turn has ended or the deadline has
 *     passed. A
 *     turn-ending call made from inside a callback runs no callback itself,
 *     though `bugsee_flush`, `bugsee_shutdown` and `bugsee_stop` are pumping
 *     calls (the setters are not): one callback is not run inside another.
 *     It also ends the callback's turn, so that the thread counts as
 *     outside any callback from then on: a pumping call made after it from
 *     the same callback would run the next callback inside this one. A
 *     turn-ending call is therefore the last SDK call a callback makes.
 *     A callback thrown out of (a PHP engine fatal, a Perl `exit`) inside the
 *     pump of `bugsee_launch`, `bugsee_shutdown` or `bugsee_stop` leaves that
 *     call unfinished: the thread's next turn-ending call (or the deadline)
 *     ends the stale turn and then also completes a shutdown or stop, to
 *     ENDED or STOPPED, before its own work (a launch is already complete and
 *     stays LAUNCHED), and another thread treats the
 *     abandoned call as not running. PHP CLI hosts set `flush-at-exit` too.
 *     Every other call made inside a callback does nothing, consumes
 *     nothing and returns BUGSEE_STATUS_REENTRANT. A
 *     callback the host left without returning (see Callbacks) counts as
 *     running until its deadline passes or the thread makes a turn-ending
 *     call. The SDK cannot tell such a callback from a slow one, so both
 *     rules above end at the deadline: a callback still running then counts
 *     as outside any callback, its later calls are ordinary calls, and a
 *     pumping call it makes may run another callback inside it (on a host
 *     thread: an SDK thread runs no polled callback, as above). A callback
 *     that must not be re-entered returns before its deadline, or makes no
 *     pumping call after it.
 *   - The SDK's own threads block every signal but the synchronous faults
 *     (SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGTRAP, SIGSYS, SIGABRT) from their
 *     creation, so a signal sent to the process (SIGTERM, SIGINT, SIGQUIT,
 *     SIGCHLD, a timer) is never delivered on one of them: the host's
 *     handler, or its `sigwait`, gets it on a thread of the host's. A
 *     DIRECT callback runs on such a thread, with that mask: a program it
 *     starts inherits the mask unless the callback sets another for it, and
 *     a callback or a runtime it attaches the thread to that changes the
 *     mask undoes the promise until the callback returns, when the SDK
 *     sets its mask again.
 *   - No function exits the process, raises a signal, calls `exit`, throws, or
 *     unwinds into the caller. An internal failure is contained and returned
 *     as BUGSEE_STATUS_PANIC. No function aborts, with one exception the SDK
 *     cannot remove everywhere: when the process is out of memory, a call
 *     that has to allocate may abort. `bugsee_report_fatal` allocates nothing
 *     and is not subject to it.
 *   - After `fork()` the child keeps the parent's crash handlers and the place
 *     fatal evidence is written to, so a native crash or a
 *     `bugsee_report_fatal` in the child is recorded, as the child's, from its
 *     first instruction. Everything else (a session of its own, its threads)
 *     the child of a launched parent gets at its first call that records
 *     something, launches or flushes (not `bugsee_dispatch`, which waits as asked or for a wake and returns NOOP there); the child of a parent
 *     that had only started early stays as it is, recording nothing more,
 *     until it calls `bugsee_launch` itself; the same goes for the child of a
 *     parent whose session `bugsee_shutdown` had ended (state ENDED). The
 *     functions that return no status,
 *     `bugsee_dispatch_wake`, `bugsee_report_fatal`, the callback setters,
 *     `bugsee_set_termination_flush`, `bugsee_register_runtime`,
 *     `bugsee_set_crash_attachment`, `bugsee_transport_upload_finished`, the
 *     scope calls (user identifier and attributes: they change the child's
 *     own copy of what the host set, which a launch or a revival applies) and
 *     `bugsee_prepare_current_thread` never start it. Neither does
 *     `bugsee_stop` in a child that has no state of its own yet: there it ends
 *     the crash capture the child inherited, waits for no thread (the parent's
 *     threads do not exist here; like every retirement it waits, bounded, for
 *     in-flight writers, `dir_users` and `deaths_in_flight`, before it closes
 *     the inherited descriptor, which stays open if the wait runs out), and returns
 *     OK (a second stop there returns NOOP); `bugsee_shutdown` there has no session of the child's to end,
 *     changes nothing (capture stays armed) and returns NOT_LAUNCHED. No
 *     call in a child, and no exit hook of the SDK running
 *     in one, ever ends or marks a session of the parent's (a fork made
 *     inside a callback included: when the callback returns in the child,
 *     the pumping call that ran it returns BUGSEE_STATUS_INVALID_STATE and
 *     does nothing more; a DIRECT callback that forks must not return in
 *     the child but `exec` or `_exit` there, since it runs on an SDK thread
 *     that has nothing to return to: if it does return, the SDK ends the
 *     child with `_exit`, running no exit handler); the one thing a
 *     child writes into the parent's directory is its own fatal evidence,
 *     under its own process id (and, there too, the record of a crash
 *     attachment it registers and a small scope record of its own run, written
 *     by its first scope call from the copy it has then, and which its
 *     report takes in place of the session's persisted scope; a child that
 *     made no scope call has no such record, and its report takes the session's
 *     persisted scope, which is the parent's as of its last write, not as of
 *     the fork). The scope lock takes part in the fork protocol like every
 *     lock the child may need: taken before the fork, released in both. Every
 *     write a child makes through the inherited directory descriptor first
 *     checks that the descriptor is still the one recorded at start. A child forked while the parent was in the
 *     middle of a launch or a stop starts from a settled state: STOPPED
 *     after a stop, ENDED after a shutdown, and after a launch EARLY only if
 *     the store is armed AND the handler-install step has completed for the
 *     configured signal set (possibly empty, `capture.crash-signals: 0`), and
 *     no stop is noted (the noted stop is a bit of the state word, set by the
 *     same compare-and-swap as the stop's own), otherwise STOPPED (handlers
 *     are installed after the store, so a child forked between the two has a
 *     store and no handler, which would record nothing). A child that settles
 *     to STOPPED has no armed store, and for each crash signal the hook puts
 *     the recorded action back only where the action in force is the SDK's own
 *     handler; where a host handler was installed later and chains to ours,
 *     ours stays as a pass-through that does no SDK work (the store is retired)
 *     and passes the signal on, as after `bugsee_stop`. So: the SDK writes
 *     evidence exactly when the store is armed, and a child has its handlers
 *     installed whenever its store is armed. A crash handler left as a
 *     pass-through under a later host handler is flagged per signal and never
 *     installed over again (the install keeps the recorded previous action and
 *     arming the store makes the pass-through live), so that no cycle forms
 *     with a later handler whose own previous is ours; a nested entry of our
 *     crash handler for a signal restores the default and re-raises, it never
 *     chains again and never returns to the faulting instruction. The guard is a
 *     preallocated table of atomics keyed by OS thread id and signal, never a
 *     thread-local. An entry holds the stack pointer, whether it was taken on
 *     the alternate stack, and a depth count: a new entry on the same kind of
 *     stack and below the recorded stack pointer raises the depth by one,
 *     otherwise it starts again at 1; a normal return from the chained handler
 *     restores the previous entry; only a depth above 4 is nested, and taking
 *     the nested path clears the entry. So an earlier handler that faults
 *     again (SA_NODEFER) or chains back with a copy of the siginfo is cut
 *     after at most 5 entries (evidence is written once, by the first entry,
 *     not per entry), and an entry left by an earlier handler that leaves by
 *     `siglongjmp` never makes the next signal nested; the termination
 *     handler's guard is the same table and rule;
 *     the fork hook zeroes the table; a full table means "not registered",
 *     never "nested". A child forked at any point of a `bugsee_relaunch` is
 *     the child of a launched process, with the options that were in
 *     effect at that point.
 *     Report, span, entry and request handles made in the parent are invalid in
 *     the child. Callback registrations are kept, with two exceptions: a
 *     POLLED one that belongs to a thread other than the one that forked is
 *     cleared, and the polled ones that remain deliver nothing in the child
 *     until it makes a pumping call. A callback that was running on another
 *     thread when the process forked counts as ended in the child: no
 *     setter or stop there waits for it or returns TIMEOUT because of it.
 *
 * Lifecycle
 *   - Calls that record something (log, event, report, ...) before
 *     `bugsee_launch`, after `bugsee_stop` or after `bugsee_shutdown` do
 *     nothing and return BUGSEE_STATUS_NOT_LAUNCHED, which is a success. The
 *     scope calls (user identifier, attributes) are not among them: they work
 *     in every state (see Scope below).
 *   - `bugsee_shutdown` ends the session and leaves crash capture and the
 *     store of `bugsee_report_fatal` armed until the process is gone
 *     (BUGSEE_STATE_ENDED): the call for a runtime's exit hook. `bugsee_stop`
 *     is the call that also disarms them.
 *   - The library must stay loaded from the first call of any function that
 *     returns a status (`bugsee_report_fatal` and `bugsee_dispatch_wake`
 *     aside, which change nothing by themselves): do not unload it. (A handler, a thread or a
 *     registration of the SDK's may exist from then on.)
 *
 * Callbacks
 *   - `bugsee_report_fatal` never calls a callback, and none is ever called
 *     in a signal handler or from the SDK's exit hooks; the transport
 *     callback in particular is never called by them: the crash handler and
 *     `bugsee_report_fatal` never touch it, and no network request is made
 *     from them. Their evidence is sent by whichever pumping call builds it in
 *     this process (the exit hook's `bugsee_shutdown`, say) or by the next
 *     launch. (A DIRECT callback
 *     already running on an SDK thread may go on running while another
 *     thread is inside `bugsee_report_fatal`.)
 *   - The PUMPING CALLS are `bugsee_dispatch`, `bugsee_launch`,
 *     `bugsee_relaunch`, `bugsee_flush`, `bugsee_shutdown` and `bugsee_stop`.
 *     A polled transport request (`bugsee_set_transport`) is run only by
 *     `bugsee_dispatch`, `bugsee_flush` and `bugsee_shutdown`: the others
 *     either must not wait for the network or have nothing to send.
 *   - A callback registered as BUGSEE_CALLBACK_POLLED runs only on the thread
 *     that registered it, and only while that thread is inside a pumping
 *     call. This is the mode for interpreters and thread-affine runtimes. No
 *     other thread, the SDK's or another component's, ever runs it. The
 *     registration belongs to the thread, not to its id: once that thread
 *     has exited it is never delivered again, even to a later thread the OS
 *     gives the same id. Clear it before the thread ends.
 *   - A callback registered as BUGSEE_CALLBACK_POLLED_ANY runs inside a
 *     pumping call on whichever thread makes it. It is for a runtime
 *     whose code may be entered from any thread (one global lock that the
 *     callback takes), with a dedicated thread looping on `bugsee_dispatch`.
 *     Any component's pumping call may then run it, and wait for that lock
 *     inside it, with no deadline that frees the pumping thread: where
 *     another component of the process may pump on a thread that the
 *     runtime waits for with its lock held, register as
 *     BUGSEE_CALLBACK_POLLED from the pump thread instead.
 *   - A callback registered as BUGSEE_CALLBACK_DIRECT runs on an SDK thread
 *     (for an entry filter: the SDK thread that captured or queued the entry).
 *   - A polled callback that nobody comes to run does not hold the SDK up for
 *     long: see BUGSEE_OPTION_POLLED_CALLBACK_WAIT. The wait does not run
 *     while the one thread that could pick the callback up (for POLLED_ANY:
 *     every thread that is inside a pumping call at that moment, when there
 *     is one) is itself inside a callback of a pumping call, a
 *     transport request in particular: a host that is busy in its own HTTP
 *     client does not lose the report handlers behind it. A pumping call also
 *     runs the report handlers that are ready before it begins a transport
 *     request.
 *   - Every call of a callback, of any type, has a deadline: the time set
 *     with BUGSEE_OPTION_REPORT_HANDLER_TIMEOUT (less for a report recovered
 *     during launch; the notice of an abandoned request has 5 seconds). Past
 *     it the SDK goes on without the callback's
 *     answer, taken as 0 (for a RECOVERED report whose polled handler was not
 *     picked up: it stays queued and is offered again). A TRANSPORT call is the exception: its deadline is
 *     its request's own (BUGSEE_REQUEST_TIMEOUT is the host's budget, to which
 *     the SDK adds a grace of 5 seconds for a SEND before it gives up), and
 *     that deadline, not the handler timeout, is what ends the call's mark
 *     and the request's handle; a setter and a stop wait for a transport
 *     call that is running for 2 seconds at most (a setter then returns
 *     TIMEOUT: a call of the old callback is still running on another thread
 *     and its pointers must stay valid). An entry filter is the exception in one respect:
 *     it runs synchronously, so the thread it runs on waits for it to
 *     return, and the deadline bounds what others wait for it (a setter,
 *     a stop) and how long an abandoned call counts as running. The answer
 *     of a filter that returns after its deadline is taken as 0 all the
 *     same, which drops the entry: its handle died at the deadline, so an
 *     edit it made after that was refused, and keeping the entry would
 *     record it unedited.
 *   - A setter called with a NULL function clears the registration and
 *     checks nothing but `slot` (the one exception is `bugsee_set_transport`,
 *     whose clear is refused with INVALID_STATE for a `user_data` that is not
 *     the registration's, and then leaves the old pointers in use): `mode`, `kinds` and `max_level` are ignored,
 *     so a clear cannot be refused for them. Clearing an entry filter clears
 *     it for every kind.
 *   - A callback must return normally. It must not throw, `longjmp` or unwind
 *     through the SDK, and a binding's trampoline must catch everything the
 *     host language can raise. A return value of 0 is always the neutral or
 *     fail-closed outcome, and a value a callback type does not name is
 *     read as 0. Do not rely on a host FFI to return 0 for a callback that
 *     failed: some return whatever the return register held.
 *   - The function pointer and `user_data` must both stay valid until the
 *     call that replaces or clears the registration has returned with a
 *     status other than BUGSEE_STATUS_TIMEOUT. The old callback is then not
 *     running and will not be called again, with one exception: when that
 *     call was made from inside the old callback itself, the pointers must
 *     stay valid until the callback has returned. (A callback the host
 *     left without returning has no frame to return to: nothing of it runs
 *     again, and its pointers may be freed once the call has returned.) A
 *     clear (NULL function,
 *     known slot; for the transport only one with the registration's own
 *     `user_data`) takes effect on every return, whatever the status. A
 *     replacement changes the registration only when the setter returns OK
 *     or TIMEOUT: on any other status the old registration stands, and its
 *     pointers stay in use. Once a setter has changed the registration it
 *     returns OK or TIMEOUT and nothing else: a failure inside it after
 *     that point is reported as TIMEOUT. TIMEOUT means the registration
 *     was changed while a call of the old callback was still running on
 *     another thread past its deadline: the old pointers must then stay valid
 *     for the life of the process. A host whose callback thunks die before
 *     the process does (closures of a per-request interpreter, an interpreter
 *     that finalises) must clear its registrations before they die.
 *   - There is one registration per slot and callback type in the process,
 *     not one per thread or per interpreter. In a process with several
 *     interpreters of one binding, exactly one of them registers. The same
 *     limit holds between two different components of a process: a setter
 *     replaces whatever is registered in the slot and does not say so, and
 *     a clear removes it whoever made it (the transport is the exception: see
 *     `bugsee_set_transport`). So only one component of a
 *     process may use a given slot and callback type; components that
 *     share a process must agree on which.
 *
 * Compatibility
 *   - Within ABI major 1 nothing is removed and no signature or constant
 *     changes; new functions, constants and option keys are added, and the
 *     minor number counts those additions. A function of this header that a
 *     build does not implement is still exported and returns
 *     BUGSEE_STATUS_UNSUPPORTED; `bugsee_has_capability` says so in advance.
 *     Entries marked [planned] below are in that state today. An option
 *     key marked [planned] that a build lacks is treated the same way: the
 *     typed setters return BUGSEE_STATUS_UNSUPPORTED for it, and
 *     `bugsee_options_set_json` skips and counts it. UNKNOWN_KEY is for a
 *     key the library does not know at all (a misspelt one, or one added
 *     by a version later than the library).
 *   - Two things stay as they are in every later major, so that a caller
 *     built for another major can find that out and can still report its
 *     own death: `bugsee_abi_version` (its name, its signature and the
 *     meaning of its value), which is therefore the first call a binding
 *     makes and, `bugsee_report_fatal` apart, the only one it makes to a
 *     library of another major; and `bugsee_report_fatal`, which a binding
 *     that has refused such a library may still call to report its death. The ABI_MISMATCH of `bugsee_options_new` is a
 *     second check within what the library can still read, not a
 *     substitute for the first.
 *   - A program that LINKS to the library, as C and C++ programs do, needs a
 *     library whose minor is at least that of the newest function it
 *     references: the loader resolves every reference before any code runs
 *     (on Mach-O only for a program built with chained fixups or linked to
 *     bind at load; one that binds lazily starts, and fails at its first
 *     call of the missing function), so a run-time version test comes too
 *     late. Such a program is built
 *     against the header of the oldest library it must run with, or looks
 *     newer functions up by name at run time. A caller that binds by name
 *     (an FFI) tests `bugsee_abi_version` before it binds a newer function.
 *   - BUGSEE_ABI_MAJOR, BUGSEE_ABI_MINOR and BUGSEE_ABI_VERSION are plain
 *     integer macros and may be used in `#if`.
 *
 * FFI declaration files
 *   - Preprocessing this header with BUGSEE_CDEF defined (`cc -E -P
 *     -DBUGSEE_CDEF bugsee.h`) yields plain declarations with no macros, no
 *     includes and no attributes, for FFI loaders that take C declarations.
 *     The option keys and BUGSEE_NTS are macros and do not survive that step;
 *     such a binding defines them in its own language. The ABI numbers appear
 *     there as enumerators.
 */

#ifndef BUGSEE_H
#define BUGSEE_H

#ifndef BUGSEE_CDEF
#include <stddef.h>
#include <stdint.h>
#endif

/* ---- Decoration ---------------------------------------------------------- */

#if defined(BUGSEE_CDEF)
#  define BUGSEE_API
#  define BUGSEE_CALL
#elif defined(_WIN32)
#  if defined(BUGSEE_STATIC)
#    define BUGSEE_API
#  elif defined(BUGSEE_BUILDING)
#    define BUGSEE_API __declspec(dllexport)
#  else
#    define BUGSEE_API __declspec(dllimport)
#  endif
   /* Spelled out on every Windows target: it is the only convention on
      x64 and ARM64, but a host compiled with another default (/Gv) would
      otherwise declare these functions with that one and fail to link. */
#  if (defined(__GNUC__) || defined(__clang__)) && defined(__i386__)
     /* MinGW and clang for Windows accept -mregparm too: see below. */
#    define BUGSEE_CALL __attribute__((cdecl, regparm(0)))
#  else
#    define BUGSEE_CALL __cdecl
#  endif
#else
#  if defined(__GNUC__) || defined(__clang__)
#    if defined(BUGSEE_STATIC)
       /* Linked in statically: declare the SDK's symbols hidden. The
          declaration alone does not keep the library or program that embeds
          the SDK from re-exporting it (not for a function the embedder
          never references on ELF, and not at all on Mach-O), so the static
          object is shipped with its symbols already hidden; this keeps the
          declarations in step with it. */
#      define BUGSEE_API __attribute__((visibility("hidden")))
#    else
#      define BUGSEE_API __attribute__((visibility("default")))
#    endif
#    if defined(__i386__)
       /* `cdecl` alone does not cancel a host's -mregparm: the arguments
          would still travel in registers. `regparm(0)` does. */
#      define BUGSEE_CALL __attribute__((cdecl, regparm(0)))
#    else
#      define BUGSEE_CALL
#    endif
#  else
#    define BUGSEE_API
#    define BUGSEE_CALL
#  endif
#endif

/* BUGSEE_CALL for the type of a C++ lambda: where BUGSEE_CALL is a GNU
   attribute (32-bit x86) it is the same attribute, which a lambda accepts
   after its parameter list; under MSVC a calling-convention keyword is not
   accepted there, and a stateless lambda converts to any convention, so it
   is empty. */
#if !defined(BUGSEE_CDEF) && (defined(__GNUC__) || defined(__clang__)) && defined(__i386__)
#  define BUGSEE_LAMBDA_CALL __attribute__((cdecl, regparm(0)))
#else
#  define BUGSEE_LAMBDA_CALL
#endif

/* Marks a declaration that still works and has a replacement. Nothing in
   ABI 1.0 carries it. */
#if defined(BUGSEE_CDEF)
#  define BUGSEE_DEPRECATED(message)
#elif defined(__GNUC__) || defined(__clang__)
#  define BUGSEE_DEPRECATED(message) __attribute__((deprecated(message)))
#elif defined(_MSC_VER)
#  define BUGSEE_DEPRECATED(message) __declspec(deprecated(message))
#else
#  define BUGSEE_DEPRECATED(message)
#endif

/* Marks a function that is part of the library but not yet frozen: its
   declaration, its constants and its behaviour may change in an incompatible
   way until ABI 1.0 is released (the host transport is the only such part).
   From 1.0 on nothing carries it. It expands to BUGSEE_API, so a build does
   not change; it is for the reader and for a binding, which may refuse to
   wrap what is experimental. A library that has a function but not its
   promise says so with the capability, not with this marker. */
#define BUGSEE_EXPERIMENTAL BUGSEE_API

/* ---- Version ------------------------------------------------------------- */

/*
 * The ABI this header describes. The major number changes only when
 * something is removed or changed incompatibly; the minor number grows with
 * every addition. They are independent of the SDK's release version.
 */
#ifdef BUGSEE_CDEF
enum {
  BUGSEE_ABI_MAJOR = 1,
  BUGSEE_ABI_MINOR = 0,
  BUGSEE_ABI_VERSION = 0x00010000
};
#else
#define BUGSEE_ABI_MAJOR 1
#define BUGSEE_ABI_MINOR 0
/* (major << 16) | minor: the value `bugsee_abi_version` returns for this header. */
#define BUGSEE_ABI_VERSION 0x00010000
/* A length meaning "the text is NUL-terminated". */
#ifdef __cplusplus
#define BUGSEE_NTS (static_cast<size_t>(-1))
#else
#define BUGSEE_NTS ((size_t)-1)
#endif
/* Tests for a status value. */
#define BUGSEE_SUCCEEDED(status) ((status) >= 0)
#define BUGSEE_FAILED(status) ((status) < 0)
#endif

/* ---- Status -------------------------------------------------------------- */

/* The result of a call. See "Status" above. */
typedef int32_t BugseeStatus;

enum {
  /* Done. */
  BUGSEE_STATUS_OK = 0,

  /* Success with a note (positive). */

  /* Nothing was done because the SDK is not launched. */
  BUGSEE_STATUS_NOT_LAUNCHED = 1,
  /* Nothing needed doing: already in the requested state, or nothing to set
     up on this platform. */
  BUGSEE_STATUS_NOOP = 2,
  /* `bugsee_launch` found the SDK running (it waits for a launch another
     thread has in progress, to be sure); the running configuration stays
     and the options given were not applied. */
  BUGSEE_STATUS_ALREADY_LAUNCHED = 3,
  /* The call was valid and the item was not recorded: capture is paused, the
     item was filtered, sampled out or rate limited, or a queue was full. */
  BUGSEE_STATUS_DROPPED = 4,
  /* Recorded, with parts dropped, cut to a limit or repaired. Text that was
     merely converted from invalid UTF-8 does not count. */
  BUGSEE_STATUS_DEGRADED = 5,
  /* A report document could not be read as one and was filed as a bounded
     text fallback. */
  BUGSEE_STATUS_FALLBACK = 6,
  /* A copy into a caller buffer was cut to the buffer's size. */
  BUGSEE_STATUS_TRUNCATED = 7,

  /* Failure (negative). */

  /* An argument is NULL, malformed or out of range. */
  BUGSEE_STATUS_INVALID_ARGUMENT = -1,
  /* A handle is stale, released, or not one of this library's. */
  BUGSEE_STATUS_INVALID_HANDLE = -2,
  /* The call is not allowed in the SDK's current state. */
  BUGSEE_STATUS_INVALID_STATE = -3,
  /* The caller was built against another ABI major. */
  BUGSEE_STATUS_ABI_MISMATCH = -4,
  /* This build or platform does not implement the call. */
  BUGSEE_STATUS_UNSUPPORTED = -5,
  /* An option key this library does not know. */
  BUGSEE_STATUS_UNKNOWN_KEY = -6,
  /* An option value of the wrong type for its key. */
  BUGSEE_STATUS_TYPE_MISMATCH = -7,
  /* An input is over a documented limit (size or count). */
  BUGSEE_STATUS_LIMIT_EXCEEDED = -8,
  /* The wait ended before the work did. */
  BUGSEE_STATUS_TIMEOUT = -9,
  /* Storage failed: no writable data directory, disk full, a failed write. */
  BUGSEE_STATUS_IO = -10,
  /* Called from inside a Bugsee callback, where this call is not allowed. */
  BUGSEE_STATUS_REENTRANT = -11,
  /* An internal failure was contained at the boundary. */
  BUGSEE_STATUS_PANIC = -12,
  /* Any other internal error. */
  BUGSEE_STATUS_INTERNAL = -13
};

/* ---- Handles ------------------------------------------------------------- */

/* Launch options under construction. Made by `bugsee_options_new`, released
   by `bugsee_options_free`. Never consumed by a launch. */
typedef struct BugseeOptions BugseeOptions;

/* One report: either one the host is building (`bugsee_report_create`), or
   one the SDK lends to a report handler for the duration of the handler. */
typedef struct BugseeReport BugseeReport;

/* A performance span or transaction in progress. */
typedef struct BugseeSpan BugseeSpan;

/* A captured timeline entry lent to an entry filter for one call. */
typedef struct BugseeEntry BugseeEntry;

/* One request of the SDK for the host's transport (`bugsee_set_transport`),
   lent to the transport callback: a short API request to answer, a file to
   upload, or a question about uploads in progress. */
typedef struct BugseeRequest BugseeRequest;

/* ---- Constants ----------------------------------------------------------- */

/* SDK state, as `bugsee_state` returns it. */
enum {
  BUGSEE_STATE_STOPPED = 0,
  BUGSEE_STATE_LAUNCHING = 1,
  BUGSEE_STATE_LAUNCHED = 2,
  BUGSEE_STATE_STOPPING = 3,
  /* Crash capture is armed by `bugsee_start_early`; nothing else runs. */
  BUGSEE_STATE_EARLY = 4,
  /* The session was ended cleanly by `bugsee_shutdown` (or by the SDK's own
     exit hook) and nothing runs, but crash capture and the store of
     `bugsee_report_fatal` stay armed until the process is gone or
     `bugsee_stop` disarms them. A launch from here begins a new session. */
  BUGSEE_STATE_ENDED = 5
};

/* Log levels. */
enum {
  BUGSEE_LEVEL_ERROR = 1,
  BUGSEE_LEVEL_WARNING = 2,
  BUGSEE_LEVEL_INFO = 3,
  BUGSEE_LEVEL_DEBUG = 4,
  BUGSEE_LEVEL_VERBOSE = 5
};

/* Where a log line came from (`bugsee_log_from`). */
enum {
  BUGSEE_LOG_SOURCE_UNKNOWN = 0,
  BUGSEE_LOG_SOURCE_STDOUT = 1,
  BUGSEE_LOG_SOURCE_STDERR = 2,
  /* The platform's log stream (the system log, a journal). */
  BUGSEE_LOG_SOURCE_PLATFORM = 3,
  /* A line the application logged through the SDK: what `bugsee_log` records. */
  BUGSEE_LOG_SOURCE_SDK_API = 4,
  BUGSEE_LOG_SOURCE_WEBVIEW = 5,
  /* Anything else a binding forwards: a logging framework, a console. */
  BUGSEE_LOG_SOURCE_CUSTOM = 98
  /* 99 is the SDK's own diagnostics and cannot be given by a host. A value
     this library does not know (99 included, or one a later minor adds) is
     recorded as UNKNOWN and the call returns OK, in `bugsee_log_from` and in
     a batch record alike, so a newer binding loses no line on an older
     library. */
};

/* Breadcrumb levels. Note that they ascend with severity, the opposite of
   the log levels. */
enum {
  BUGSEE_BREADCRUMB_DEBUG = 1,
  BUGSEE_BREADCRUMB_INFO = 2,
  BUGSEE_BREADCRUMB_WARNING = 3,
  BUGSEE_BREADCRUMB_ERROR = 4,
  BUGSEE_BREADCRUMB_FATAL = 5
};

/* Report severity. */
enum {
  BUGSEE_SEVERITY_LOW = 1,
  BUGSEE_SEVERITY_MEDIUM = 2,
  BUGSEE_SEVERITY_HIGH = 3,
  BUGSEE_SEVERITY_CRITICAL = 4,
  BUGSEE_SEVERITY_BLOCKER = 5
};

/* How the bytes of a value are to be read (attributes, traces, span data). */
enum {
  /* The bytes are text; the value is that string. */
  BUGSEE_VALUE_TEXT = 1,
  /* The bytes are one JSON value: a number, string, boolean, null, array or
     object. Bytes that are not JSON are stored as text. */
  BUGSEE_VALUE_JSON = 2
};

/* Timeline entry kinds: the `kind` an entry filter receives and the `kind`
   byte of a batch record. In the `kinds` mask of `bugsee_set_entry_filter`
   kind K is the bit (1u << K). Kinds are numbered 1 to 31. */
enum {
  BUGSEE_ENTRY_LOG = 1,
  BUGSEE_ENTRY_EVENT = 2,
  BUGSEE_ENTRY_TRACE = 3,
  BUGSEE_ENTRY_BREADCRUMB = 4,
  BUGSEE_ENTRY_NETWORK = 5
};

/* Flags of a batch record (`bugsee_capture_batch`). */
enum {
  /* Run the entry filters on this record, which the host did not filter. */
  BUGSEE_ENTRY_FLAG_FILTER = 1
};

/* Native crash kinds, for the option BUGSEE_OPTION_CRASH_SIGNALS. The names
   are those of Unix signals. On Windows a kind stands for the exception
   codes of its class (the comments below name the main ones, not all), and
   an unhandled exception that belongs to no class, an unhandled C++
   exception for one, is captured whenever any kind is selected; on Unix
   such an exception ends in SIGABRT and goes by that kind. */
enum {
  BUGSEE_CRASH_SIGNAL_NONE = 0,
  /* SIGABRT; on Windows the C runtime's abort, invalid-parameter and
     pure-call paths, and heap corruption. The first three are hooks of one
     C runtime: they cover code that uses the same shared C runtime as the
     SDK, and a host with a static or a different one is not covered for
     them. Heap corruption is caught anywhere in the process. */
  BUGSEE_CRASH_SIGNAL_ABRT = 1,
  /* SIGSEGV; on Windows access violations and stack overflow. */
  BUGSEE_CRASH_SIGNAL_SEGV = 2,
  /* SIGBUS. On Apple platforms memory-protection faults arrive as SIGBUS, so
     select SEGV and BUS together there. */
  BUGSEE_CRASH_SIGNAL_BUS = 4,
  BUGSEE_CRASH_SIGNAL_ILL = 8,
  BUGSEE_CRASH_SIGNAL_FPE = 16,
  BUGSEE_CRASH_SIGNAL_TRAP = 32,
  /* SIGSYS (Unix; part of the default set). Left alone where the process
     ignores the signal, and never installed over a handler the process
     already has for it, except the platform's own crash dumper. */
  BUGSEE_CRASH_SIGNAL_SYS = 64,
  /* "The SDK chooses": the six kinds above and SYS. It stands alone: a value
     that combines it with a kind this header names is refused
     (INVALID_ARGUMENT; skipped by `bugsee_options_set_json`), because such a
     value would be ambiguous. To add a kind to
     the defaults, write BUGSEE_CRASH_SIGNAL_ALL | the kind. */
  BUGSEE_CRASH_SIGNAL_DEFAULT = 128,
  /* SIGQUIT (Unix; opt in, not in the default set). Left alone where the
     process ignores the signal; no effect where the platform runtime owns
     it. */
  BUGSEE_CRASH_SIGNAL_QUIT = 256,
  /* SIGPIPE (Unix; opt in, not in the default set). Left alone where the
     process ignores the signal, which many runtimes arrange at start-up. */
  BUGSEE_CRASH_SIGNAL_PIPE = 512,
  /* The six fault kinds and SYS: 0x7F. The opt-in kinds (QUIT, PIPE) are
     not in it, and neither is a kind added later: add those with `|`. */
  BUGSEE_CRASH_SIGNAL_ALL = 0x7F
};

/* Storage flags, from `bugsee_storage_status`. Ignore bits not listed. */
enum {
  /* State is kept on disk (clear: memory only, nothing survives the process). */
  BUGSEE_STORAGE_DISK = 1,
  /* A disk write has failed since launch; crash recovery cannot be relied on. */
  BUGSEE_STORAGE_DEGRADED = 2,
  /* A fatal crash can be recovered on the next launch. */
  BUGSEE_STORAGE_CRASH_RECOVERY = 4,
  /* The data directory is a temporary-directory fallback and may be wiped. */
  BUGSEE_STORAGE_MAY_BE_EPHEMERAL = 8
};

/* Capabilities, for `bugsee_has_capability`. */
enum {
  BUGSEE_CAP_NATIVE_CRASH = 1,
  BUGSEE_CAP_REPORT_FATAL = 2,
  BUGSEE_CAP_EARLY_START = 3,
  BUGSEE_CAP_THREAD_PREPARE = 4,
  BUGSEE_CAP_REPORT_HANDLER = 5,
  BUGSEE_CAP_REPORT_HANDLER_ASYNC = 6,
  BUGSEE_CAP_ENTRY_FILTER = 7,
  BUGSEE_CAP_POLLED_CALLBACKS = 8,
  BUGSEE_CAP_DISPATCH_HANDLE = 9,
  BUGSEE_CAP_ATTACHMENTS = 10,
  BUGSEE_CAP_CRASH_ATTACHMENTS = 11,
  BUGSEE_CAP_CRASH_DOCUMENT_EDIT = 12,
  BUGSEE_CAP_SPANS = 13,
  BUGSEE_CAP_NETWORK_EVENTS = 14,
  BUGSEE_CAP_BREADCRUMBS = 15,
  BUGSEE_CAP_CAPTURE_BATCH = 16,
  /* 17 is reserved. */
  BUGSEE_CAP_DATA_DELETION = 18,
  BUGSEE_CAP_NOTIFY = 19,
  BUGSEE_CAP_EXIT_FLUSH = 20,
  BUGSEE_CAP_EARLY_EXIT_HOOK = 21,
  BUGSEE_CAP_TERMINATION_FLUSH = 22,
  BUGSEE_CAP_RELAUNCH = 23,
  BUGSEE_CAP_OUT_OF_PROCESS = 24,
  BUGSEE_CAP_NATIVE_ERROR = 25,
  BUGSEE_CAP_OPTIONS_READBACK = 26,
  BUGSEE_CAP_EVENT_LISTENER = 27,
  BUGSEE_CAP_DIAGNOSTIC_SINK = 28,
  /* Attachments given as a file path; BUGSEE_CAP_ATTACHMENTS is for bytes. */
  BUGSEE_CAP_ATTACHMENT_FILE = 29,
  /* A host transport (optional, advanced): `bugsee_set_transport` lets the host
     do the SDK's network requests. Absent (0) in a build without host
     networking, whose transport functions return UNSUPPORTED. */
  BUGSEE_CAP_TRANSPORT = 30,
  /* The library has a network client of its own, which does the work as long
     as no transport has ever been registered in the process (a registration,
     even a cleared one, ends its use for the life of the process, so that a
     host never goes round its own proxy by accident). Where it is absent,
     reports wait in the queue until the host registers a transport. */
  BUGSEE_CAP_BUILTIN_TRANSPORT = 31
};

/* What `bugsee_get_info` can return. JSON values are UTF-8 JSON text. */
enum {
  /* The SDK's release version, for example "1.4.0". */
  BUGSEE_INFO_VERSION = 1,
  /* The SDK's build identifier. */
  BUGSEE_INFO_BUILD = 2,
  /* The data directory in use (a path; empty in memory mode). */
  BUGSEE_INFO_DATA_DIR = 3,
  /* The installation's device identifier. [planned] */
  BUGSEE_INFO_DEVICE_ID = 4,
  /* The current session's identifier. [planned] */
  BUGSEE_INFO_SESSION_ID = 5,
  /* The user identifier set with `bugsee_set_user_identifier`. */
  BUGSEE_INFO_USER_IDENTIFIER = 6,
  /* All attributes, as a JSON object. [planned] */
  BUGSEE_INFO_ATTRIBUTES = 7,
  /* The options in effect, defaults included, as a JSON object by key.
     [planned] */
  BUGSEE_INFO_OPTIONS_EFFECTIVE = 8,
  /* Only the options the host supplied and the SDK accepted. [planned] */
  BUGSEE_INFO_OPTIONS_HOST = 9,
  /* Counters as a JSON object: reports suppressed, entries dropped, ... */
  BUGSEE_INFO_STATS = 10,
  /* The registered host and runtimes, as a JSON object. */
  BUGSEE_INFO_HOST = 11
};

/* Fields of a report, for `bugsee_report_get`, `bugsee_report_set`,
   `bugsee_report_get_int` and `bugsee_report_set_int`. */
enum {
  /* Text, read-only: the report's identifier. */
  BUGSEE_REPORT_ID = 1,
  /* Text, read-only: "bug", "crash" or "error". */
  BUGSEE_REPORT_TYPE = 2,
  /* Text. */
  BUGSEE_REPORT_SUMMARY = 3,
  /* Text. */
  BUGSEE_REPORT_DESCRIPTION = 4,
  /* Text: the user identifier this report is filed under. */
  BUGSEE_REPORT_USER_IDENTIFIER = 5,
  /* Integer: a BUGSEE_SEVERITY_* value. */
  BUGSEE_REPORT_SEVERITY = 6,
  /* JSON array of strings. Setting it replaces every label. */
  BUGSEE_REPORT_LABELS = 7,
  /* JSON object. Setting it replaces every attribute of the report. */
  BUGSEE_REPORT_ATTRIBUTES = 8,
  /* JSON, read-only: the attachments' names, types and sizes. */
  BUGSEE_REPORT_ATTACHMENTS = 9,
  /* JSON: the report's crash document, where it has one. Settable only where
     BUGSEE_CAP_CRASH_DOCUMENT_EDIT is present, and only its text fields
     change: structure, identifiers and signatures are kept. [planned] */
  BUGSEE_REPORT_CRASH_DOCUMENT = 10,
  /* Integer, read-only: the event's time in milliseconds. */
  BUGSEE_REPORT_TIMESTAMP = 11
};

/* Flags for `bugsee_report_add_attachment_file`. */
enum {
  /* Take the file: it is moved into the SDK's storage, or deleted after the
     copy. Without it the file is copied and left in place. */
  BUGSEE_ATTACHMENT_MOVE = 1
};

/* Fields of a span, for `bugsee_span_set`. */
enum {
  BUGSEE_SPAN_NAME = 1,
  BUGSEE_SPAN_DESCRIPTION = 2
};

/* Outcome of a span, for `bugsee_span_finish`. */
enum {
  BUGSEE_SPAN_STATUS_OK = 0,
  BUGSEE_SPAN_STATUS_ERROR = 1,
  BUGSEE_SPAN_STATUS_TIMEOUT = 2,
  BUGSEE_SPAN_STATUS_CANCELLED = 3,
  BUGSEE_SPAN_STATUS_DEADLINE_EXCEEDED = 4,
  BUGSEE_SPAN_STATUS_UNKNOWN = 5
};

/* How a callback is delivered. See "Callbacks" above. */
enum {
  /* On the registering thread, when it pumps. */
  BUGSEE_CALLBACK_POLLED = 1,
  /* On an SDK thread. */
  BUGSEE_CALLBACK_DIRECT = 2,
  /* On any thread that pumps. */
  BUGSEE_CALLBACK_POLLED_ANY = 3
};

/* Who registers a callback. The BINDING slot is for an SDK or integration
   layered on this API; it runs before the APP slot, which is the
   application's. One registration per slot and callback type. */
enum {
  BUGSEE_SLOT_APP = 0,
  BUGSEE_SLOT_BINDING = 1
};

/* Phases of a report handler. */
enum {
  /* The report exists and its content is not assembled yet. At most once
     per report. */
  BUGSEE_REPORT_PHASE_BEFORE = 1,
  /* The report is assembled and about to be queued for upload. At least
     once per report: it may run again after a restart, so be idempotent. */
  BUGSEE_REPORT_PHASE_AFTER = 2
};

/* Flags a report handler receives. Test them with `&`, and ignore bits not
   listed: a later version may set more. */
enum {
  /* The process is ending. Reserved: never set by ABI 1.0, where no callback
     runs during `bugsee_report_fatal`. */
  BUGSEE_REPORT_FLAG_TERMINATING = 1,
  /* The report describes an earlier run of the application (a recovered
     crash or abnormal exit), not something that just happened. */
  BUGSEE_REPORT_FLAG_RECOVERED = 2,
  /* This phase may already have run for this report. */
  BUGSEE_REPORT_FLAG_REPEATED = 4
};

/* What a report handler returns. */
enum {
  /* Finished: the report proceeds. Also the outcome of a failed callback. */
  BUGSEE_HANDLER_DONE = 0,
  /* The host will finish later with `bugsee_report_handler_complete`. Where
     BUGSEE_CAP_REPORT_HANDLER_ASYNC is absent this is read as DONE. */
  BUGSEE_HANDLER_PENDING = 1
  /* Any other value is read as BUGSEE_HANDLER_DONE. */
};

/* What an entry filter returns. */
enum {
  /* Do not record the entry. Also the outcome of a failed callback, so that
     a filter that breaks never lets unredacted data through. */
  BUGSEE_FILTER_DROP = 0,
  /* Record the entry, with whatever `bugsee_entry_set` changed. */
  BUGSEE_FILTER_KEEP = 1
  /* Any other value is read as BUGSEE_FILTER_DROP. */
};

/* SDK events, for an event listener. 0 to 15 are fixed numbers; values a
   build never emits are listed to keep the numbering.
   New values are added at the end. Ignore values not listed. */
enum {
  BUGSEE_EVENT_LAUNCHED = 0,
  BUGSEE_EVENT_STOPPED = 1,
  /* The previous run ended in a crash that this launch recovered. */
  BUGSEE_EVENT_RELAUNCHED_AFTER_CRASH = 2,
  BUGSEE_EVENT_BEFORE_REPORT_SHOWN = 3,
  BUGSEE_EVENT_AFTER_REPORT_SHOWN = 4,
  BUGSEE_EVENT_BEFORE_REPORT_UPLOADED = 5,
  BUGSEE_EVENT_AFTER_REPORT_UPLOADED = 6,
  BUGSEE_EVENT_BEFORE_FEEDBACK_SHOWN = 7,
  BUGSEE_EVENT_AFTER_FEEDBACK_SHOWN = 8,
  BUGSEE_EVENT_BEFORE_REPORT_ASSEMBLED = 9,
  BUGSEE_EVENT_AFTER_REPORT_ASSEMBLED = 10,
  /* An upload failed and will be tried again later. */
  BUGSEE_EVENT_REPORT_UPLOAD_RETRY = 11,
  /* An upload failed for good. */
  BUGSEE_EVENT_REPORT_UPLOAD_FAILED = 12,
  BUGSEE_EVENT_BLACKOUT_STARTED = 13,
  BUGSEE_EVENT_BLACKOUT_ENDED = 14,
  BUGSEE_EVENT_REPORT_ASSEMBLY_FAILED = 15,
  BUGSEE_EVENT_LAUNCHING = 100,
  BUGSEE_EVENT_STOPPING = 101,
  BUGSEE_EVENT_PAUSED = 102,
  BUGSEE_EVENT_RESUMED = 103,
  /* A report will not be delivered. The detail names the reason in words:
     "rejected", "duplicate", "too_many_similar", "retries_exhausted",
     "storage", "rate_limited", "sampled" (an open list). */
  BUGSEE_EVENT_REPORT_DROPPED = 104,
  /* Storage has degraded; see `bugsee_storage_status`. */
  BUGSEE_EVENT_STORAGE_DEGRADED = 105
};

/* The kind of a request lent to the transport callback (the value of the
   field BUGSEE_REQUEST_KIND). New kinds may be added by a later minor: a
   callback that does not know one returns BUGSEE_TRANSPORT_UNSUPPORTED, and
   the SDK then does not offer that kind again while that registration lasts
   (a new registration starts over). A kind of ABI 1.0 (SEND, UPLOAD, LIST)
   cannot be unsupported: every host knows them, and UNSUPPORTED for one is
   read as DECLINED; for the ABANDONED notice it is ignored and notices go
   on. */
enum {
  /* One short request of the report API. Answer it with
     `bugsee_request_respond`. */
  BUGSEE_REQUEST_KIND_SEND = 1,
  /* Upload the file at BUGSEE_REQUEST_PATH to the URL with a PUT, and return
     without waiting for the end of it if the host can. Tell the outcome to
     `bugsee_transport_upload_finished`. */
  BUGSEE_REQUEST_KIND_UPLOAD = 2,
  /* Name the uploads still in progress, also those that an earlier process
     started, with `bugsee_request_list_add`. */
  BUGSEE_REQUEST_KIND_LIST = 3,
  /* A notice, not a request: the SDK has given up on an earlier request
     (its deadline passed, or a stop, a shutdown or a relaunch did not wait for
     it), and the host may stop the transfer and free what it holds for it.
     BUGSEE_REQUEST_ABANDONED_REQUEST names which. There is nothing to answer;
     the return value is ignored, and a host that does not know the kind may
     return UNSUPPORTED, which does not affect the other kinds. It is
     delivered at most once per abandoned request and may never be delivered
     (see `bugsee_set_transport`). */
  BUGSEE_REQUEST_KIND_ABANDONED = 4
};

/* Fields of a request, for `bugsee_request_get` (text and bytes) and
   `bugsee_request_get_int` (integers). A field a kind does not have reads as
   empty (text) or 0 (integer), with OK, except HEADER_NAME and HEADER_VALUE,
   whose index must be below HEADER_COUNT (INVALID_ARGUMENT otherwise,
   whatever the kind). */
enum {
  /* Integer: a BUGSEE_REQUEST_KIND_* value. */
  BUGSEE_REQUEST_KIND = 1,
  /* Text: "POST" or "PUT". SEND and UPLOAD. */
  BUGSEE_REQUEST_METHOD = 2,
  /* Text: the URL. SEND and UPLOAD. */
  BUGSEE_REQUEST_URL = 3,
  /* Text: the name of the upload, unique among uploads (the file name of the
     report's bundle, which does not change when the data directory moves). It
     is what `bugsee_transport_upload_finished` and the answer to a LIST go
     by. UPLOAD. */
  BUGSEE_REQUEST_NAME = 4,
  /* Bytes, not text: the path of the file to upload, exactly as the SDK
     holds it. On Unix the bytes of the path, which need not be UTF-8 and are
     NOT converted (every other text this library gives back is valid UTF-8,
     this one is the exception, because a converted path names another file);
     on Windows UTF-8 (WTF-8 for an unpaired surrogate), to convert to UTF-16.
     NUL-terminated in the caller's buffer, as every copy-out is. UPLOAD.
     WTF-8 and not a UTF-16 accessor: the ABI has no UTF-16 entry point, one
     field serves every binding, and WTF-8 (UTF-8 that also encodes a lone
     surrogate as three bytes) round-trips every Windows name, so a path
     that is not valid Unicode still names the same file. */
  BUGSEE_REQUEST_PATH = 5,
  /* Integer: the number of headers to send. `Content-Length` is never
     among them. SEND and UPLOAD. */
  BUGSEE_REQUEST_HEADER_COUNT = 6,
  /* Text: the name and the value of the header at `index`, below the header
     count. */
  BUGSEE_REQUEST_HEADER_NAME = 7,
  BUGSEE_REQUEST_HEADER_VALUE = 8,
  /* Integer: SEND: the size of the body in bytes, to read with
     `bugsee_request_read`; UPLOAD: the size of the file now. */
  BUGSEE_REQUEST_BODY_SIZE = 9,
  /* Integer: the milliseconds the host has for this request, counted from
     the moment its callback is called, and at most what the pumping call
     that runs it still has of its own timeout (flush and shutdown: the time
     left; a request is not begun with under a second left). A SEND has
     BUGSEE_OPTION_TRANSPORT_TIMEOUT, an UPLOAD 600000 for taking the file
     over, a LIST 5000, an ABANDONED notice 5000. `bugsee_dispatch` begins a request whatever its
     `timeout_ms` (the wait is not the request) and does not clamp it: a host
     that must bound a pump pumps with `bugsee_flush`, or sets a short
     BUGSEE_OPTION_TRANSPORT_TIMEOUT. See `bugsee_set_transport`. */
  BUGSEE_REQUEST_TIMEOUT = 10,
  /* Integer, ABANDONED only: the handle of the request the SDK has given up
     on, as `(int64_t)(uint64_t)(uintptr_t)handle` (zero-extended: bit 63 of a
     64-bit token is always clear, so the value is positive, and a binding
     compares it with the handle it kept, taken as an unsigned integer of the
     pointer's width). The host knows the handle from the call it was given it
     in. */
  BUGSEE_REQUEST_ABANDONED_REQUEST = 11,
  /* Integer, UPLOAD only (0 for the other kinds): the start token of this
     start of the upload, a positive int64 that the SDK never reuses within a
     data directory and keeps with the upload's record, so it is the same
     after a restart. The host keeps it with its transfer and gives it back to
     `bugsee_transport_upload_finished`, which then applies the outcome to
     that start and to no other. */
  BUGSEE_REQUEST_START_ID = 12
};

/* What a transport callback returns. 0 is the neutral outcome and every
   value not listed is read as 0: only DONE (1) and PENDING (2) accept a
   request, and a negative value (a host's -1 for failure) is never success. */
enum {
  /* The host did nothing with the request, or cannot say now: the SDK goes
     on without it and asks again later. This is not an attempt that failed
     (it does not count towards the attempts a report gets). */
  BUGSEE_TRANSPORT_DECLINED = 0,
  /* SEND: the host has answered (`bugsee_request_respond` was called before
     the callback returned; with no answer the request counts as one that got
     none). UPLOAD: the upload is the host's now, finished or not.
     LIST: the list is complete. */
  BUGSEE_TRANSPORT_DONE = 1,
  /* SEND only (read as DONE for UPLOAD and as DECLINED for LIST): the host
     answers later, from any thread, with `bugsee_request_respond`. */
  BUGSEE_TRANSPORT_PENDING = 2,
  /* The host does not know this kind of request, one added by a later minor.
     The SDK treats that kind as unsupported while that registration lasts (no
     retry storm: nothing is offered again, no attempt is counted, and what
     needs the kind stays queued on disk for a later run) and carries on with
     the others. For SEND, UPLOAD and LIST it is read as DECLINED, for ABANDONED it is ignored
     (notices go on). For a
     kind the host knows but cannot serve now, use DECLINED. */
  BUGSEE_TRANSPORT_UNSUPPORTED = 3
};

/* Flags for `bugsee_delete_data`. */
enum {
  /* Also delete intermediate data (snapshots held for reports in progress). */
  BUGSEE_DELETE_INTERMEDIATE = 1,
  /* Also delete finished reports waiting for upload, crashes included. */
  BUGSEE_DELETE_REPORTS = 2
};

/* Limits. An input over a limit is cut or refused as each function says. */
enum {
  /* `bugsee_report_error`: largest document accepted, in bytes. */
  BUGSEE_LIMIT_ERROR_DOCUMENT = 1048576,
  /* `bugsee_report_fatal`: largest document parsed, in bytes. */
  BUGSEE_LIMIT_FATAL_DOCUMENT = 8388608,
  /* Bytes of text kept when a document is filed as a fallback. */
  BUGSEE_LIMIT_FALLBACK_TEXT = 65536,
  /* `bugsee_report_fatal` calls kept that no report has been built from yet. */
  BUGSEE_LIMIT_FATAL_PENDING = 4,
  /* Attachments in one report, and bytes in one attachment. */
  BUGSEE_LIMIT_ATTACHMENTS = 5,
  BUGSEE_LIMIT_ATTACHMENT_BYTES = 3145728,
  /* Bytes in one attribute value, and in all attributes together. */
  BUGSEE_LIMIT_ATTRIBUTE_VALUE = 1024,
  BUGSEE_LIMIT_ATTRIBUTES_TOTAL = 25600,
  /* Bytes in one `bugsee_capture_batch` buffer. */
  BUGSEE_LIMIT_BATCH = 4194304,
  /* `bugsee_request_respond`: largest answer body, in bytes. */
  BUGSEE_LIMIT_RESPONSE_BODY = 1048576,
  /* `bugsee_request_list_add`: names in one answer, and bytes in one name. */
  BUGSEE_LIMIT_UPLOAD_LIST = 1024,
  BUGSEE_LIMIT_UPLOAD_NAME = 255,
  /* The largest `retry_after_s` the SDK honours, in seconds (one hour). */
  BUGSEE_LIMIT_RETRY_AFTER = 3600
};

/* ---- Option keys --------------------------------------------------------- */

#ifndef BUGSEE_CDEF
/*
 * Options are set by key. Keys are strings in one option namespace, so one
 * configuration map can be carried unchanged by a wrapper; a key that means
 * the same thing has the same name everywhere. A key is the
 * whole string, prefix included, wherever a key is given or returned; the
 * part after the prefix alone is BUGSEE_STATUS_UNKNOWN_KEY. The type after
 * each key is the setter to use. Unknown keys are BUGSEE_STATUS_UNKNOWN_KEY,
 * which lets a binding offer a newer key to an older library and carry on.
 */

/* Identity and delivery */
/* string, required: the application token. */
#define BUGSEE_OPTION_APP_TOKEN "com.bugsee.option.config.app-token"
/* string: API endpoint override (testing, self-hosting). The key
   "com.bugsee.option.$$ENDPOINT" is accepted as another name of this option
   wherever a key is given, so that a configuration map written with it reaches
   the same server; the option is read back under the name below. */
#define BUGSEE_OPTION_ENDPOINT "com.bugsee.option.config.endpoint"
/* path: where the SDK keeps its state. It must outlive the process for crash
   recovery to work. Default: the BUGSEE_DATA_DIR environment variable, then
   platform fallbacks. Required on platforms with no usable default. */
#define BUGSEE_OPTION_DATA_DIR "com.bugsee.option.config.data-dir"
/* string: the application's version, build and identifier. The SDK cannot
   infer the first two; the identifier defaults to the executable's name,
   which under an interpreter is the interpreter's. */
#define BUGSEE_OPTION_APP_VERSION "com.bugsee.option.config.app-version"
#define BUGSEE_OPTION_APP_BUILD "com.bugsee.option.config.app-build"
#define BUGSEE_OPTION_APP_PACKAGE_ID "com.bugsee.option.config.app-package-id"
/* bool: whether the application is a debug build. Unset: not reported. */
#define BUGSEE_OPTION_APP_DEBUG "com.bugsee.option.config.app-debug"

/* The host: the SDK or binding built on this API, and its runtime. A binding
   sets NAME and VERSION at least. See `bugsee_register_runtime` for further
   runtimes in the same process. */
/* string: the SDK's name as reports carry it, for example "python". */
#define BUGSEE_OPTION_HOST_SDK_NAME "com.bugsee.option.host.sdk.name"
/* string: the SDK's own version and build. */
#define BUGSEE_OPTION_HOST_SDK_VERSION "com.bugsee.option.host.sdk.version"
#define BUGSEE_OPTION_HOST_SDK_BUILD "com.bugsee.option.host.sdk.build"
/* string: the language of the exceptions this host reports, used when a
   report document does not name one, for example "python". */
#define BUGSEE_OPTION_HOST_LANGUAGE "com.bugsee.option.host.language"
/* string: the runtime's name and version, for example "cpython", "3.12.7". */
#define BUGSEE_OPTION_HOST_RUNTIME_NAME "com.bugsee.option.host.runtime.name"
#define BUGSEE_OPTION_HOST_RUNTIME_VERSION "com.bugsee.option.host.runtime.version"
/* string: a framework integration layered on the SDK, and its version. */
#define BUGSEE_OPTION_HOST_WRAPPER_NAME "com.bugsee.option.host.wrapper.name"
#define BUGSEE_OPTION_HOST_WRAPPER_VERSION "com.bugsee.option.host.wrapper.version"

/* Crash capture */
/* bool, default true: crash reporting as a whole. False also turns native
   crash capture off. */
#define BUGSEE_OPTION_DETECT_CRASH "com.bugsee.option.detect.crash"
/* int, default BUGSEE_CRASH_SIGNAL_DEFAULT: the native crash kinds to
   capture, a set of BUGSEE_CRASH_SIGNAL_* bits. 0 turns native capture off.
   Bits this library does not know are dropped, whatever their position; a
   non-zero value with no known bit means the default set. The set is read
   each time handlers are installed: at an early start, at a launch (which
   replaces an early start's set) and at a relaunch. */
#define BUGSEE_OPTION_CRASH_SIGNALS "com.bugsee.option.capture.crash-signals"
/* int, default 1: how much of a native crash is recorded. 0 nothing beyond
   the report, 1 frames and modules with no memory, 2 a small dump with stack
   memory. */
#define BUGSEE_OPTION_DUMP_LEVEL "com.bugsee.option.capture.crash-dump-level"
/* bool, default true: report a run that ended without a clean stop and
   without other evidence as an abnormal exit. */
#define BUGSEE_OPTION_DETECT_EXIT "com.bugsee.option.detect.exit"
/* bool, default false: also do so for the sessions of forked children,
   whether or not they launched the SDK themselves. Off by default because
   worker processes
   are routinely ended by their parent without a clean stop. [planned] */
#define BUGSEE_OPTION_DETECT_EXIT_FORK_CHILDREN "com.bugsee.option.detect.exit.fork-children"
/* bool, default false: report a Rust panic from the panic hook at once.
   Only meaningful where the host is Rust code. */
#define BUGSEE_OPTION_PANIC_REPORT_FROM_HOOK "com.bugsee.option.detect.panic.report-from-hook"
/* int ms, default 500: the longest `bugsee_launch` may spend recovering an
   earlier crash. 0: recover in the background only. */
#define BUGSEE_OPTION_LAUNCH_RECOVERY_BUDGET "com.bugsee.option.config.launch-recovery-budget"

/* Exit */
/* int ms, default 0 (off): at a normal process exit, flush for up to this
   long and end the session cleanly. No host callback runs from that hook.
   The hook leaves the crash handlers and the fatal-evidence store armed
   until the process is gone: a crash in an exit handler or a static
   destructor that runs after it is still recorded and reported. Every wait
   in it is bounded by this time; on the Windows `ExitProcess` path, where
   the other threads are already dead, it waits for nothing and uses
   `try_lock` only (see `bugsee_shutdown`). */
#define BUGSEE_OPTION_FLUSH_AT_EXIT "com.bugsee.option.config.flush-at-exit"
/* bool, default false: at a normal process exit, end an early start that was
   never launched, so that the run is not reported as an abnormal exit. It
   waits for nothing and uses `try_lock` only; if something is busy it does
   nothing. [planned] */
#define BUGSEE_OPTION_EARLY_EXIT_HOOK "com.bugsee.option.config.early-exit-hook"

/* Capture */
/* int s, default 60: the time span of context kept for a report. */
#define BUGSEE_OPTION_DURATION "com.bugsee.option.config.duration"
/* int: the most bytes, and the most entries, of context kept. */
#define BUGSEE_OPTION_MAX_CAPTURE_BYTES "com.bugsee.option.config.max-capture-bytes"
#define BUGSEE_OPTION_MAX_CAPTURE_EVENTS "com.bugsee.option.config.max-capture-events"
/* bool, default true: record logs; int, default VERBOSE: the least severe
   level kept. Both apply to every line, those of `bugsee_log` included. */
#define BUGSEE_OPTION_CAPTURE_LOGS "com.bugsee.option.capture.logs"
#define BUGSEE_OPTION_CAPTURE_LOGS_LEVEL "com.bugsee.option.capture.logs.level"
/* bool, default true: record the breadcrumbs and the network events the
   host hands over. */
#define BUGSEE_OPTION_CAPTURE_BREADCRUMBS "com.bugsee.option.capture.breadcrumbs"
#define BUGSEE_OPTION_CAPTURE_NETWORK "com.bugsee.option.capture.network"
/* int bytes, default 20480: the largest network body kept. */
#define BUGSEE_OPTION_NETWORK_BODY_SIZE_LIMIT "com.bugsee.option.capture.network.body-size-limit"
/* bool, default true: sample system and process telemetry. */
#define BUGSEE_OPTION_CAPTURE_TELEMETRY "com.bugsee.option.capture.system-telemetry"

/* Reporting */
/* bool, default true: remove personal data and secrets from every report. */
#define BUGSEE_OPTION_SCRUBBING "com.bugsee.option.config.scrubbing"
/* bool, default true: limit the rate of reports. */
#define BUGSEE_OPTION_RATE_LIMITING "com.bugsee.option.config.rate-limiting"
/* double in [0, 1], default 1: the share of error reports kept. Crashes are
   never sampled out. */
#define BUGSEE_OPTION_SAMPLE_RATE "com.bugsee.option.config.sample-rate"
/* int s, default 30, 1 to 600: how long a report waits for one
   report-handler call that has started; also the deadline of every other
   callback call but a transport request (which has its own). It cannot be turned off, because it is what ends a
   callback the host left without returning: 0 and below are refused
   (INVALID_ARGUMENT; skipped by `bugsee_options_set_json`). [planned] */
#define BUGSEE_OPTION_REPORT_HANDLER_TIMEOUT "com.bugsee.option.config.report-handler-callback-timeout"
/* int ms, default 2000, 0 to 60000 (0: do not wait at all; a value outside
   the range is refused): how long a POLLED callback that is ready may wait
   for its thread to come and run it. After that the SDK goes on without it
   (a report the host made itself proceeds as it is; a RECOVERED report, one
   found by a launch, stays queued, is set aside so the serial queue goes on,
   and is offered again; a clear of the registration or the exit of
   its owner thread does not release it: it stays queued on disk until a
   pumping call of a thread eligible for the slot's current registration, or
   the age cap, and is never sent unedited because no handler is left), and without waiting for that registration
   again until its thread (for a POLLED_ANY registration: any thread) next
   makes a pumping call.
   [planned] */
#define BUGSEE_OPTION_POLLED_CALLBACK_WAIT "com.bugsee.option.config.polled-callback-wait"
/* int ms, default 60000, 1000 to 600000: the time a host transport has for
   one SEND request (it is the request's BUGSEE_REQUEST_TIMEOUT). See
   `bugsee_set_transport`. [planned] */
#define BUGSEE_OPTION_TRANSPORT_TIMEOUT "com.bugsee.option.config.transport-timeout"
/* int: default severity of crash, error and manual reports. [planned] */
#define BUGSEE_OPTION_CRASH_PRIORITY "com.bugsee.option.reporting.defaults.crash-priority"
#define BUGSEE_OPTION_ERROR_PRIORITY "com.bugsee.option.reporting.defaults.error-priority"
#define BUGSEE_OPTION_BUG_PRIORITY "com.bugsee.option.reporting.defaults.bug-priority"
/* int MB, int, int days: caps on reports waiting for upload. [planned] */
#define BUGSEE_OPTION_MAX_DATA_SIZE "com.bugsee.option.config.max-data-size"
#define BUGSEE_OPTION_MAX_PENDING_REPORTS "com.bugsee.option.config.max-pending-reports"
#define BUGSEE_OPTION_MAX_PENDING_REPORT_AGE "com.bugsee.option.config.max-pending-report-age"
/* bool, default false: track sessions for release health. */
#define BUGSEE_OPTION_RELEASE_HEALTH "com.bugsee.option.config.release-health"

/* Performance */
/* bool, default true; double in [0, 1]: spans and their upload sampling. */
#define BUGSEE_OPTION_PERFORMANCE "com.bugsee.option.performance.enabled"
#define BUGSEE_OPTION_PERFORMANCE_SAMPLE_RATE "com.bugsee.option.performance.sample-rate"
#endif /* BUGSEE_CDEF */

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Callback types ------------------------------------------------------ */

/* Define every callback with BUGSEE_CALL (`static int32_t BUGSEE_CALL fn(...)`,
   for a C++ lambda use BUGSEE_LAMBDA_CALL): on 32-bit x86 with GCC or
   Clang (Windows included; under MSVC it is __cdecl) BUGSEE_CALL adds regparm(0), so a function without it has another
   type and the compiler refuses it. */

/*
 * A report handler. `report` is lent for the call (or until
 * `bugsee_report_handler_complete` after BUGSEE_HANDLER_PENDING). The
 * functions that act on the lent handle are `bugsee_report_get`, `_set`,
 * `_get_int`, `_set_int`, `_add_label`, `_set_attribute`, `_add_attachment`,
 * `_add_attachment_file` and `_clear_attachments`; see "Threads, signals,
 * fork" above for what else a callback may call. A handler cannot drop a
 * report. `phase` is a BUGSEE_REPORT_PHASE_* value, `flags` a set of
 * BUGSEE_REPORT_FLAG_* bits. Return BUGSEE_HANDLER_DONE or _PENDING.
 */
typedef int32_t (BUGSEE_CALL *BugseeReportHandlerFn)(BugseeReport *report, int32_t phase,
                                                    uint32_t flags, void *user_data);

/*
 * An entry filter. `entry` is lent for the call: read it with
 * `bugsee_entry_get` and replace it with `bugsee_entry_set`, the functions
 * that act on the lent handle. `kind` is one BUGSEE_ENTRY_* value. Return
 * BUGSEE_FILTER_KEEP or BUGSEE_FILTER_DROP.
 */
typedef int32_t (BUGSEE_CALL *BugseeEntryFilterFn)(BugseeEntry *entry, int32_t kind,
                                                  void *user_data);

/*
 * An event listener. `event` is a BUGSEE_EVENT_* value. `detail` is a JSON
 * object of `detail_len` bytes, valid for the call only and never NULL (an
 * event with nothing to say sends "{}"). No handle is lent.
 */
typedef void (BUGSEE_CALL *BugseeEventFn)(int32_t event, const char *detail,
                                         size_t detail_len, void *user_data);

/*
 * A sink for the SDK's own diagnostic messages. `level` is a BUGSEE_LEVEL_*
 * value; `message` is `message_len` bytes of UTF-8, valid for the call only.
 * No handle is lent.
 */
typedef void (BUGSEE_CALL *BugseeDiagnosticFn)(int32_t level, const char *message,
                                              size_t message_len, void *user_data);

/*
 * The host transport. `request` is lent for the call, or until it is answered
 * after BUGSEE_TRANSPORT_PENDING; the functions that act on it are
 * `bugsee_request_get`, `_get_int`, `_read`, `_respond` and `_list_add`, and
 * `bugsee_transport_upload_finished` may be called too. Return a
 * BUGSEE_TRANSPORT_* value. See `bugsee_set_transport`.
 */
typedef int32_t (BUGSEE_CALL *BugseeTransportFn)(BugseeRequest *request, void *user_data);

/* ==== Library ============================================================= */

/*
 * The ABI this library implements: (major << 16) | minor. A caller built
 * against major M works with any library of major M; a function added in
 * minor N exists only where the library's minor is at least N (see
 * "Compatibility" above for what that means for a linked program).
 *
 * Threads: any. Signal handler: no. Never fails.
 */
BUGSEE_API uint32_t BUGSEE_CALL bugsee_abi_version(void);

/*
 * The SDK's release version as a static NUL-terminated ASCII string, for
 * display and diagnostics; not for compatibility decisions.
 *
 * Ownership: the SDK's; valid while the library is loaded; never free it.
 * Threads: any. Signal handler: no. Never fails and never returns NULL.
 */
BUGSEE_API const char *BUGSEE_CALL bugsee_version(void);

/*
 * Whether this build, on this platform, implements `capability` (one
 * BUGSEE_CAP_* value): 1 or 0. An unknown value gives 0.
 *
 * Threads: any. Signal handler: no. Never fails.
 */
BUGSEE_API int32_t BUGSEE_CALL bugsee_has_capability(int32_t capability);

/*
 * The name of a status value as a static NUL-terminated ASCII string, for
 * example "INVALID_ARGUMENT"; "UNKNOWN" for a value this library does not
 * know. Takes any integer, so a value from a newer library is safe to pass.
 *
 * Ownership: the SDK's; never free it. Threads: any. Signal handler: no.
 * Never fails and never returns NULL.
 */
BUGSEE_API const char *BUGSEE_CALL bugsee_status_name(int32_t status);

/*
 * Copy the message of the most recent negative status returned to the
 * CALLING THREAD into `buf`. Returns the message's full length in bytes
 * without the NUL (0 when the thread has had no failure). A successful call
 * does not clear it. The text is for humans and is not stable. One call sets
 * it without failing: `bugsee_options_set_json` names the first member it
 * skipped. `bugsee_report_fatal` never sets it.
 *
 * Ownership: `buf` is the caller's; at most `cap` bytes are written, NUL
 * included. With a NULL `buf` nothing is written and the length is still
 * returned. Threads: any (the message is per thread). Signal handler: no.
 */
BUGSEE_API size_t BUGSEE_CALL bugsee_last_error(char *buf, size_t cap);

/*
 * Copy one piece of information (a BUGSEE_INFO_* value) into `buf`. VERSION
 * and BUILD work in every state, and so do USER_IDENTIFIER and ATTRIBUTES,
 * which are what the host has set before a store is armed and the effective
 * values (the host's over what earlier runs persisted) after (see "Scope"
 * below); the rest give an empty
 * value and BUGSEE_STATUS_NOT_LAUNCHED while the SDK is stopped, except
 * BUGSEE_INFO_STATS, whose process-lifetime counters (and a queue size of 0
 * when there is no session) are given with OK in every state. After an early start
 * and before the launch, and after `bugsee_shutdown`, the data directory, the
 * session and the host are known and are given with OK; the rest are as when
 * stopped. A value this
 * library does not know or does not provide is UNSUPPORTED in every state,
 * so a probe made
 * before the launch is not answered with NOT_LAUNCHED.
 *
 * Returns OK, TRUNCATED, NOT_LAUNCHED, UNSUPPORTED (a value this library
 * does not know or does not provide), INVALID_ARGUMENT (NULL `out_len`).
 * Ownership: caller buffer. Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_get_info(int32_t what, char *buf, size_t cap,
                                                    size_t *out_len);

/*
 * The SDK's clock: milliseconds since the Unix epoch. Use it for the
 * timestamps of entries captured outside the SDK and handed over later, so
 * that they line up with what the SDK records itself.
 *
 * Threads: any. Signal handler: no. Never fails.
 */
BUGSEE_API int64_t BUGSEE_CALL bugsee_now_ms(void);

/* ==== Options ============================================================= */

/*
 * Create an options handle with every option at its default, written to
 * `*out`. `abi_version` must be the BUGSEE_ABI_VERSION the caller was built
 * against: another major is BUGSEE_STATUS_ABI_MISMATCH. The minor selects
 * the option defaults of that minor, should a later one change a default; a
 * minor above the library's own is accepted and gets the library's defaults.
 * `*out` is NULL on failure.
 *
 * Returns OK, ABI_MISMATCH, INVALID_ARGUMENT (NULL `out`), INTERNAL.
 * Ownership: the caller owns `*out` and releases it with
 * `bugsee_options_free`. Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_options_new(uint32_t abi_version, BugseeOptions **out);

/*
 * Release an options handle. NULL is a no-op. A launch or an early start does
 * not consume the handle; free it afterwards whether or not they succeeded.
 *
 * Ownership: consumes `options`. Threads: any, with no other thread using
 * the handle. Signal handler: no.
 */
BUGSEE_API void BUGSEE_CALL bugsee_options_free(BugseeOptions *options);

/*
 * Set a string or path option. A NULL `value` resets the key to its default.
 *
 * Returns OK, UNKNOWN_KEY, TYPE_MISMATCH (the key is not a string option),
 * INVALID_ARGUMENT (NULL handle or key, or a value the option cannot take).
 * Ownership: all inputs borrowed. Threads: any, one thread per handle.
 * Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_options_set_string(BugseeOptions *options,
                                                              const char *key, size_t key_len,
                                                              const char *value, size_t value_len);

/*
 * Set a boolean option. Same results and rules as `bugsee_options_set_string`.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_options_set_bool(BugseeOptions *options,
                                                            const char *key, size_t key_len,
                                                            int32_t value);

/*
 * Set an integer option (counts, sizes, durations, bit sets, enumerations).
 * Same results and rules as `bugsee_options_set_string`; a value outside the
 * option's range is INVALID_ARGUMENT.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_options_set_int(BugseeOptions *options,
                                                           const char *key, size_t key_len,
                                                           int64_t value);

/*
 * Set a floating-point option. Same results and rules as
 * `bugsee_options_set_string`; NaN or a value outside the option's range is
 * INVALID_ARGUMENT.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_options_set_double(BugseeOptions *options,
                                                              const char *key, size_t key_len,
                                                              double value);

/*
 * Set many options from a JSON object of key to value, for a binding that
 * forwards a configuration map. Each member is applied as the matching typed
 * setter would apply it; a member with an unknown key or a wrong type is
 * skipped and counted in `*out_skipped` (which may be NULL), and the first
 * such key is named by `bugsee_last_error`. A `null` value resets its key.
 * A path given here is text, converted like any other text in JSON: a Unix
 * path that is not UTF-8 is set with `bugsee_options_set_string`.
 * Any JSON number is taken for a double option, and a number with no
 * fractional part (`60`, `60.0`) for an integer option; a value out of the
 * option's range is skipped and counted like one of the wrong type.
 *
 * Returns OK, DEGRADED (some members skipped), INVALID_ARGUMENT (not a JSON
 * object: nothing applied).
 * Ownership: inputs borrowed. Threads: any, one thread per handle.
 * Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_options_set_json(BugseeOptions *options,
                                                            const char *json, size_t json_len,
                                                            uint32_t *out_skipped);

/*
 * Copy the value a handle holds for `key`, as JSON text, into `buf`
 * (the default when the key was not set). [planned]
 *
 * Returns OK, TRUNCATED, UNKNOWN_KEY, INVALID_ARGUMENT.
 * Ownership: caller buffer. Threads: any, one thread per handle.
 * Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_options_get(const BugseeOptions *options,
                                                       const char *key, size_t key_len,
                                                       char *buf, size_t cap, size_t *out_len);

/* ==== Lifecycle =========================================================== */

/*
 * Arm crash capture ahead of `bugsee_launch`, from the same options handle.
 * Call it as early as the host can: an extension's load hook, before the
 * interpreter runs application code.
 *
 * It arms only what writes local evidence: the native crash handlers, the
 * panic observer, and the store that `bugsee_report_fatal` writes to. Nothing
 * else starts: no threads (but, on Windows, the crash handler's own parked
 * watchdog thread, which runs no host code), no network, no capture, no
 * buffering of entries.
 * It reads the data directory, the application token and identity, the host
 * keys, the crash options and BUGSEE_OPTION_EARLY_EXIT_HOOK; everything
 * else takes effect at launch.
 *
 * A crash between this call and the launch is reported by the next launch.
 * Launch with the same data directory and the launch takes the early session
 * over, with what `bugsee_report_fatal` stored in it, and the handlers stay
 * armed on Unix (on Windows there is a short gap while they are replaced).
 * A launch with another data directory ends the early session, and first
 * builds a report from anything `bugsee_report_fatal` stored in it: that
 * evidence is never dropped, even when it is stored while the launch is
 * taking over.
 * If no launch follows, call `bugsee_stop` on every clean exit path (or set
 * BUGSEE_OPTION_EARLY_EXIT_HOOK), otherwise the next launch reports one
 * abnormal exit. A forked child keeps the armed handlers and the evidence
 * store, and nothing else: a launch in the child begins a session of the
 * child's own and never takes over the parent's early session.
 *
 * Returns OK, NOOP (already armed, launched, or ended by `bugsee_shutdown`,
 * which leaves it armed, with the signal set of the call that armed it;
 * while another thread's
 * launch is running the call waits until that launch is over, which runs
 * no callback before then, and then acts on the state that launch left: NOOP if the SDK is launched or an early start is
 * still in place, and arming as from stopped, with OK, only if it is
 * stopped because the launch failed (if a stop was noted instead, the call
 * returns INVALID_STATE and arms nothing); so NOOP always means that an early start, a launch or the armed
 * capture of an ended session is in place, and OK that this call made the
 * early start; what is captured is
 * in both cases what that start's options turned on, nothing where
 * BUGSEE_OPTION_DETECT_CRASH is false), INVALID_STATE (a
 * stop is in progress, or the launch waited for was still not over after
 * several seconds, on a stalled disk say: nothing was armed; or a
 * `bugsee_stop` was noted while this call's own start was running, which
 * then disarms what it armed, handlers first and the store after, and leaves
 * STOPPED), IO (no writable
 * data directory), INVALID_ARGUMENT, INTERNAL. A negative status armed
 * nothing and left the state as it was.
 * Ownership: `options` is read, not consumed. Threads: any. Signal handler:
 * no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_start_early(const BugseeOptions *options);

/*
 * Launch the SDK with `options`. Returns when capture is running; it spends
 * at most the launch recovery budget on reports of an earlier run, and while
 * it does it runs the polled callbacks the calling thread may run, so that a
 * handler registered before the launch sees those reports. The crash
 * handlers and the store `bugsee_report_fatal` writes to are armed, and the
 * SDK is launched in every other respect, before the first callback runs.
 * Only a launch that itself brought the SDK to that point runs callbacks
 * (one that returns ALREADY_LAUNCHED, or INVALID_STATE without having
 * launched, runs none): a caller that a callback threw out of its own
 * launch call therefore started the SDK and is the one to stop it. Should
 * the SDK have been stopped meanwhile, by one of those callbacks or by
 * another thread, that stop or shutdown does nothing and says so, unless
 * another component has launched the SDK again since, which a caller that
 * never saw its launch return cannot rule out. The budget is the SDK's own
 * time: a callback run inside the call adds its own, and the
 * budget is checked between callbacks.
 *
 * Launching while launched changes nothing and returns ALREADY_LAUNCHED:
 * the caller did not start the SDK and must not stop it. The one exception
 * is a forked child that has no state of its own yet: its launch revives it
 * (level 2, a session of the child's own, which the child's caller
 * owns and ends with `bugsee_shutdown`) and still returns ALREADY_LAUNCHED, so
 * that a binding's ordinary rule works unchanged in a pool worker. Use
 * `bugsee_relaunch` to apply new options.
 *
 * A launch from ENDED (after `bugsee_shutdown`) begins a new session as a
 * launch from an early start takes one over: the handlers and the store that
 * `bugsee_shutdown` left armed stay, the signal set of this launch replaces
 * the old, and what `bugsee_report_fatal` stored since the shutdown is built
 * into a report first.
 *
 * Returns OK, ALREADY_LAUNCHED, INVALID_ARGUMENT (NULL, or no application
 * token), INVALID_STATE (a stop is in progress, a launch on another thread
 * that this call waited for did not succeed or was still not over after
 * several seconds, or the SDK was stopped
 * while this launch was running: it is then stopped, an early start
 * included, whether or not the launch would have succeeded (or, if a
 * `bugsee_shutdown` waited for this launch and ended it, ENDED with capture
 * armed); or a callback it ran
 * forked and this is the child, which is in the state of any child of a
 * launched process: see the fork rules above), IO, INTERNAL.
 * The status tells the truth about ownership: once this call has itself
 * launched the SDK it returns OK or INVALID_STATE and nothing else, and a
 * failure the SDK contains after that point goes to the diagnostics, not
 * to the status. Any other status means this call launched nothing, no
 * stop was noted while it ran, and it changed nothing: an early start it found is still in place, with its
 * crash handlers and its store, and still belongs to whoever made it.
 * Ownership: `options` is read, not consumed. Threads: any. Signal handler:
 * no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_launch(const BugseeOptions *options);

/*
 * Stop, then launch with `options`, as one step that no other lifecycle call
 * can interleave with. NULL `options` relaunches with the options in effect.
 * [planned]
 *
 * A relaunch that fails before the old session is ended
 * (INVALID_ARGUMENT, IO, UNSUPPORTED, INTERNAL) changes nothing: the SDK
 * stays launched with the options in effect, and whoever owned it still
 * does. (Evidence a `bugsee_report_fatal` stored meanwhile in a store the
 * failed call had armed is kept and filed; the same holds for a failed
 * launch.) Only INVALID_STATE leaves it not launched: once the old session has
 * been ended the call returns OK or INVALID_STATE and nothing else, and a
 * failure the SDK contains after that point goes to the diagnostics.
 *
 * Returns OK, INVALID_STATE (not launched, or stopped meanwhile), and as
 * `bugsee_launch`, except that NULL is valid here and there is no
 * ALREADY_LAUNCHED.
 * Ownership of `options`, threads, signals, callbacks: as `bugsee_launch`.
 * A relaunch never changes who owns the SDK, whatever it returns and
 * whether or not a callback threw its caller out of it.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_relaunch(const BugseeOptions *options);

/*
 * Stop the SDK and end the session cleanly, without waiting for uploads:
 * what is captured is persisted, and reports still queued stay queued for the
 * next launch. Also ends an early start that no launch took over. It is the
 * call that DISARMS: the crash handlers come out (where a handler installed
 * later still chains to ours, ours stays as a pass-through) and the store that
 * `bugsee_report_fatal` writes to is retired, which `bugsee_shutdown` does not
 * do; from ENDED (after a shutdown) that is all it does, and it returns OK.
 * Evidence stored by `bugsee_report_fatal` is never discarded by a stop. Polled
 * callbacks the calling thread may run are run first. Blocks for a bounded
 * time: a few seconds at most of the SDK's own, plus the time of the
 * callbacks it runs; a transport request still running is waited for 2
 * seconds at most and then given up (see `bugsee_set_transport`). Called
 * from inside a callback, it first ends that
 * callback's turn. Only the caller that started the SDK should stop or shut
 * it down:
 * the one whose `bugsee_launch` returned OK or that a callback threw out of
 * its own launch call, or, where no launch followed, the one whose
 * `bugsee_start_early` returned OK. That last case has a limit: finding
 * that no launch followed (`bugsee_state` says EARLY) and stopping are two
 * calls, and a launch made by another component between them takes the
 * early start over and is then stopped by this call. Where other
 * components of the process may launch the SDK, leave the early start in
 * place instead: BUGSEE_OPTION_EARLY_EXIT_HOOK ends it at exit.
 *
 * It runs those callbacks before it begins to stop, and none after, except
 * the queued STOPPING and STOPPED events, delivered once the state has settled
 * to the listeners the calling thread may run. While a
 * launch is still starting the SDK, the stop is noted and returns OK at
 * once: the launch stops before it runs any callback and returns
 * INVALID_STATE to its caller. That holds for a launch that fails as well:
 * it ends an early start or an ended session it found (and disarms it): a
 * stop that returns OK is followed by STOPPED unless a start call that began
 * before it returned entered after it (which orders that start after the
 * stop), or a start call began after it returned; a start waiting behind a
 * launch whose stop was noted returns INVALID_STATE and arms nothing.
 * While a shutdown is running, a stop makes it a stop (the capture it would
 * have left armed is disarmed), waits for it and returns OK.
 * While another stop is running, it waits for that one, which is bounded as
 * above, and returns NOOP; called from a DIRECT callback on an SDK thread it
 * returns NOOP without waiting. A stop waits for a DIRECT callback still
 * running on an SDK thread, and for a polled one still running in another
 * thread's pumping call, no longer than that callback's deadline; that
 * time is part of its bound.
 *
 * Returns OK, NOOP (already stopped, or stopped by a stop already running; in
 * a forked child that has no state of its own, once an earlier stop has put
 * the capture it inherited out of action; the stop that does it returns OK), INVALID_STATE (a callback it ran forked, and
 * this is the child).
 * Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_stop(void);

/*
 * Persist everything captured so far and try to deliver every queued report,
 * waiting up to `timeout_ms`. The SDK keeps running. While it waits it runs
 * the polled callbacks the calling thread may run (POLLED ones it registered,
 * and POLLED_ANY ones). Called from inside a callback, it first ends that
 * callback's turn, and runs none. What it drains includes evidence that
 * `bugsee_report_fatal` stored in this process and no report has been built
 * from yet.
 *
 * OK means nothing is left for THIS PROCESS to send, not that the server has
 * everything: an upload that the host's transport has taken over
 * (BUGSEE_TRANSPORT_DONE for an UPLOAD request) is not waited for, only its
 * outcome is applied if the host has already told it. BUGSEE_INFO_STATS
 * counts the uploads the host holds. With a polled transport it also runs
 * the transport requests that are ready, within `timeout_ms` (see
 * `bugsee_set_transport`).
 *
 * Returns OK (queue empty), TIMEOUT (not drained; nothing is lost where
 * storage is on disk), NOT_LAUNCHED (also after `bugsee_shutdown`),
 * INVALID_STATE (a callback it ran forked, and this is the child).
 * Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_flush(uint32_t timeout_ms);

/*
 * `bugsee_flush`, then end the session: the call to make from a runtime's
 * own exit hook, before a deliberate exit. The session ends cleanly
 * whatever the flush returned, and the SDK is then ENDED
 * (BUGSEE_STATE_ENDED): nothing runs any more (no SDK worker thread, no upload, no
 * recording call is accepted; what only the armed capture needs, the Windows
 * crash handler's watchdog and the termination watcher, stays), but, as after the SDK's own exit hook
 * (BUGSEE_OPTION_FLUSH_AT_EXIT), the crash handlers and the store of
 * `bugsee_report_fatal` stay armed until the process is gone. What the process
 * does after this call (a runtime's teardown after its exit hooks,
 * finalizers, static destructors) is therefore still captured: a native crash
 * there is reported by the next launch, and `bugsee_report_fatal` stores. The
 * run is not reported as an abnormal exit, since its session ended cleanly.
 * `bugsee_stop` is the call that disarms (from ENDED it returns OK), and a
 * launch from ENDED begins a new session. From an early start it ends the
 * early session cleanly as BUGSEE_OPTION_EARLY_EXIT_HOOK does (the clean-end
 * mark is written, the state is ENDED, capture stays armed) and returns OK,
 * so that a process that only started early (a pre-forking master) is not
 * reported as an abnormal exit; in a forked child that has no session of its
 * own it ends nothing and returns NOT_LAUNCHED. A shutdown that finds a stop
 * in progress waits for it and returns NOT_LAUNCHED; one that finds another
 * shutdown (the SDK's own exit hook is one) in progress waits and returns
 * NOT_LAUNCHED too, and never changes what the other is doing; one that finds
 * a launch in progress on another thread waits for it to settle, at most as
 * long as a second launch does, and then acts on the state the launch left
 * (it ends a launched SDK or an early start it finds, and returns what that
 * returns); if the launch is not over by then it changes nothing and returns
 * INVALID_STATE. Every wait of the SDK's own exit hooks that run at a
 * normal exit (the CRT or `atexit` path), a wait for a shutdown already
 * running included, is cut to the hook's own timeout (BUGSEE_OPTION_FLUSH_AT_EXIT;
 * the early hook waits for nothing), after which the hook takes the final step
 * (the clean-end mark, written last and only with no fatal call or native handler in flight) and returns, so that a callback stuck in a finalizing interpreter cannot
 * hold the process past the time its supervisor allows. On Windows the
 * `ExitProcess` path is different: every other thread is already dead, so the
 * hook waits for nothing, takes every lock with `try_lock` and, if a lock or a
 * transition is found busy, does nothing and leaves the run an abnormal exit
 * (the safe side).
 *
 * Returns OK, TIMEOUT (ended, with reports still queued), NOT_LAUNCHED
 * (nothing to end: stopped, ended already, or a child with no session),
 * INVALID_STATE (a callback it ran forked, and this is the child; or a launch
 * it waited for was still not over).
 * Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_shutdown(uint32_t timeout_ms);

/*
 * The SDK's state: one BUGSEE_STATE_* value (ENDED after `bugsee_shutdown`).
 * One atomic read. In a forked
 * child that has not yet made a recording or lifecycle call it is the state
 * the parent had at the fork, or the settled state nearest to it if the
 * parent was launching or stopping.
 *
 * Threads: any. Signal handler: no. Never fails.
 */
BUGSEE_API int32_t BUGSEE_CALL bugsee_state(void);

/*
 * Stop recording entries and reports until `bugsee_resume`. Crash capture
 * stays armed. Returns OK, NOOP (already paused), NOT_LAUNCHED.
 *
 * Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_pause(void);

/*
 * Resume after `bugsee_pause`. Returns OK, NOOP (not paused), NOT_LAUNCHED.
 *
 * Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_resume(void);

/*
 * For a host that has no graceful shutdown of its own: a host that has one
 * (a server framework, a runtime that handles SIGTERM itself) calls
 * `bugsee_shutdown` from it and does not call this. Opt in to a flush when
 * the process is asked to terminate (SIGTERM and
 * SIGINT on Unix, console control events on Windows), waiting up to
 * `timeout_ms`. The signal is never taken from the host: its previous handler
 * still runs. Valid before launch, and it may start a watcher thread then.
 * Calling again updates the timeout; 0 turns the flush off and leaves the
 * handler chained. No host callback runs from it, and it starts no transport
 * request (a flush here persists what was captured and waits for what the
 * library's own client can send).
 *
 * What follows depends on what the signal had before, and is decided in the
 * same way in every state, inside the SDK's own handler:
 *   - A signal that is ignored when the SDK would arm it is never armed (no
 *     handler is installed over SIG_IGN: it would end the ignore across exec
 *     and interrupt system calls that never were); it stays ignored and
 *     nothing is flushed for it.
 *   - A handler of the host's that was in place before ours is called at
 *     once, from the SDK's own handler as the chain, and decides: the SDK
 *     flushes what it has (where there is a session) and returns, ends
 *     nothing, restores nothing and kills nothing.
 *   - A handler installed AFTER ours that chains to ours (tokio, signal-hook)
 *     is a host that has chosen to handle the signal: when ours runs and the
 *     action in force for the signal is not ours any more (read with
 *     `sigaction` inside the handler), the SDK does the same as for an earlier
 *     handler, and the later handler decides how the process goes on. This
 *     detection works with plain C handlers, tokio and signal-hook (all
 *     chain from their own handler). A transparent forwarding layer that is
 *     not a decision of the host (PHP's Zend Signal Handling) is misread as
 *     one; PHP pcntl, PHP-FPM, Go and the Windows console are not covered.
 *     Two limits. A later handler that
 *     chains by restoring the previous action and re-raising (CPython's
 *     `faulthandler.register(sig, chain=True)`) makes ours the action in force
 *     when it runs, so it is not detected and the SDK acts as if alone (case
 *     below: flush, end the session, end the process, after the dump). Do not
 *     register it on a termination signal: registered BEFORE the SDK arms, it
 *     is the earlier handler, and it re-raises the signal while ours runs, so
 *     the process dies by the default action as soon as ours returns, with no
 *     flush and no session end. A later handler that
 *     replaces ours WITHOUT chaining (Python `signal.signal` and asyncio,
 *     PHP `pcntl_signal`, Perl `%SIG`) is never followed by ours: no flush, no
 *     session end there; the host's handler must end the process normally
 *     (`sys.exit`, `exit`), so that the binding's exit hook makes the
 *     shutdown.
 *   - When ours is the action in force and the action recorded was the default
 *     (which ends the process), the SDK ends the process by the signal: where
 *     there is a session it flushes and ends the session (as
 *     `bugsee_shutdown` does, running no host callback); from an early start
 *     it ends the early session; in STOPPED,
 *     ENDED and in a forked child with no session of its own there is nothing
 *     to write. Then, in every state and whatever the session end returned (a
 *     launch or a stop still running included), it first READS the action in
 *     force and swaps the default in only when the SDK's own handler is still
 *     in force, so a handler the host installed during the flush is never
 *     touched; the swap is ONE `sigaction(sig, &default, &old)` call, whose
 *     read-back covers the remaining race: if `old` is not ours it puts `old`
 *     back and sends the signal all the same, so that handler receives it and
 *     decides. A handler installed between the read and the swap can still be
 *     lost to a pending second signal (inherent; swapping first loses the host's
 *     handler far more often than reading first). The order
 *     narrows the window, it does not close it: from the swap to the put-back, a few instructions, the default
 *     action is in force over the host's handler, and a second delivery of the
 *     signal in that window ends the process by the default action without
 *     the host's handler running; a `sigaction` of the host's that lands in the
 *     window sees the default as its previous action and is itself overwritten
 *     by the put-back. It then sends
 *     the signal to the process with `kill` on the process
 *     id, not to the thread that does it (an SDK thread blocks the signals, so a
 *     `raise` on it would stay pending for ever), so that the process dies by
 *     it with the status its parent expects, and no abnormal exit is reported
 *     for it. Every wait on this path (for a running callback, for a transport
 *     call) is cut to what is left of `timeout_ms`.
 *
 * THE FINAL STEP, one rule for every path that ends the process (this kill,
 * the SDK's exit hooks, the Windows close and shutdown handlers; not logoff,
 * which ends nothing): the clean-end mark is written LAST, immediately before
 * the process is allowed to end, and only if no fatal call or native handler
 * is in flight (`deaths_in_flight` is not 0; the writer's own hold on `dir_users` does not count); if one is, the
 * path waits for it, within what is left of its own bound, and if it is still
 * there it writes NO mark, so a death being written is never hidden behind a
 * clean end (the run is at least an abnormal exit, which recovery reports).
 * This holds in every state with an armed store (EARLY, LAUNCHED, ENDED, a
 * level-1 child), where the path writes a mark or not; `bugsee_shutdown`,
 * `bugsee_stop` and the early shutdown write theirs under the same condition
 * too. A death that begins AFTER the check is covered by recovery: a fatal call
 * or native handler creates its temporary file under a reserved name
 * `ev-<run key>-<sequence>.part` (no other temporary carries it), and a dead
 * run that left one has its clean-end mark voided: the run is then judged as
 * one with no clean end, under the death-window rules (inside the window it is
 * that death; outside, an abnormal exit or a crash), and the temporary is
 * filed as evidence if it is complete (a header-declared length matched by the
 * file, or a trailer written last). A call that fails after the create
 * removes its temporary (`unlinkat`; on Windows delete disposition). Recovery
 * voids the mark durably first (rename or remove it), then files a complete
 * temporary through the two-phase handover by its sequence number, then
 * deletes it, as the evidence file of that handover (removed in its step 3,
 * before publishing; the consumed-by-sequence rule covers it); any other
 * leftover temporary of a dead run is discarded (never a live run's). The
 * clean-end mark records the run's sequence high-water mark, the next number
 * to be assigned, read (sequentially consistent) BEFORE the in-flight check,
 * so a call that starts after the check has a number at or above it (a fatal
 * call or native handler takes its sequence number only AFTER it has raised
 * `deaths_in_flight`; the mark writer reads the counter, then checks the word,
 * then writes; every lower number belongs to a call that has returned): only a temporary
 * at or above it voids the mark, so one whose cleanup failed in a run that
 * lived on and ended cleanly does not (the mark compared is the latest one
 * of the run, across the sessions it reached through the forward records, and
 * a live process retries a failed removal on its capture worker's turns). The cost of writing it last: a
 * supervisor's SIGKILL that arrives during the flush gives an abnormal exit.
 * While a launch or takeover is unsettled the final step writes the mark into
 * every store that is armed and not retired, old and new; a store armed by a
 * racing launch after it gets none (that process is ending: an abnormal exit,
 * the safe side). The signal handler itself never waits and a fatal call never
 * kills: the final step belongs to the watcher.
 * A process that is a pid-namespace init (`getpid() == 1` on Linux, a container's
 * PID 1, tested when arming and again inside the handler, since a fork child
 * after `unshare` is pid 1 with the handler inherited, and there the handler
 * only passes the signal on) does not arm a signal whose action is the
 * default, as for SIG_IGN: the
 * kernel drops a default-action signal that init sends itself, so the process
 * would flush, end its session and go on unrecorded until SIGKILL.
 * A second delivery of the signal while the flush runs ends the process at once
 * with the default action (set with the same read-then-swap) in the last case only; in the others it is chained or
 * returned like the first and starts no second flush. The handler is armed
 * only together with its watcher thread (the handler tests, async-signal-safely, that the watcher's owner pid is the raw `getpid` system call's value on Linux and Android and that the watcher is alive; on a mismatch (a signal in the short window after a fork before the hook has restored the actions, or a watcher that has ended) it first applies the case-(3) test, and when the action in force is not ours returns or calls the recorded handler if that is a function and never restores or kills; only when ours is in force it behaves as if the SDK were absent: it calls the recorded earlier handler, or, for a recorded default, restores the default (read first, then the one swap) and kills the process with a freshly read raw `getpid`; the fork protocol blocks the termination signals on the forking thread in its prepare hook, saving that thread's previous mask, and unblocks in the parent and child hooks only the termination signals that were not already blocked in the saved mask (`SIG_UNBLOCK`, so a change another fork handler made to the mask is kept), the child's after the signal restore; it never leaves the host's mask changed by the SDK; the saved mask is kept after the registry lock is taken): a failed watcher creation makes this
 * call fail (INTERNAL, nothing armed), and the fork hook puts the recorded
 * actions back in a child, with `sigaction` (async-signal-safe), for each
 * signal whose action in force is the SDK's own handler and for no other (a
 * handler the host installed after ours is left in place, case above): there a
 * termination signal then has its original action, as without the SDK, and a
 * fatal call in flight is cut by it as it would be without the SDK, until the
 * child's level 2 or its own `bugsee_launch` restarts the watcher and arms the
 * handler again, in that order, and, for a signal the hook left chained under a later handler, only while the action in force is still the handler the hook recorded as found there (then it keeps the inherited recorded previous action, installs nothing and only starts the watcher, so that no cycle forms); where the action in force has changed since (PHP-FPM sets its workers' termination signals to the default after the fork) it is armed by the ordinary rules with the action in force then as the previous one, unless that action is the SDK's own, when the inherited recorded previous action is kept. The hook records, per signal, the handler it found in force. This call made in a level-1 child records the
 * timeout and arms at that point; it neither starts level 2 nor fails there: it returns OK with arming deferred, and a binding must not
 * take that OK as armed in the child's first window. The deferred arming covers every signal of the recorded request (those the parent armed and those only this child's own call asks for, by the ordinary rules: SIG_IGN, pid 1, the action in force then as the previous action); the one exception is a signal left chained under a later handler whose action in force is unchanged, for which it installs nothing. The restored set is inherited and accumulates over nested forks, and only the re-arm clears it. While the handler calls the recorded handler for a signal on a thread, a nested entry for the same signal on that thread returns without chaining again (a host that re-installed a chaining handler over ours cannot make a loop). A native crash handler blocks the
 * termination signals in its `sa_mask` and also with `pthread_sigmask` at its
 * entry (async-signal-safe; a later handler that chains into ours runs with its
 * own mask), restoring it before it calls an earlier handler (to the mask the
 * kernel would have set for that handler) and on the recover-and-return path,
 * so that such a signal never runs on a thread inside the SDK's own work.
 *
 * On Windows, Ctrl-C and Ctrl-Break are flushed in the handler, within
 * `timeout_ms`, and passed to the next handler (the console handlers run
 * newest first, so a host handler registered before this call, Python's
 * KeyboardInterrupt for one, runs after the flush: a known cost, which a small
 * `timeout_ms` bounds; the session is ended by the exit hook below if the
 * process then ends); close and shutdown end the process whatever is done, so
 * the session is ended in the handler (ENDED), with the final step last,
 * within the 5 seconds the system allows: the whole path has the budget
 * min(`timeout_ms`, 4 s) and every wait on it (flush, session end, the in-flight
 * wait) is cut to what is left of it, so that the final step is reached in time. Logoff is flushed and passed on, ends
 * nothing and writes no mark (a service receives it whenever any user logs off and goes on; a
 * service is ended by its own shutdown control, which calls `bugsee_shutdown`). Once this call has been made an `ExitProcess` hook is always
 * registered: it ends the session if one is running, with no wait and with
 * `try_lock` only on what a killed thread may hold (see the exit options), and
 * leaves the exit abnormal if a lock, a transition or an in-flight fatal call
 * or native handler is found busy (a thread killed in the middle of a write). The exit
 * code the parent sees is the system's own (STATUS_CONTROL_C_EXIT for Ctrl-C);
 * the SDK does not change it.
 *
 * Returns OK, UNSUPPORTED, INTERNAL.
 * Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_set_termination_flush(uint32_t timeout_ms);

/*
 * Where the SDK keeps its state, as a set of BUGSEE_STORAGE_* bits written to
 * `*out_flags` (0 and NOT_LAUNCHED when stopped; after an early start or a
 * `bugsee_shutdown`, the bits of the store that is still armed, with OK).
 *
 * Returns OK, NOT_LAUNCHED, INVALID_ARGUMENT (NULL).
 * Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_storage_status(uint32_t *out_flags);

/*
 * Delete what the SDK has collected on this device: the capture data always,
 * and more as `flags` (BUGSEE_DELETE_* bits) say. The user identifier and
 * attributes are kept. The state must be STOPPED: not ENDED either, whose
 * store is still armed (call `bugsee_stop` first). Only what no running
 * process can still be using is deleted: what another process that shares
 * the data directory holds (a session of its own, or one its fork children
 * may still write fatal evidence into) is left alone, whatever the flags.
 * An upload the host has taken over (a background transfer of a bundle) is
 * not stopped by this call: the SDK cannot cancel it (there is no cancel in
 * 1.0) and the host, which knows what it holds, cancels its own transfers
 * when it calls this.
 * [planned]
 *
 * Returns OK, INVALID_STATE (not stopped), IO, UNSUPPORTED.
 * Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_delete_data(uint32_t flags);

/* ==== Host and crash capture ============================================== */

/*
 * Name a further language runtime living in this process (an interpreter
 * embedded in a C host, a second binding), so that crash reports list it.
 * The first runtime is the one the launch options name. Registering a name
 * again updates its version. `version` is optional. Valid in every state; kept across launches.
 *
 * Returns OK, INVALID_ARGUMENT (no name).
 * Ownership: inputs borrowed. Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_register_runtime(const char *name, size_t name_len,
                                                            const char *version,
                                                            size_t version_len);

/*
 * Give the CALLING THREAD an alternate signal stack, so that a stack overflow
 * on it still reaches the crash handler. Call it early on every thread the
 * host creates. Threads the SDK starts prepare themselves. Valid in every
 * state. Repeating it is cheap. A stack the thread already has is kept, even
 * if it is small. The SDK owns the stack it makes and releases it when the
 * thread exits.
 *
 * Returns OK (the thread has an alternate stack), NOOP (nothing to set up on
 * this platform), INTERNAL (the stack could not be mapped).
 * Threads: any; acts on the caller only. Signal handler: no (it allocates).
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_prepare_current_thread(void);

/*
 * Name a file to attach to any crash report of this process, read when the
 * report is built (usually on the next launch). For evidence that the host
 * writes itself at crash time, such as an interpreter's own traceback dump.
 * `name` identifies the slot: the same name again replaces it, and a NULL
 * `path` removes it. `mime` is optional. The file is not opened by this
 * call.
 *
 * The call works in every state and the registration lasts for the
 * process: it covers an early start, every launch and relaunch, and is
 * kept across a stop. It belongs to the process that made it: a crash
 * report takes only the files its own process registered, so a forked
 * child has none until it makes the call itself, with a file of its own
 * (not the parent's path, and not a descriptor inherited from the parent).
 *
 * The file must be this process's own: give it a name no other run uses
 * (one that carries the process id and a time the host reads when it
 * starts; not the system's start time of the process, which a program
 * that replaces itself with `exec` keeps), and never reuse or truncate the
 * path of an earlier run, whose report may not have been built yet.
 *
 * While the process lives the file is the host's: a report built in the
 * live process (after a `bugsee_report_fatal` it survived) takes a copy,
 * and a replaced or removed entry leaves its file alone, for good: such a
 * file is the host's to delete. Once the process
 * has ended the file is the SDK's to remove, however the process ended:
 * the registration is recorded in the SDK's storage when it is made, and a
 * later launch deletes the files an ended process had registered once it
 * has built the last report of that process, or found that there is none
 * to build. A host never needs to clean up after a dead process, and must
 * not. One exception: a NEW registration made while no store is armed
 * (before any start, or after a stop) is only held in memory until the next
 * early start or launch records it; if the process ends before that, or the
 * SDK keeps its state in memory only, the SDK never learns of the file and
 * it stays the host's. Should recording fail
 * at that start, the start goes on without the registration and
 * the SDK's diagnostics say so. A REMOVAL or a REPLACEMENT is not held back:
 * it is written, in every state, to the record this process run already
 * has. That record is a small file of the run in the data directory, which a
 * stop does not remove (only the launch that settles the run once the process
 * has ended does), so a call made while the SDK is stopped still takes the
 * old path out of it, and no later launch deletes a file the host was told is
 * its own again. Where no record exists there is nothing to delete a file
 * by.
 * Counts against the attachment limits. [planned]
 *
 * Returns OK, LIMIT_EXCEEDED, INVALID_ARGUMENT, UNSUPPORTED, IO (the
 * registration could not be recorded, or the old path could not be taken out
 * of the record; the call was not made and the entry stays as it was).
 * Ownership: inputs borrowed; the file is the host's while the process
 * lives and the SDK's to delete once it has ended. Threads: any. Signal
 * handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_set_crash_attachment(const char *name, size_t name_len,
                                                                const char *path, size_t path_len,
                                                                const char *mime, size_t mime_len);

/* ==== Reporting errors ==================================================== */

/*
 * Report an error the host caught, or one that escaped a thread or task while
 * the process lives on. Files a non-fatal error.
 *
 * `document` is `document_len` bytes of a JSON object, the exception handoff
 * document:
 *
 *   { "exception": { "language": "python", "name": "ValueError",
 *                    "reason": "bad input", "uncaught": false,
 *                    "frames": [ { "data": { "member": "run",
 *                                            "member_class": "app.jobs",
 *                                            "source": "jobs.py",
 *                                            "full_path": "/srv/app/jobs.py",
 *                                            "line": 42, "column": 8 },
 *                                  "in_app": true } ],
 *                    "cause": { ... }, "aggregate": [ ... ] },
 *     "timestamp": 1766400412345, "domain": "...", "signature": "...",
 *     "os_thread_id": 11921, "threads": [ ... ], "modules": [ ... ] }
 *
 * Only `exception` is required, and in it only what the host knows; the
 * language defaults to BUGSEE_OPTION_HOST_LANGUAGE. An optional top-level
 * "report" object sets this report's own "summary", "severity", "labels",
 * "attributes" and "user_identifier", which maps to
 * BUGSEE_REPORT_USER_IDENTIFIER and lets a server host that serves many users
 * in threads or workers name the user of one report without the process-wide
 * scope. Frames run innermost first. `exception.uncaught: true` marks
 * an error nobody caught that the process survived. Reading is tolerant: a wrongly
 * typed or out-of-range field loses that field and not the report (DEGRADED),
 * bytes that are not UTF-8 are converted and a lone surrogate escape is
 * repaired (neither is DEGRADED: the caller could not have done better), and a buffer that is not a JSON object at all is filed as an
 * error named "Error" with the text as its reason (FALLBACK); an empty
 * document is filed that way too, with an empty reason. One thing is refused
 * for its content: `"handled": false`, which means the caller wanted
 * `bugsee_report_fatal` (INVALID_ARGUMENT). A document over
 * BUGSEE_LIMIT_ERROR_DOCUMENT is refused for its size (LIMIT_EXCEEDED), and
 * so is a NULL `document` with a length other than 0 (INVALID_ARGUMENT). The
 * report is queued; this call does not wait for it.
 *
 * Returns OK, DEGRADED, FALLBACK, DROPPED, NOT_LAUNCHED, LIMIT_EXCEEDED,
 * INVALID_ARGUMENT.
 * Ownership: `document` is borrowed. Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_report_error(const void *document,
                                                        size_t document_len);

/*
 * Report an uncaught error that is about to end the process. Call it from
 * the host's last-resort hook, before the runtime exits. Files a crash.
 * [planned]
 *
 * `document` is the same handoff `bugsee_report_error` takes; `handled` and
 * `fatal` in it are ignored. The call stores the evidence where it survives
 * the death of the process, and returns. A status of zero or more means it
 * is stored; a negative status means it is not: this function never returns
 * a positive status for nothing done. The report is built and sent later: in
 * this process if it lives long enough, otherwise by the next launch. The
 * run is then explained by this report and is not also reported as an
 * abnormal exit.
 *
 * What the call does on the calling thread, and nothing more: read the
 * calling thread's id and the time, read and set a few atomics of the SDK's
 * state, check that the place it writes to is still the one that was armed,
 * measure the document, and write one file (create, write, rename). It makes no heap allocation, uses no thread-local
 * storage, takes no lock, starts no thread, calls no host callback of any
 * kind (the transport is one), does no network I/O, does not parse the document
 * and does not set `bugsee_last_error`. Its work is bounded by the size of the document; the
 * time of the file write is the file system's. It works while the host holds
 * its own locks, during interpreter shutdown, from an exit handler or a
 * destructor, from inside a Bugsee callback, when the heap is exhausted, and
 * in a forked child that has made no other SDK call. It is written to the
 * constraints of a signal handler but is NOT promised to be
 * async-signal-safe: do not call it from one.
 *
 * It never refuses a document for its content. A document of up to
 * BUGSEE_LIMIT_FATAL_DOCUMENT bytes is stored whole and read tolerantly when
 * the report is built, as by `bugsee_report_error`. The call itself looks
 * only at the first byte that is not white space: if that is not `{`, or the
 * document is empty, the status is FALLBACK and the text will be filed as
 * the reason of an error named "Error" (a document that starts as an object
 * and is broken further in is found, and filed the same way, when the report
 * is built). A buffer over the limit is not kept whole: its first
 * BUGSEE_LIMIT_FALLBACK_TEXT bytes are stored, to be filed the same way, and
 * the status is FALLBACK. So the death is on file either way and no binding
 * needs a retry.
 *
 * Calls that no report has been built from when the process dies make one
 * crash report: the earliest call is the report and the later ones are kept
 * with it, as long as each came within 30 seconds of the one before; a call
 * later than that starts a death of its own. At most
 * BUGSEE_LIMIT_FATAL_PENDING calls of one death wait unbuilt at once; a host
 * that calls this in a loop gets LIMIT_EXCEEDED from the fifth call until a
 * slot frees (in EARLY, ENDED and a level 1 child, where nothing builds in
 * process, until the 30-second death window of the latest stored call closes): nothing is written for those calls and the four kept are the
 * earliest. A native
 * crash within 30 seconds after a stored call is taken as part of the same
 * death (a runtime aborting during its own teardown): it is not filed as a
 * second report and is not merged into this one. A later call of this
 * function within those 30 seconds is part of the same death too: if a
 * report was already built from the earlier call, the later one is filed as
 * an error and not as a crash. A process still running 30 seconds after
 * its last such call is taken to have lived on: from then on a call of this
 * function or a native crash is a death of its own, and so is an abnormal
 * exit of a launched SDK (an early start that was never launched records
 * no activity, so its abnormal exit cannot be told from the earlier call's
 * and stays with it). The
 * 30 seconds are measured on a clock that setting the system time does not
 * move, wherever the SDK can use one.
 *
 * It needs somewhere to write: an early start or a launch made in this
 * process, or inherited across one or more forks, and not stopped with
 * `bugsee_stop` in this process since. A stop or an exit of the parent or of
 * another ancestor after the fork does not take it away.
 * Otherwise (never started, stopped, storage in memory only, or crash
 * reporting turned off with BUGSEE_OPTION_DETECT_CRASH) nothing is stored
 * and it returns INVALID_STATE. After the pid check a call raises its in-flight count,
 * then loads the current store; if that store is found retired (a launch is
 * taking over from another store, see `bugsee_launch`) it reloads the
 * current one once, still holding the count, and goes on, lock-free and
 * bounded; the native crash handler does the same. "Retired" is decided once,
 * on the store held after that single reload: INVALID_STATE is for a store
 * that is retired and has no successor (a stop), never for one a takeover
 * retires while the call holds its count (the retirer waits for the count and
 * the call's write into it is kept). A rollback of a failed launch makes the
 * old store current again before it retires the new one. The count increment,
 * the loads of the current store and of its retired flag, the retirer's stores
 * of both and its load of the count are sequentially consistent (a fence
 * between each side's store and load is the same): with only acquire and
 * release a retirer MAY see a count of 0 (shown on Apple silicon, not
 * reproduced on every aarch64 CPU) and close a descriptor the call is
 * about to use. Every writer that goes through a store's directory descriptor
 * (a fatal call, the native handler, a clean-end mark, a run-explained marker
 * written outside the lifecycle lock) holds the count the same way. There are
 * TWO sequentially consistent counters: `dir_users`, raised by every writer
 * that goes through a store's directory descriptor (what retirement waits
 * for), and `deaths_in_flight`, raised only by a fatal call and the native
 * handler (what the final step, the native handler's spin and the Windows
 * `ExitProcess` hook test). `deaths_in_flight` is ONE sequentially consistent
 * word with two fields, fatal calls and native handlers: the final step and
 * the Windows hook test the whole word for 0; the native handler's spin tests
 * only the fatal-call field (less its own hold when the fault was inside a
 * fatal call on the same thread), so two native handlers cannot deadlock on
 * this word. Among native handlers the EARLIER fault wins: the first to enter
 * takes a process-wide first-wins gate (one atomic, cleared in a fork child);
 * a handler on another thread waits for the holder at the gate, bounded, with
 * atomics, a clock read and nanosleep only, and never restores the default
 * action or re-raises while the gate is held (in a pid-1 process, where the kernel drops every self-raised
 * default-action signal except a real fault and the re-raise would return,
 * the last step lowers its field, releases the gate, keeps the evidence and
 * returns instead; the opt-in QUIT and PIPE kinds are not armed there while
 * their action is the default, since the kernel drops them from outside too), so the process cannot die under
 * the first fault's half-written evidence (within the waiter's bound: a
 * takeover after the bound loses an incomplete first file, and the report is
 * then the secondary fault). The holder never waits for the gate, and
 * releases it (by compare-and-swap from its own value, so a late release never
 * clears a taker's hold) where it lowers its field (just before it calls an
 * earlier handler, and on the retract-and-return path); a waiter whose bound
 * runs out writes its own evidence if it has not, takes the gate over by
 * compare-and-swap and goes on as holder. One death is one report: a run's native evidence files are one death,
 * the earliest complete file is the report and later ones are folded in or
 * dropped, never filed separately. A native handler keeps its field until it restores the default action
 * and re-raises; it lowers it just before calling an earlier handler, which
 * may leave by `siglongjmp` and never return (the native-marker age test
 * covers the short gap). A mark or marker writer raises only `dir_users`, so
 * two writers reaching the final step at once never wait for each other. `bugsee_shutdown` and the SDK's own exit
 * hook are not such a stop: they leave the store armed, and a call made
 * after one of them (from an exit handler, a finalizer, a destructor) is
 * stored, and filed by the next launch as the crash it is. It performs no ABI check, and
 * its signature and meaning are the same in every version of this library,
 * so that a binding which has drifted from its library can still file a
 * death. A paused SDK stores it all the same.
 *
 * FIRST, before it raises any counter or writes any shared memory, it
 * compares `getpid()` with the process's recorded pid (set when the first
 * store is armed and replaced by the fork hook in a child, so an ordinary
 * fork child matches; with none recorded, no store ever armed, the call goes
 * on to the state check and returns INVALID_STATE); a process made by a raw `clone` or `vfork` that the
 * fork hook never saw still has the parent's RECORDED pid (and may share its
 * memory) while the kernel gives it a new one, so the comparison fails; the
 * implementation reads the pid with the raw system call on Linux and
 * Android, never through a libc wrapper that caches it (bionic does, and a
 * raw `clone` does not reset the cache); then nothing is written and this returns IO (the native handler writes
 * nothing and passes the signal on).
 *
 * Returns OK, FALLBACK (both stored); INVALID_STATE, LIMIT_EXCEEDED
 * (BUGSEE_LIMIT_FATAL_PENDING calls already wait, or that many are in
 * progress at once), IO (nothing was stored:
 * the process id is not the recorded one, the write failed, the place evidence is written to is no longer the one
 * that was armed, or an internal failure was contained),
 * INVALID_ARGUMENT (NULL with a length other than 0). Never REENTRANT, never
 * PANIC, never INTERNAL.
 * Ownership: `document` is borrowed. Threads: any; the calling thread's id
 * is stored, to tell which of the threads the document lists made the call.
 * It never stands in for a thread the document does not name. Signal
 * handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_report_fatal(const void *document,
                                                        size_t document_len);

/*
 * Report a handled error with the NATIVE stack of the calling thread, for C
 * and C++ code that has no language exception to hand over: a failed check,
 * an error code. `skip_frames` more frames than the SDK's own are left off
 * the top. `reason` is optional; `domain` is optional and groups reports.
 *
 * Returns OK, DROPPED, NOT_LAUNCHED, INVALID_ARGUMENT (no name), UNSUPPORTED.
 * Ownership: inputs borrowed. Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_report_native_error(const char *name, size_t name_len,
                                                               const char *reason,
                                                               size_t reason_len,
                                                               const char *domain,
                                                               size_t domain_len,
                                                               uint32_t skip_frames);

/* ==== Scope =============================================================== */

/*
 * The scope calls (the user identifier and the attributes) work in EVERY
 * state: an identity set before the launch is
 * on the first report. The host's values are kept in memory for the life of
 * the process (a stop does not clear them). Where a store is armed (EARLY,
 * LAUNCHED, ENDED) each change is also written to the session's persisted
 * scope at once, so a crash carries it; where none is (before any start,
 * after `bugsee_stop`) it waits in memory, and the next early start or
 * launch applies it to the persisted scope of the data directory it uses, at
 * every such start: values the host set replace what earlier runs persisted
 * under the same key, a removal removes it there (and stays on record until a
 * later set of that key drops it, so a start into another directory removes
 * it too), and `bugsee_clear_attributes` empties it. Whatever the host set
 * before that launch wins over what an earlier run
 * left. While a launch or a stop is running they are serialized with it: a
 * change made during LAUNCHING is applied to the new store once it is armed,
 * one made during STOPPING is written until the store is retired and kept in
 * memory after, and neither is lost. They also work while paused. In a forked
 * child that has no session of its own they change the child's copy and write
 * it to a small scope record of the child's own run next to its evidence
 * (never into the parent's session files), which the child's report takes and
 * its launch or revival applies; a child that made no scope call has no
 * record and its report takes the session's persisted scope. They are not
 * recording calls: none of them returns NOT_LAUNCHED.
 */

/*
 * Set the user identifier reports are filed under (an e-mail address or any
 * stable id). NULL clears it, and a clear made before the launch clears what
 * an earlier run persisted too. Persisted across runs.
 *
 * Returns OK.
 * Ownership: input borrowed. Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_set_user_identifier(const char *identifier,
                                                               size_t identifier_len);

/*
 * Set an attribute sent with every report. `value_type` is a BUGSEE_VALUE_*
 * value. A value over BUGSEE_LIMIT_ATTRIBUTE_VALUE bytes is refused, and so
 * is a set that would take the keys and values of all attributes together
 * over BUGSEE_LIMIT_ATTRIBUTES_TOTAL bytes; the attribute keeps the value it
 * had. Persisted across runs. Before the persisted attributes of earlier runs
 * are loaded (while no store is armed) the total counts what this process
 * has set; at the launch, persisted attributes that no longer fit are
 * dropped, oldest first, never the host's. (Both limits, 1024 and 25600
 * bytes, are part of 1.0 and every library of this ABI enforces them, since a limit that
 * appeared in a minor would turn an OK into LIMIT_EXCEEDED within a major.)
 *
 * Returns OK, DEGRADED (a JSON value that was stored as text),
 * LIMIT_EXCEEDED, INVALID_ARGUMENT.
 * Ownership: inputs borrowed. Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_set_attribute(const char *key, size_t key_len,
                                                         const char *value, size_t value_len,
                                                         int32_t value_type);

/*
 * Remove one attribute. Returns OK, NOOP (no such key; only where a store is
 * armed: before that, and in LAUNCHING and STOPPING, the removal is recorded for
 * the launch, which applies it to what earlier runs persisted, and the call
 * returns OK), INVALID_ARGUMENT.
 *
 * Ownership: input borrowed. Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_clear_attribute(const char *key, size_t key_len);

/*
 * Remove every attribute, those an earlier run persisted included (before
 * the launch the removal is recorded for it). Returns OK.
 *
 * Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_clear_attributes(void);

/* ==== Timeline: logs, events, traces, breadcrumbs, network ================ */

/*
 * Whether a log line at `level` would be recorded now: 1 or 0. One atomic
 * read, for a host that wants to skip formatting a message nobody keeps.
 *
 * Threads: any. Signal handler: no. Never fails.
 */
BUGSEE_API int32_t BUGSEE_CALL bugsee_log_enabled(int32_t level);

/*
 * Record a log line at `level` (a BUGSEE_LEVEL_* value). The call copies the
 * bytes into a bounded queue and returns: no I/O, no formatting, no waiting.
 * When the queue is full the line is dropped.
 *
 * Returns OK, DROPPED, NOT_LAUNCHED, INVALID_ARGUMENT (unknown level, NULL).
 * Ownership: input borrowed. Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_log(int32_t level, const char *message,
                                               size_t message_len);

/*
 * Record a log line the host captured elsewhere: with its source (a
 * BUGSEE_LOG_SOURCE_* value), an optional tag, and the time it was written
 * (0: now). For a binding that forwards a logging framework or a console.
 *
 * Returns and rules: as `bugsee_log`.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_log_from(int32_t level, int32_t source,
                                                    const char *tag, size_t tag_len,
                                                    const char *message, size_t message_len,
                                                    int64_t timestamp_ms);

/*
 * Record a named event. `params` is optional: a JSON object of parameters.
 * The call copies and returns; the JSON is read later, off the calling
 * thread. Parameters that turn out not to be a JSON object are dropped then,
 * and counted in BUGSEE_INFO_STATS: no status of this call says so. The same
 * holds for the JSON-object arguments of the calls that follow (breadcrumb
 * data, a network event). A trace value given as BUGSEE_VALUE_JSON that is
 * not JSON is not dropped: it is stored as text, and counted.
 *
 * Returns OK, DROPPED, NOT_LAUNCHED, INVALID_ARGUMENT (no name).
 * Ownership: inputs borrowed. Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_event(const char *name, size_t name_len,
                                                 const char *params, size_t params_len);

/*
 * Record the current value of a named quantity that changes over time.
 * `value_type` is a BUGSEE_VALUE_* value.
 *
 * Returns OK, DROPPED, NOT_LAUNCHED, INVALID_ARGUMENT.
 * Ownership: inputs borrowed. Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_trace(const char *name, size_t name_len,
                                                 const char *value, size_t value_len,
                                                 int32_t value_type);

/*
 * Record a breadcrumb. `level` is a BUGSEE_BREADCRUMB_* value; `category`,
 * `type` and `data` (a JSON object) are optional.
 *
 * Returns OK, DROPPED, NOT_LAUNCHED, INVALID_ARGUMENT.
 * Ownership: inputs borrowed. Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_breadcrumb(int32_t level,
                                                      const char *category, size_t category_len,
                                                      const char *type, size_t type_len,
                                                      const char *message, size_t message_len,
                                                      const char *data, size_t data_len);

/*
 * Record one stage of a network exchange the host observed. `event` is a
 * JSON object:
 *
 *   { "id": "r-17", "stage": "complete", "method": "GET",
 *     "url": "https://example.com/items", "status": 200,
 *     "headers": { "content-type": "application/json" }, "size": 512,
 *     "timestamp": 1766400412345, "error": null, "mechanism": "curl" }
 *
 * `id` is the same for every stage of one exchange. `stage` is "before",
 * "complete", "redirect", "error", "abort", "timing" or "websocket".
 * `body` is optional: the raw body bytes of this stage, of any encoding; the
 * SDK applies the body size limit and its redaction, and decides how the
 * bytes are stored.
 *
 * An event that turns out not to be a JSON object, or to have no `id`, is
 * dropped when it is read, and counted in BUGSEE_INFO_STATS.
 *
 * Returns OK, DROPPED, NOT_LAUNCHED, INVALID_ARGUMENT (NULL or empty
 * `event`).
 * Ownership: inputs borrowed. Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_network_event(const char *event, size_t event_len,
                                                         const void *body, size_t body_len);

/*
 * Record many timeline entries in one call. For hosts where each call across
 * the boundary is costly and entries arrive at a high rate: collect them in
 * the host and hand them over in batches.
 *
 * `batch` is `batch_len` bytes (at most BUGSEE_LIMIT_BATCH): records one
 * after another, all integers little-endian, no padding:
 *
 *   u32  size          bytes in this record, this field included (>= 16)
 *   u8   kind          one BUGSEE_ENTRY_* value
 *   u8   level         a log or breadcrumb level; for a trace, the type of
 *                      its value (a BUGSEE_VALUE_* value, as in the single calls: 0 is not
 *                      one, and a record with an unknown value type is kept as text
 *                      and counted); 0
 *                      otherwise
 *   u8   flags         BUGSEE_ENTRY_FLAG_* bits
 *   u8   source        for a log, a BUGSEE_LOG_SOURCE_* value; 0 otherwise
 *   i64  timestamp_ms  0: the time of this call
 *   then fields, until the record's size is used up:
 *     u32 length       0xFFFFFFFF: the field is absent, and no bytes follow
 *     u8  bytes[length]
 *
 * Fields by kind, in order. The first field of a kind is required: a
 * record in which it is missing or marked absent is skipped, is not counted
 * in `*out_accepted`, and makes the status DEGRADED (for a trace, the
 * value is required as well, as it is in `bugsee_trace`). The fields after
 * it may be left out or marked absent:
 *   LOG         message, tag
 *   EVENT       name, params (JSON object)
 *   TRACE       name, value (text or JSON, as the level byte says)
 *   BREADCRUMB  message, category, type, data (JSON object)
 *   NETWORK     event (JSON object, as `bugsee_network_event`), body
 *
 * A LOG or BREADCRUMB record whose level is outside the single call's range
 * is skipped like a record with a missing field (not counted, DEGRADED). A
 * record of an unknown kind, and fields beyond those listed, are skipped,
 * so a newer host can talk to an older library. Malformed input is read as
 * far as it is sound, and the status is then DEGRADED: a record whose size
 * is under 16 or runs past the buffer ends the batch there; a field whose
 * length runs past the end of its record ends that record's fields, and the
 * record is kept with the fields read so far; fewer than 16 bytes left
 * after the last record are ignored. `*out_accepted` (which may be NULL)
 * receives the number of records recorded.
 *
 * Returns OK, DEGRADED (some records skipped, dropped or cut short),
 * NOT_LAUNCHED, LIMIT_EXCEEDED, INVALID_ARGUMENT.
 * Ownership: `batch` is borrowed. Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_capture_batch(const void *batch, size_t batch_len,
                                                         uint32_t *out_accepted);

/* ==== Manual reports and report content =================================== */

/*
 * File a report now with a summary, a description (both optional) and a
 * severity (a BUGSEE_SEVERITY_* value, or 0 for the default), with the
 * context captured so far. The report is queued; the call does not wait.
 *
 * Returns OK, DROPPED, NOT_LAUNCHED, INVALID_ARGUMENT.
 * Ownership: inputs borrowed. Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_upload(const char *summary, size_t summary_len,
                                                  const char *description,
                                                  size_t description_len, int32_t severity);

/*
 * Begin a report the host fills in before sending. The captured context is
 * fixed at this moment, so later activity does not push it out of the window.
 * `*out` is NULL on failure.
 *
 * Returns OK, NOT_LAUNCHED, LIMIT_EXCEEDED (too many reports open),
 * INVALID_ARGUMENT.
 * Ownership: the caller owns `*out` until `bugsee_report_submit` or
 * `bugsee_report_discard`. Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_report_create(BugseeReport **out);

/*
 * Queue a report made by `bugsee_report_create` for upload.
 *
 * Returns OK, NOOP (NULL), DROPPED (sampled out or rate limited),
 * NOT_LAUNCHED (the SDK was stopped, shut down or relaunched since the report
 * was created; the handle is consumed and the report is not kept),
 * INVALID_HANDLE, INVALID_STATE (a report lent to a handler; made from
 * inside a callback the call is REENTRANT before that is looked at).
 * Ownership: consumes `report` on every return, PANIC and INTERNAL
 * included, except the three that mean the call did not act on it:
 * INVALID_HANDLE, INVALID_STATE and REENTRANT. Threads: any. Signal handler:
 * no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_report_submit(BugseeReport *report);

/*
 * Abandon a report made by `bugsee_report_create`. NULL is a no-op.
 *
 * Returns OK, NOOP (NULL), INVALID_HANDLE, INVALID_STATE (a lent report).
 * Ownership: consumes `report`, with the same three exceptions as
 * `bugsee_report_submit`. Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_report_discard(BugseeReport *report);
/* (A created report's handle stays valid across `bugsee_stop`, `bugsee_shutdown` and `bugsee_relaunch`, as a span's does: the setters (`bugsee_report_set`, `_set_int`, `_add_label`, `_set_attribute`, `_clear_attachments`) do nothing and return NOOP, the attachment calls write nothing, return NOOP and never take a BUGSEE_ATTACHMENT_MOVE file (the caller keeps it), `bugsee_report_discard` returns OK, and `bugsee_report_submit` returns NOT_LAUNCHED and consumes it.) */

/*
 * Copy a text or JSON field of a report (a BUGSEE_REPORT_* value) into `buf`.
 *
 * Returns OK, TRUNCATED, NOOP (NULL report: an empty value), INVALID_HANDLE,
 * INVALID_ARGUMENT (not a text or JSON field: an integer field is read with
 * `bugsee_report_get_int`), UNSUPPORTED (a field this library does not
 * know).
 * Ownership: caller buffer. Threads: any, one thread per handle. Signal
 * handler: no. Allowed inside a report handler, on its report.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_report_get(BugseeReport *report, int32_t field,
                                                      char *buf, size_t cap, size_t *out_len);

/*
 * Set a text or JSON field of a report. NULL clears the field.
 *
 * Returns OK, NOOP (NULL report), DEGRADED (cut to a limit, or JSON
 * repaired), INVALID_HANDLE (also for a lent report whose handler's turn has
 * ended),
 * INVALID_ARGUMENT (a read-only field, or not a text or JSON field),
 * UNSUPPORTED (a field this library does not know).
 * Ownership: input borrowed. Threads: any, one thread per handle. Signal
 * handler: no. Allowed inside a report handler, on its report.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_report_set(BugseeReport *report, int32_t field,
                                                      const char *value, size_t value_len);

/*
 * Read an integer field of a report into `*out`. Results and rules as
 * `bugsee_report_get`, with "integer" in place of "text or JSON": a text
 * field is INVALID_ARGUMENT here. Never TRUNCATED.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_report_get_int(BugseeReport *report, int32_t field,
                                                          int64_t *out);

/*
 * Set an integer field of a report. Results and rules as
 * `bugsee_report_set`, with "integer" in place of "text or JSON".
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_report_set_int(BugseeReport *report, int32_t field,
                                                          int64_t value);

/*
 * Add one label to a report. Returns OK, NOOP (already there), and as
 * `bugsee_report_set`.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_report_add_label(BugseeReport *report,
                                                            const char *label, size_t label_len);

/*
 * Set one attribute of a report only (the session's attributes are not
 * changed). A NULL `value` removes it. `value_type` is a BUGSEE_VALUE_* value.
 * Results and rules as `bugsee_report_set`.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_report_set_attribute(BugseeReport *report,
                                                                const char *key, size_t key_len,
                                                                const char *value,
                                                                size_t value_len,
                                                                int32_t value_type);

/*
 * Attach bytes to a report under `name`, with an optional media type. A
 * report takes at most BUGSEE_LIMIT_ATTACHMENTS attachments of at most
 * BUGSEE_LIMIT_ATTACHMENT_BYTES each; one over either limit is refused and
 * the report is unchanged.
 *
 * Returns OK, NOOP (NULL report), LIMIT_EXCEEDED, IO, INVALID_HANDLE,
 * INVALID_ARGUMENT, UNSUPPORTED.
 * Ownership: inputs borrowed; the bytes are copied to storage before the
 * call returns, so this call does file I/O. Threads: any, one thread per handle. Signal handler: no.
 * Allowed inside a report handler, on its report.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_report_add_attachment(BugseeReport *report,
                                                                 const char *name,
                                                                 size_t name_len,
                                                                 const char *mime,
                                                                 size_t mime_len,
                                                                 const void *data,
                                                                 size_t data_len);

/*
 * Attach a file to a report without reading it into memory. `flags` is a set
 * of BUGSEE_ATTACHMENT_* bits. A file over the size limit is refused; one
 * that grows afterwards is cut to the limit when the report is built.
 * `mime` is optional. [planned]
 *
 * Returns, ownership, threads: as `bugsee_report_add_attachment`. With
 * BUGSEE_ATTACHMENT_MOVE the SDK owns the file after an OK.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_report_add_attachment_file(BugseeReport *report,
                                                                      const char *name,
                                                                      size_t name_len,
                                                                      const char *mime,
                                                                      size_t mime_len,
                                                                      const char *path,
                                                                      size_t path_len,
                                                                      uint32_t flags);

/*
 * Remove every attachment the host added to a report. Results and rules as
 * `bugsee_report_set`.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_report_clear_attachments(BugseeReport *report);

/*
 * Send a short notice to the team's messaging integrations without creating
 * a report. `notice` is a JSON object: { "title": "...", "body": "...",
 * "severity": 3, "fields": { "k": "v" }, "urgent": false }. [planned]
 *
 * Returns OK, DROPPED, NOT_LAUNCHED, INVALID_ARGUMENT (no title), UNSUPPORTED.
 * Ownership: input borrowed. Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_notify(const char *notice, size_t notice_len);

/* ==== Performance spans =================================================== */

/*
 * Start a transaction: a top-level span named `name`. `operation` says what
 * kind of work it is. `*out` is NULL on failure, and also when performance
 * capture is off or the transaction was sampled out (NOOP): every span
 * function accepts a NULL span and does nothing.
 *
 * Returns OK, NOOP, NOT_LAUNCHED, LIMIT_EXCEEDED (too many spans open),
 * INVALID_ARGUMENT, UNSUPPORTED.
 * Ownership: the caller owns `*out` until `bugsee_span_finish`. Threads: any,
 * one thread per handle. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_span_start(const char *name, size_t name_len,
                                                      const char *operation,
                                                      size_t operation_len, BugseeSpan **out);

/*
 * Start a child of `parent`. `name` is optional. With a NULL `parent` nothing
 * is started, `*out` is NULL and the status is NOOP, so a caller whose
 * transaction was not started needs no test of its own.
 *
 * Returns, ownership, threads: as `bugsee_span_start`, and INVALID_HANDLE for
 * a parent that is not a handle. A child's handle is the caller's until it is
 * finished, whatever happens to its parent in the meantime. After a stop, a
 * shutdown or a relaunch a span handle stays valid but nothing starts from it:
 * with such a parent `*out` is NULL and the status NOT_LAUNCHED, and
 * `bugsee_span_set` and `bugsee_span_set_attribute` on it do nothing and return
 * NOOP.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_span_start_child(BugseeSpan *parent,
                                                            const char *name, size_t name_len,
                                                            const char *operation,
                                                            size_t operation_len,
                                                            BugseeSpan **out);

/*
 * Set a text field of a span (a BUGSEE_SPAN_* value).
 *
 * Returns OK, NOOP (NULL span), INVALID_HANDLE, INVALID_ARGUMENT,
 * UNSUPPORTED (a field this library does not know).
 * Ownership: input borrowed. Threads: any, one thread per handle. Signal
 * handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_span_set(BugseeSpan *span, int32_t field,
                                                    const char *value, size_t value_len);

/*
 * Set an attribute of a span. `value_type` is a BUGSEE_VALUE_* value. Results
 * and rules as `bugsee_span_set`.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_span_set_attribute(BugseeSpan *span,
                                                              const char *key, size_t key_len,
                                                              const char *value,
                                                              size_t value_len,
                                                              int32_t value_type);

/*
 * Finish a span with an outcome (a BUGSEE_SPAN_STATUS_* value). Finishing a
 * transaction records it with the child spans finished so far; a child still
 * open is closed with the transaction. The handle of a child closed that way
 * stays valid: setting on it does nothing, and finishing it consumes the
 * handle and returns NOOP.
 *
 * A span handle stays valid across `bugsee_stop`, `bugsee_shutdown` and
 * `bugsee_relaunch`: finishing one there consumes it and records nothing
 * (NOT_LAUNCHED), so a context manager that exits after an `atexit` shutdown
 * knows the handle is gone.
 *
 * Returns OK, NOOP (NULL span, or a child already closed with its
 * transaction), NOT_LAUNCHED (stopped, ended or relaunched; the handle is
 * consumed), INVALID_HANDLE. An outcome this library does not know is
 * recorded as BUGSEE_SPAN_STATUS_UNKNOWN.
 * Ownership: consumes `span`, unless the status is INVALID_HANDLE or
 * REENTRANT. Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_span_finish(BugseeSpan *span, int32_t status);

/* ==== Callbacks =========================================================== */

/*
 * Register, replace (another `fn`) or clear (NULL `fn`) the report handler of
 * a slot (a BUGSEE_SLOT_* value). `mode` is one BUGSEE_CALLBACK_* value; a
 * POLLED registration belongs to the calling thread. Valid in every state;
 * a registration made before launch also sees the reports that launch
 * recovers from an earlier run (a polled one because `bugsee_launch` is a
 * pumping call), and it stays across stop and launch. [planned]
 *
 * For each report the BINDING slot's handler runs first, then the APP slot's,
 * one phase at a time, never two reports at once. A report waits for a
 * polled handler to be picked up for at most
 * BUGSEE_OPTION_POLLED_CALLBACK_WAIT, and for a call that has started up to
 * the handler timeout option (only a few seconds for a recovered report
 * during launch); after either the report proceeds as it is and the lent
 * handle is dead, except a RECOVERED report whose polled handler was not
 * picked up in time: it stays queued, is set aside so that the serial queue
 * goes on, and is offered again at the next pumping call of an eligible
 * thread. No handler runs during `bugsee_report_fatal`: such a report
 * reaches the handlers when it is built, in this process or the next.
 *
 * Returns OK, TIMEOUT (the registration was changed, and a call of the old
 * handler is still running on another thread: see "Callbacks" above),
 * INVALID_ARGUMENT (unknown slot or mode), UNSUPPORTED.
 * Called from inside a callback, a setter first ends that callback's turn,
 * so a host that was thrown out of its callback can still clear it.
 * Ownership: `fn` and `user_data` are borrowed until a later call for the
 * same slot has cleared or replaced the registration and returned a status
 * other than TIMEOUT (see Callbacks above for which calls changed it, and
 * for what TIMEOUT asks). That later call waits for a call of the
 * old handler that is running on another thread, for no longer than the
 * handler timeout. Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_set_report_handler(int32_t slot,
                                                              BugseeReportHandlerFn fn,
                                                              void *user_data, int32_t mode);

/*
 * Finish a report-handler call that returned BUGSEE_HANDLER_PENDING. May be
 * called from any thread, once. After it, or after the handler timeout, the
 * handle is dead. [planned]
 *
 * It may arrive early. A handler that finishes elsewhere has to hand the
 * report over before it returns PENDING, and that work can be done first:
 * a completion made from another thread while the handler call is still
 * running is accepted and remembered, returns OK, and makes the handler's
 * PENDING return count as DONE. From the moment the handler hands the
 * report over, the handle belongs to the receiver: it may edit the report
 * before the handler has returned, and the handler does not touch it again
 * (one handle is still never used by two threads at once).
 *
 * Returns OK, NOOP (NULL), INVALID_HANDLE (a second completion, a report
 * that is not lent to a handler, or one whose turn has already ended, by
 * a return other than PENDING or by the timeout).
 * Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_report_handler_complete(BugseeReport *report);

/*
 * Register, replace or clear the entry filter of a slot for the kinds in
 * `kinds` (bit `1u << kind` for each BUGSEE_ENTRY_* kind wanted). [planned]
 * The filter sees entries the SDK captures by
 * itself and batch records flagged BUGSEE_ENTRY_FLAG_FILTER; entries a host
 * records through the other calls are taken as already filtered by the host.
 * It runs on an SDK thread: synchronously where the SDK captured the entry,
 * and on the capture worker for a flagged batch record, never on the thread
 * that called `bugsee_capture_batch`. So `mode` must be
 * BUGSEE_CALLBACK_DIRECT, and a host that cannot be called on a foreign
 * thread must not register one (it filters in its own language before
 * recording). The BINDING slot's filter runs first; an entry it drops does
 * not reach the APP slot's.
 *
 * Returns OK, TIMEOUT (as `bugsee_set_report_handler`), INVALID_ARGUMENT,
 * UNSUPPORTED (also for the polled modes).
 * Ownership, threads, signals: as `bugsee_set_report_handler`.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_set_entry_filter(int32_t slot, uint32_t kinds,
                                                            BugseeEntryFilterFn fn,
                                                            void *user_data, int32_t mode);

/*
 * Copy the entry lent to a filter, as a JSON object, into `buf`.
 *
 * Returns OK, TRUNCATED, INVALID_HANDLE (not inside its filter call),
 * INVALID_ARGUMENT.
 * Ownership: caller buffer. Threads: the filter's. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_entry_get(BugseeEntry *entry, char *buf, size_t cap,
                                                     size_t *out_len);

/*
 * Replace the entry lent to a filter with `json`, a JSON object of the shape
 * `bugsee_entry_get` gave. The kind and the timestamp cannot be changed.
 *
 * Returns OK, DEGRADED, INVALID_HANDLE, INVALID_ARGUMENT (not a JSON object:
 * the entry is unchanged).
 * Ownership: input borrowed. Threads: the filter's. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_entry_set(BugseeEntry *entry, const char *json,
                                                     size_t json_len);

/*
 * Register, replace or clear the event listener of a slot. [planned] Events
 * are delivered in order. In the polled modes at most a bounded number wait for
 * the host; beyond that the oldest are discarded.
 *
 * Returns, ownership, threads, signals: as `bugsee_set_report_handler`.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_set_event_listener(int32_t slot, BugseeEventFn fn,
                                                              void *user_data, int32_t mode);

/*
 * Register, replace or clear the sink for the SDK's own diagnostic messages
 * at `max_level` and more severe. Without a sink they go to the standard
 * error stream. One sink per process; there are no slots. [planned] In the polled
 * modes a bounded number of messages wait and the oldest are discarded.
 *
 * Returns OK, TIMEOUT (as `bugsee_set_report_handler`), INVALID_ARGUMENT
 * (unknown mode or level), UNSUPPORTED.
 * Ownership, threads, signals: as `bugsee_set_report_handler`.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_set_diagnostic_sink(BugseeDiagnosticFn fn,
                                                               void *user_data, int32_t mode,
                                                               int32_t max_level);

/* ==== Host transport ======================================================= */

/*
 * EXPERIMENTAL until ABI 1.0: this function and the six that follow
 * (`bugsee_transport_upload_finished`, `bugsee_request_*`), with their
 * constants, may change incompatibly before the freeze. A pre-freeze build
 * answers `bugsee_has_capability(BUGSEE_CAP_TRANSPORT)` for the draft it
 * implements only: an incompatible change takes a new capability number and
 * the old one then answers 0, so a binding written against one draft refuses
 * to bind to another instead of calling it with the wrong argument list. The
 * rule starts with the first published build.
 *
 * Register or clear (NULL `fn`) the host's TRANSPORT, an OPTIONAL feature:
 * the library has a network client of its own and uses
 * it by default (BUGSEE_CAP_BUILTIN_TRANSPORT), and most hosts never call this
 * function. A host that does register has the SDK ask it to do its network
 * requests instead of the library's client, which is used only as long as no
 * transport has ever been registered in the process: clearing a registration
 * does not bring it back. One transport per process; there are no slots.
 * Valid in every state, and a registration made before launch is the one the
 * first request uses; it stays across stop and launch.
 *
 * Who may register (first wins; nothing replaces silently). While no transport
 * is registered any call registers. While one is, a call with the same `fn`,
 * `user_data` and `mode` is OK and changes nothing; a call with another `fn`,
 * `user_data` or `mode` is refused with INVALID_STATE and nothing changes; a
 * clear (NULL `fn`) takes effect only with the `user_data` of the registration
 * (the mode is not compared), otherwise INVALID_STATE. A POLLED registration
 * belongs to its thread: the same pair from the owner is OK; from another
 * live thread INVALID_STATE; and when the owner thread has exited it counts as
 * not registered, so the same pair or another registers and takes it over. To replace a transport,
 * its owner clears it with its own pair and the new one then registers. The
 * rule is the same in every state and across `bugsee_stop`, `bugsee_launch` and
 * `bugsee_relaunch`, which keep the registration; in a fork child the
 * registration is the parent's copy (kept, or cleared by the owner-thread rule
 * of a POLLED one) and the same rule applies to it: a child that wants a client
 * of its own clears with the pair it inherited and registers again. A binding
 * that is reloaded in the same process must clear on unload: its new `fn` is a
 * different pair and is refused until then. Pass a non-NULL `user_data` that
 * names your component (a static object's address will do) and clear only if
 * your own registration returned OK: a clear carries no `fn`, so a NULL
 * `user_data` is a registration that anyone's clear with NULL removes. The limit: this keeps well-behaved components from replacing each
 * other unnoticed. It does not stop code in the process that wants to read or
 * change the registration (it can read memory or call the clear with a pair it
 * has read), and it is not a security boundary against a compromised app.
 *
 * What the host sees: the SDK's requests carry tokens (the application's
 * token, the upload URL, which is a bearer credential that lets whoever holds
 * it put a file), report data and user data. A host transport keeps
 * certificate checks on, never logs a request, a body, a header or an upload
 * URL, and does not keep them longer than the transfer. This protects against
 * a careless host. It does not protect against a compromised application,
 * which can read the same memory.
 *
 * Build options: the library can be built without host networking (the
 * `host-transport` feature off), and the two are independent of the option
 * that leaves out the built-in client (`builtin-client` off). Without
 * `host-transport` the seven transport functions are still exported, so that
 * the export list does not depend on the build, and return UNSUPPORTED;
 * BUGSEE_CAP_TRANSPORT answers 0. Without `builtin-client`
 * BUGSEE_CAP_BUILTIN_TRANSPORT answers 0 and reports wait in the queue on disk
 * until a transport is registered. A build with neither can send nothing: the
 * reports stay on disk (until their age cap), a flush with something queued
 * returns TIMEOUT at once, and the host collects the files itself. A host that needs more than a callback (a background
 * transfer service that outlives the process, a runtime without a usable
 * HTTP client of its own) registers one; others never need to. [planned]
 *
 * Four kinds reach `fn`: three requests and the ABANDONED notice (BUGSEE_REQUEST_KIND_*):
 *   SEND    one short request of the report API: method, URL, headers and a
 *           body to send, an answer (status and body) to give back.
 *   UPLOAD  a file to PUT, named by its path. The host may do it at once and
 *           return DONE with it finished, or take it over, return DONE and
 *           tell the outcome later, from any thread, even after this process
 *           has been replaced by the next run: the SDK does not wait.
 *   LIST    which uploads, by name, the host still has in progress. Asked
 *           after a start and from time to time, so that an upload the host
 *           took over is not started twice, and one it lost is started again.
 *           The host lists an upload until it has reported its outcome with
 *           `bugsee_transport_upload_finished`, and the SDK applies the
 *           outcomes it has been told before it acts on a list, so a transfer
 *           that ended between the two is not started a second time.
 *
 * `fn` returns a BUGSEE_TRANSPORT_* value. The `request` it gets is valid for
 * the call, or until the answer after PENDING; read it with
 * `bugsee_request_get`, `_get_int` and `_read`. A SEND is answered with
 * `bugsee_request_respond` (a status 100 to 599 is an answer; 0 is "no
 * answer": the connection failed, with an optional message as the body, which
 * only the SDK's diagnostics see). An answer is any HTTP status, error
 * statuses included: the SDK decides what is retried. A host that cannot
 * make the request now returns DECLINED, or answers 0: neither is a failure of
 * the report. A host that does not know a KIND added by a later minor returns
 * UNSUPPORTED, and the SDK does not offer that kind again while the
 * registration lasts (for the three kinds of 1.0 it is read as DECLINED; for the ABANDONED notice it is ignored and notices go on). UPLOAD: `bugsee_transport_upload_finished` reports the end,
 * with the HTTP status (a 2xx is a success) or 0 and a message.
 *
 * Calls and threads: with BUGSEE_CALLBACK_POLLED or POLLED_ANY a request is
 * run only inside `bugsee_dispatch`, `bugsee_flush` and `bugsee_shutdown`
 * (never inside `bugsee_launch`, `bugsee_relaunch` or `bugsee_stop`: a
 * launch that waits for the network is not one the host meant), and a flush
 * or shutdown does not begin one with less than a second of its timeout left
 * (`bugsee_dispatch` begins one whatever its `timeout_ms`, which only bounds
 * the wait for something to run, so the event-loop recipe of
 * `bugsee_dispatch_handle` works; there is no dedicated pump that runs the report
 * handlers and never a request in 1.0; `bugsee_flush` with a timeout under 1000
 * ms is one in effect, since it runs the ready polled handlers first and then
 * begins no request with less than a second left). A `bugsee_dispatch` returns once the
 * callback has returned, a PENDING SEND included: the pump is not held for the
 * answer (a flush or a shutdown waits for it, within its budget).
 * With DIRECT it runs on an SDK thread, which blocks for the time of the
 * callback. At most one request is outstanding at a time. A request waits
 * for a polled pick-up at most BUGSEE_OPTION_POLLED_CALLBACK_WAIT; a DECLINED
 * the host returns delays that kind of request by a short backoff of the
 * SDK's own (a second, doubling to a minute, reset by an answer) and counts no
 * attempt, so a host that is offline does not spin a pump or an SDK thread
 * (a LIST has its own cadence, below, which replaces this one); unpicked
 * it is DECLINED, with no backoff and no attempt counted: it is offered again
 * at once to the next pumping call that may run it, so a host that pumps
 * only now and then (the end of a request) is not starved by waiting. The deadline of a SEND is BUGSEE_OPTION_TRANSPORT_TIMEOUT
 * (the request's BUGSEE_REQUEST_TIMEOUT) plus 5 seconds; of an UPLOAD request,
 * 600 seconds to take it over; of a LIST, 5 seconds. Past it the SDK goes on,
 * counts a SEND as one without an answer (a retry later, with the backoff
 * of any failed attempt) and the request handle is INVALID_HANDLE from then
 * on, `bugsee_request_respond` included. A stop, a shutdown or a relaunch
 * waits for a running call 2 seconds at most and gives it up the same way,
 * and from then on the old launch's request loop begins no further request
 * (it does not go on through the queue), so that after a relaunch the old
 * launch and the new one never call the host at once. The registration and
 * the thread that owns it are unaffected: the next launch's requests run on
 * them once the old call has returned.
 *
 * There is no cancel callback in 1.0 (a choice: libcurl, the AWS and
 * OpenTelemetry C++ clients have one), but the host is told. When the SDK has
 * given up on a request (a deadline, or a stop, shutdown or relaunch that did
 * not wait), it calls `fn` once more with a request of kind
 * BUGSEE_REQUEST_KIND_ABANDONED whose BUGSEE_REQUEST_ABANDONED_REQUEST is the
 * handle that died, so that the host can stop the transfer and free what it
 * holds. It is delivered at most once per request, never for a request that was
 * answered or finished; it is only a notice (the return value is ignored, and
 * a host may ignore it, or answer UNSUPPORTED); it counts toward no deadline
 * and no attempt. It runs where a request would: in a polled mode inside the
 * next `bugsee_dispatch`, `bugsee_flush` or `bugsee_shutdown` of a thread that
 * may run the registration (for POLLED its owner, for POLLED_ANY any pumping
 * thread) (and never in the state ENDED, or
 * when no such call comes), on an SDK thread for DIRECT. A host that wants to
 * stop a transfer without it polls its handle (a getter that returns
 * INVALID_HANDLE) at its own pace.
 *
 * A retry-after the host passes on. The answer to a SEND (`bugsee_request_respond`)
 * and the outcome of an upload (`bugsee_transport_upload_finished`) may carry
 * `retry_after_s`: the whole seconds a `Retry-After` header of the response
 * asked for (the host turns an HTTP date into seconds; 0, or a value it cannot
 * read, means none). The SDK uses it only with a status it would retry (429, 503
 * and the other statuses of its retry table), never with 2xx, with a status it
 * drops on, or with 0. A value is raised to at least the SDK's own backoff for
 * that attempt and cut to BUGSEE_LIMIT_RETRY_AFTER (3600 seconds), and it does
 * not count as an extra attempt. After a SEND it delays every SEND of the process
 * (the endpoint asked for the pause), after an upload only that upload.
 *
 * What the host's silence does: a report whose request got no answer stays
 * in the queue on disk and is sent again with backoff, in this process or the
 * next, under the same attempt cap and age cap as for the library's own client:
 * a deadline or an answer of 0 counts as an attempt; DECLINED and a request
 * nobody picked up do not (only the age cap bounds those). An upload the host took over is asked about by
 * LIST, every 5 minutes (every 30 seconds, doubling to 5 minutes, while the
 * host answers DECLINED to LIST, for it cannot say): one the host does not
 * name is started again after the sweep; a host that gives up reports status
 * 0. A report's age cap drops it in the end.
 *
 * `bugsee_flush` returns OK when nothing is left for THIS PROCESS to send:
 * uploads the host holds are not waited for, and neither is a report that
 * another live process holds as uploading in the same data directory (it is
 * that process's to send, not an unfinished flush of this one). When something
 * is queued, the flush runs what the handlers have to do and then applies ONE
 * test: if nothing is outstanding (no PENDING SEND, no transport call running;
 * an upload the host holds and a LIST not yet due are neither queued nor
 * outstanding) and the earliest time anything queued
 * could begin is later than the deadline minus one second, it returns TIMEOUT
 * at once, not after its timeout, because nothing could change within it but a
 * registration from another thread (which ends the wait early). If something is
 * outstanding, or something can begin in time, it waits, within its budget.
 * A RECOVERED report that was set aside (see `bugsee_set_report_handler`) and that the calling thread may not
 * run, cannot begin before the deadline, so the flush returns TIMEOUT at once
 * (and the exit hooks leave it queued). Causes that make the earliest start
 * late are examples, not a list: no
 * transport is registered now and either the library has no client of its own
 * (BUGSEE_CAP_BUILTIN_TRANSPORT absent) or a transport was ever registered (the
 * client stays off); a backoff, a `retry_after_s`, a DECLINED backoff, the
 * LIST cadence, a kind the host answered UNSUPPORTED; a POLLED registration
 * that no thread may run now (its owner thread has exited). The reports are kept
 * on disk for a later run, and `BUGSEE_INFO_STATS` shows the queue. A flush
 * that waited out a timeout for nothing would stall every request end and every
 * exit of a PHP or Perl host during an outage. `bugsee_shutdown`, the SDK's
 * exit hooks and the termination flush apply the same test (with a transport
 * registered the hooks only persist, so they return at once), so that neither
 * a normal exit nor a supervisor's grace period is spent waiting for nothing.
 * In POLLED mode the owner thread itself makes the final `bugsee_shutdown` or
 * `bugsee_flush` and clears its registrations before it returns: an exit
 * handler on another thread can run neither the handlers nor the transport.
 *
 * Neither the crash handler, nor `bugsee_report_fatal`, nor the SDK's exit
 * hooks, nor the termination flush ever call the transport: it is not called
 * on a dying process's behalf. In a forked child the registration is kept,
 * under the owner rule of every polled callback (cleared if its thread is not
 * the thread that forked); the library's own client is used only if no
 * transport was ever registered in the process, so a child that lost its
 * registration makes no request until it registers again (a binding does so
 * in its after-fork hook, meaning code run after `fork` returns in the child or Python's
 * `os.register_at_fork(after_in_child)`; an SDK call from a `pthread_atfork` handler is outside the contract, since the SDK's own hook is registered at
 * library load, first in order, but a host's earlier handler may still run before it) and never bypasses the host's proxy unannounced.
 * `user_data`, and whatever it points to (an HTTP client, a transfer session,
 * a run loop), is the parent's copy in the child: a client that is not safe
 * after `fork` (libcurl handles, Apple networking objects) must be replaced
 * by the host before the child's next pump, which is why such a host
 * clears with the pair it inherited and registers again in its after-fork hook.
 * The child begins with
 * nothing outstanding and an empty mailbox of outcomes, and does not touch
 * a report a parent holds a claim on. With a transport registered, the exit
 * hooks and the termination flush make no request at all: they only persist. Neither this call nor
 * `bugsee_transport_upload_finished` starts a child's own SDK.
 *
 * A flush or shutdown begins no request with less than a second of its
 * timeout left: a host that pumps at the end of a request with
 * `bugsee_flush` gives it a few seconds, sized for an upload it does
 * synchronously (one that cannot finish in what is left is DECLINED).
 *
 * A transport callback's answer given during the call (`bugsee_request_respond`,
 * or `bugsee_transport_upload_finished` for the upload it is serving) wins over
 * its return value, which is then read as DONE.
 *
 * Returns OK, TIMEOUT (the registration was changed and a call of the old
 * transport is still running on another thread after 2 seconds), INVALID_ARGUMENT
 * (unknown mode), INVALID_STATE (another transport is registered, see "Who may
 * register"), UNSUPPORTED (a build without host networking).
 * Ownership, threads, signals: as `bugsee_set_report_handler`, except that
 * the setter waits for a running transport call 2 seconds at most, and that the
 * pointers may be freed only after a clear returned OK; after TIMEOUT they stay
 * valid (as the conventions say), and after INVALID_STATE they stay in use for as
 * long as that registration lasts.
 */
BUGSEE_EXPERIMENTAL BugseeStatus BUGSEE_CALL bugsee_set_transport(BugseeTransportFn fn, void *user_data,
                                                         int32_t mode);

/*
 * Tell the SDK how an upload the host took over ended: `name` is the
 * BUGSEE_REQUEST_NAME of the request, `start_id` its BUGSEE_REQUEST_START_ID
 * (0 when the host does not know it, then the outcome applies to the
 * start of that name which is awaiting one, as before), `http_status` the HTTP status of the
 * response (2xx: it arrived; another: the server refused; the SDK decides if
 * it retries), or 0 for a transfer that did not finish, with `error` a short
 * text (may be NULL) for the diagnostics, and `retry_after_s` the seconds a
 * `Retry-After` header of the response asked for, 0 for none (see
 * `bugsee_set_transport` for what the SDK does with it). Valid in EVERY state, from ANY
 * thread, also inside a callback and also after `bugsee_stop` or in the next
 * process run: it never waits for another thread or the network and never calls
 * back, and puts the outcome in a bounded mailbox in memory (while a store
 * is armed it also writes one small record, below: file I/O on the calling
 * thread, so a host that holds a GIL releases it; in a level-1 fork child the
 * outcome is memory only and is lost if that child dies first) (128 outcomes; the oldest are dropped when it is
 * full, and the next LIST sweep finds the upload missing and starts it
 * again). The SDK applies what is in it at its next launch, at once while it
 * runs. Reporting an outcome of an upload nobody asked about is harmless
 * (NOOP). While a store is armed (EARLY, LAUNCHED, ENDED) an outcome is
 * also written, outside the fatal path, as a small record in the session
 * directory, so one reported after `bugsee_shutdown` is applied at the
 * next launch even if the process ends first. After `bugsee_stop` there is no
 * armed store to persist into: the outcome is held in memory only and is lost
 * if the process ends (the upload then costs one more attempt). A host still reports before it
 * ends the session where it can.
 *
 * What the status means for an upload: only 2xx is success. Anything else,
 * a 3xx included, is not (a 3xx is treated as a transient failure and the
 * upload is tried again), so the host's client follows redirects of its own
 * accord before it reports (libcurl does not by default); a status outside 0
 * and 100 to 599 is recorded as 0 (the transfer did not finish), so that
 * nothing is lost, and the call returns INVALID_ARGUMENT after recording it (do
 * not report it again with a corrected status: that is a second outcome for
 * one start; where nothing awaits the name, NOOP wins). Report an outcome
 * exactly once for each UPLOAD request the callback accepted. With a
 * non-zero `start_id` the outcome applies only to that start: a repeated or
 * an old outcome that arrives after a newer start of the same name began
 * (which has another token) is NOOP and changes nothing. With 0 it applies
 * to the start of that name which is awaiting one, and a repeated or old one
 * may be taken for a newer start's (traffic, never loss).
 *
 * The name of an UPLOAD request is awaited from the moment the request is
 * lent, so an outcome reported inside the callback (a host that finishes the
 * transfer there) counts. Before the SDK has loaded what it is waiting for
 * (before a launch, an upload an earlier process started), an outcome is kept
 * and the call returns OK: it cannot be told yet.
 *
 * Returns OK, NOOP (nothing is waiting for that name or that start, or the
 * report it named is gone), INVALID_ARGUMENT (no name, a negative `start_id`, which is refused before anything is recorded, or a status outside 0 and 100 to
 * 599), LIMIT_EXCEEDED (a name over BUGSEE_LIMIT_UPLOAD_NAME bytes).
 * Ownership: input borrowed. Threads: any. Signal handler: no.
 */
BUGSEE_EXPERIMENTAL BugseeStatus BUGSEE_CALL bugsee_transport_upload_finished(const char *name,
                                                                     size_t name_len,
                                                                     int64_t start_id,
                                                                     int32_t http_status,
                                                                     const char *error,
                                                                     size_t error_len,
                                                                     uint32_t retry_after_s);

/*
 * Copy a field of a request (a BUGSEE_REQUEST_* text field; the one
 * `index`, from 0, of a header name or value, which is 0 otherwise) into
 * `buf`: the copy-out convention of `bugsee_report_get`. BUGSEE_REQUEST_PATH
 * gives exact bytes, not UTF-8 text, and the others valid UTF-8.
 *
 * A text field a kind does not have reads as empty, with OK, except that
 * the header fields follow the header count (0 for a LIST): an `index` at or
 * above it is INVALID_ARGUMENT whatever the kind. Returns OK,
 * TRUNCATED, UNSUPPORTED (an unknown field), INVALID_HANDLE (not a live
 * request: it is answered, its turn is over, or it is NULL),
 * INVALID_ARGUMENT (an integer field asked for as text; an `index` that is not
 * 0 for a field that is no header, or at or above the header count for a
 * header field; buffer NULL with a size).
 * Threads: any. Signal handler: no.
 */
BUGSEE_EXPERIMENTAL BugseeStatus BUGSEE_CALL bugsee_request_get(BugseeRequest *request, int32_t field,
                                                       uint32_t index, char *buf, size_t cap,
                                                       size_t *out_len);

/*
 * Read an integer field of a request (BUGSEE_REQUEST_KIND, _HEADER_COUNT,
 * _BODY_SIZE, _TIMEOUT, _ABANDONED_REQUEST, _START_ID). Results as `bugsee_request_get`.
 */
BUGSEE_EXPERIMENTAL BugseeStatus BUGSEE_CALL bugsee_request_get_int(BugseeRequest *request, int32_t field,
                                                           int64_t *out);

/*
 * Copy up to `cap` bytes of the body of a SEND request, from `offset`, into
 * `buf`; `*out_n` receives the number copied (0 at or past the end). The
 * body is not copied twice: read it as it is sent, in any chunk size.
 *
 * Returns OK, INVALID_HANDLE, INVALID_STATE (the request is not a SEND: an
 * UPLOAD's file is the host's to read by its path), INVALID_ARGUMENT (NULL
 * buffer with a size, NULL `out_n`).
 */
BUGSEE_EXPERIMENTAL BugseeStatus BUGSEE_CALL bugsee_request_read(BugseeRequest *request, uint64_t offset,
                                                        void *buf, size_t cap, size_t *out_n);

/*
 * Answer a SEND request. Arguments are checked first (a status outside 0 and
 * 100 to 599, a NULL body with a length, BUGSEE_NTS, which a byte parameter does not
 * take: INVALID_ARGUMENT, and the request stays open); then `http_status` 100 to 599
 * is the response, with its
 * body (up to BUGSEE_LIMIT_RESPONSE_BODY bytes; a real length beyond it is
 * LIMIT_EXCEEDED and the request is answered with no answer); a body is optional for every status:
 * NULL with a length of 0 is an empty body, which is what a 201 or a 204
 * has. 0 is "no answer" (a network failure,
 * a timeout), with `body` an optional message for the diagnostics. It may be
 * called from inside the callback, or from ANY thread, also from a thread
 * that started before the callback has returned: an answer given before the
 * callback returns is accepted and remembered, and a return of PENDING then
 * counts as DONE. Once only: a second call, or a call after
 * the deadline, is INVALID_HANDLE. The handle is dead after it.
 * `retry_after_s` is the seconds a `Retry-After` header of the response asked
 * for, 0 for none (see `bugsee_set_transport`); it is not checked against the
 * status, and a value over BUGSEE_LIMIT_RETRY_AFTER is cut, not refused.
 *
 * Returns OK, INVALID_HANDLE, INVALID_ARGUMENT (a status outside 0 and 100
 * to 599), LIMIT_EXCEEDED, INVALID_STATE (the request is not a SEND).
 * Ownership: `body` is copied. Threads: any. Signal handler: no.
 */
BUGSEE_EXPERIMENTAL BugseeStatus BUGSEE_CALL bugsee_request_respond(BugseeRequest *request,
                                                           int32_t http_status,
                                                           const void *body, size_t len,
                                                           uint32_t retry_after_s);

/*
 * Add one upload name to the answer of a LIST request (up to
 * BUGSEE_LIMIT_UPLOAD_LIST names; each is the BUGSEE_REQUEST_NAME of an UPLOAD
 * that the host still has in progress, which includes one that an earlier
 * run of the process gave it). The callback returns DONE for a complete list,
 * which may be empty, and DECLINED where it cannot say (then nothing in the
 * list is believed, and no upload is started again for it). A call here that
 * fails (LIMIT_EXCEEDED, an invalid handle) makes the list "not known", as
 * DECLINED does, whatever the callback then returns. An upload that a complete
 * list does not name is started again and counts as one transient attempt,
 * with the backoff of any failed attempt, so a host that loses uploads (a
 * completion that never reports) does not make the SDK send the bundle for
 * ever: the attempt cap ends it.
 *
 * Returns OK, LIMIT_EXCEEDED (too many names, or a name over
 * BUGSEE_LIMIT_UPLOAD_NAME bytes), INVALID_HANDLE, INVALID_ARGUMENT, INVALID_STATE
 * (the request is not a LIST).
 * Ownership: `name` borrowed. Threads: the callback's. Signal handler: no.
 */
BUGSEE_EXPERIMENTAL BugseeStatus BUGSEE_CALL bugsee_request_list_add(BugseeRequest *request,
                                                            const char *name, size_t name_len);

/* ==== Dispatch ============================================================ */

/*
 * [planned] Run the polled callbacks that are waiting and that the calling
 * thread may run: POLLED ones it registered, and POLLED_ANY ones. If none is waiting,
 * wait up to `timeout_ms` for one (0: do not wait). The host decides the
 * thread and the moment: a dedicated thread that loops on this call, the end
 * of a request, an idle tick. A polled transport's requests (see
 * `bugsee_set_transport`) are run here too, whatever the timeout, and are not
 * clamped by it (a pump that must not run a request does not call this; see
 * there). `*out_dispatched` (which may be NULL) receives
 * how many callbacks ran. Several threads may call it; each callback runs
 * once. A call that `bugsee_dispatch_wake` cut short still runs what is
 * ready for its thread; only the wait is skipped.
 *
 * Once the session has ended (the SDK's own exit hook has run, which it has
 * only where BUGSEE_OPTION_FLUSH_AT_EXIT or BUGSEE_OPTION_EARLY_EXIT_HOOK
 * is set, or `bugsee_shutdown` has: state ENDED) it
 * delivers nothing, but it still waits as asked (`timeout_ms`, or until
 * `bugsee_dispatch_wake`) before it returns NOOP, so that a pump loop that
 * is still running then does not spin.
 *
 * Returns OK (at least one ran), NOOP (none ran), INVALID_STATE (a callback
 * it ran forked, and this is the child).
 * Threads: any thread on which host code may run. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_dispatch(uint32_t timeout_ms,
                                                    uint32_t *out_dispatched);

/*
 * [planned] Make `bugsee_dispatch` return without waiting: every call that is waiting
 * now stops waiting, and if none is waiting the next call that would wait
 * does not. The wake is one flag for the process, not one per thread: where
 * a single thread dispatches, a host that clears its "keep going" flag and
 * then calls this cannot miss that thread; where several threads dispatch,
 * a wake can be used up by another of them. So a dispatch loop always
 * passes a bounded timeout and rechecks its own flag after every return.
 *
 * Returns OK.
 * Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_dispatch_wake(void);
/* (`bugsee_dispatch` in a child with no state of its own, in STOPPED, EARLY and ENDED waits as asked, or until a wake, and returns NOOP: a pump loop never spins and a dispatch never revives a child. It delivers nothing there, in ENDED least of all (the pump thread of an interpreter that has finalised must never be handed a callback); `bugsee_stop` and `bugsee_shutdown` themselves, once their change has settled (STOPPED or ENDED), deliver the queued STOPPING and STOPPED events, and nothing else, to the listeners the calling thread may run, while `bugsee_dispatch` never does; for a listener another thread owns they are discarded and counted in the stats, and so are the events a settling call cannot deliver (a stop or shutdown made from inside a callback, a stop noted during a launch, one completed later by a turn-ending call, the stop half of `bugsee_relaunch`): none is ever delivered by a later call; a lifecycle call still runs no polled callback while its change is unfinished.) */

/*
 * A handle the host can wait on in its own event loop, written to `*out`: a
 * file descriptor on Unix, an event HANDLE on Windows. There is one for
 * the process: every call gives the same value, and it stays valid until the
 * process ends. It is created close-on-exec. A fork child must not wait on
 * a value obtained in the parent, which names an object the two share: it
 * takes that value out of its wait set, calls this function again, and
 * waits on what it then gets, which is the child's own. It is readable or signalled while any polled callback is
 * waiting, whichever thread may run it, and is reset only when none is. So a
 * thread it wakes may find that `bugsee_dispatch` has nothing for it (NOOP):
 * a loop that waits on it calls `bugsee_dispatch` with a timeout of 0, and
 * after a NOOP leaves the handle out of its wait set until its next timer
 * tick. Otherwise it would spin while a callback that only another thread
 * may run is waiting.
 * The SDK owns it: do not close it, and do not read from it. On every
 * return but OK, `*out` is -1 and not 0, which is a valid descriptor. Test
 * the status, never the value: on Windows -1 is itself a handle a wait
 * accepts (the current process), and it would never be signalled.
 * [planned]
 *
 * Returns OK, UNSUPPORTED, INVALID_ARGUMENT.
 * Threads: any. Signal handler: no.
 */
BUGSEE_API BugseeStatus BUGSEE_CALL bugsee_dispatch_handle(intptr_t *out);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* BUGSEE_H */
