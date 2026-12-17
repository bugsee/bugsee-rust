# Unified crash pipeline: shared front-end and back-end contracts — design

**Status:** Proposal for maintainer review. Docs only, no code changes. Tracks issue #118; it is the base the re-scoped OOP-1 (#117) is built on, and it revises the plan of `docs/design/out-of-process-monitor.md` (issue #17).
**Base:** `main` at `838833c` (after #87). Code citations are `file:line` at that commit.
**Parallel work, not blocking:** #88 changes the fork-revive path in `crates/bugsee/src/api.rs`; #89 changes `signal_name` in `crates/bugsee-core/src/recovery.rs`. Both are named again where the plan touches their code (sections 5 and 8).

**Provenance legend.** **[V]** verified in the code at the commit above (cited). **[U]** unverified or an assumption, to be settled by the step that needs it. **[P]** a proposal of this document, not existing behaviour.

**Owner intent (issue #118).** One shared base, so that in-process and out-of-process capture are two *configurations of the same pipeline*, not two implementations joined by glue.

---

## 1. Summary

Today the crash path is one fused in-process implementation. Detection (the Unix signal handler, the Windows hooks), the fatal-versus-recovered decision, the handler time budget, frame capture and the writing of the evidence files are interleaved in `crates/bugsee-native/src/lib.rs` (3,915 lines) and `windows_hooks.rs`; the file formats are produced there and parsed in `crates/bugsee-core/src/recovery.rs`, with no shared definition between the two (a comment says the module-file name "MUST match", `lib.rs:103-105`). The out-of-process design (#17) adds three more writers of the same evidence (the monitor, the WER helper, the exit observer), send points inside the same handlers, and a recovery handshake. Built on today's code, each of those either re-implements an in-process mechanic or is wired around it.

The proposal is five layers with one contract each:

| Layer | What it is | Where it lives (section 3.6) |
|---|---|---|
| (a) Front-ends | Detect, and normalise into one fixed-size `CrashEvent` | `bugsee-native` (`unix`, `windows`), `bugsee-panic`; later monitor-side observers |
| (b) Shared policy | `CrashSignals` resolution, the fatal-vs-recovered vocabulary, handler budget and watchdog, dump level | `bugsee-native::policy`, `DumpLevel` in `bugsee-native-api` |
| (c) Sinks | `EvidenceSink` (in-process writer, later out-of-process sender), `CrashObserver`, fixed ordering and composition | trait and event in `bugsee-native-api`; `InProcessWriter` in `bugsee-native` |
| (d) Evidence store | Versioned session layout, file formats, handshake and locks: one writer module and one reader module | **new crate `bugsee-evidence`** (std only, no dependency on `bugsee-core`) |
| (e) Report builder | Resolve evidence, wait on writers, build the report: three modules instead of one 1,300-line file | `bugsee-core::recovery` split |

The out-of-process pieces then become: a **sender sink** and a **decorating backend** (OOP-2, OOP-4, OOP-6, OOP-7), **evidence writers** that use `bugsee-evidence` and nothing else (the monitor's dump engine, the WER helper, the exit observer, the supervisor), and **resolver and handshake work** in core (OOP-1, OOP-9). None of them re-implements a handler, a marker writer, a lock, or a report builder.

Migration is nine refactor PRs plus one test-only PR, each with no behaviour change and byte-identical wire output (section 6), then the re-scoped OOP-1.

---

## 2. Current state (verified)

### 2.1 Who detects what

| Front-end | Mechanism | Detects | Fatal-vs-recovered decision | Writes |
|---|---|---|---|---|
| **Unix handler**, `bugsee-native/src/lib.rs`, module `posix` (`:2264`), `handler` (`:3394`) | `sigaction` for `SIGABRT, SEGV, BUS, ILL, FPE, TRAP` (`SIGNALS`, `:2270`), alternate stack (`:2310`), chained to the previous handler (`PREVIOUS`, `:2317`) | Faults and sent signals in the selected set (`SELECTED_MASK`, `:2294`) | Made **after** the host handler ran: `finish_fatal` when no host handler or the host declined (`host_declined`, `:3205`; `SIGABRT` always fatal), `drop_marker` when the host recovered (`:3219`); loop guard `is_noop_loop` (`:2847`) | `crash.info` header before the host runs (`record_header`, `:2821`), frames at `complete_report` (`:2769`), `report_unrecorded` (`:2903`), `finish_original_report` (`:3233`), `report_sent_abort` (`:3299`) |
| **Windows hooks**, `bugsee-native/src/windows_hooks.rs` | UEF (`unhandled_filter`, `:367`), a first-position VEH for heap corruption only (`vectored_filter`, `:395`), CRT invalid-parameter (`:402`), purecall (`:461`) and `SIGABRT` (`:479`) hooks, all chained and kept armed | Exceptions that reach the UEF, heap corruption, CRT fail-fast paths | **Declared with the event**: `CrashContext.may_recover` (`:56-67`). `false` for UEF, VEH, purecall and a default-disposition `SIGABRT`; `true` when a host invalid-parameter handler or `SIGABRT` function may return (`:402-461`, `:479-530`). A host that does return triggers `ON_RECOVERED` (`RecoveredIph`, `:214-254`) | The callback `handle_event` (`lib.rs:276`) writes header and frames in one go (`on_crash`, `lib.rs:1256`); `discard_marker` (`lib.rs:294`) deletes the file when the host recovered |
| **Panic hook**, `bugsee-panic/src/lib.rs:171` | A chained `panic::set_hook` | Every Rust panic | None. Runs in a normal thread context (allocates, serialises JSON, writes a file); `likely_fatal` only decides whether to drain the capture worker | `panic.info` (`PanicInfo::write_to`, `bugsee-core/src/panic_info.rs`), `SNAPSHOT_PATH` (`:74`) |
| **Termination flush**, `bugsee/src/termination.rs` | `SIGTERM`/`SIGINT` self-pipe handler (`:157`), Windows console handler (`:416`) | An orderly request to stop | Not a crash path at all: it flushes and calls `shutdown`, which ends the session cleanly, so recovery finds no marker. A `SIGTERM` that this hook does not serve (not installed, or a host that never returns) is what an exit observer later classifies | No evidence files |

Supporting mechanisms of the Unix handler, all inside `posix`: the marker latch `WRITING` (`:2330`, `lock_writing` `:2753`), the generation counters `GEN`/`OWNER`/`FRAMED`/`EARLY` and in-flight count `IN_FLIGHT` (`:2333-2428`), 16 per-thread `ChainSlot`s that keep a fault's `sig`, `code`, `addr`, `pc`, `fp` and generation across the host call (`:2340-2353`), `must_complete_before_host` for small alternate stacks (`:3381`), `aborting_inside_host` for a nested `abort()` (`:3325`). The unwind runs on the faulting thread (`capture_and_append`, `:895`), on a private stack when the alternate stack is under `MIN_UNWIND_HEADROOM` (`:847`, `pivot`, `:677`).

The handler budget is `HANDLER_BUDGET_SECS = 5` (`lib.rs:311`). On Unix a `SIGALRM`/`setitimer` watchdog (`Watchdog`, `:362`) is armed around each write phase; on Windows a dedicated thread parked on an event ends the process with `TerminateProcess` (`:495-570`) and `handle_event` arms it once around the whole callback (`:280`, only when `!may_recover`).

### 2.2 The evidence files

Everything is under `parts/<gen>/` of the session (`Recorder::crash_info_path`, `bugsee-core/src/runtime.rs:1054`, whose parent is the session's capture directory).

| File | Writer | Format | Written how | Reader |
|---|---|---|---|---|
| `crash.info` | Unix: `write_marker` (`lib.rs:1018`) then `append_frames` (`:1077`). Windows: `write_marker` (`:1337`) then `append_frames` (`:1376`) | LF-separated `key=value`: `signal=<dec>`, `code=<dec>`, `address=0x<hex>`, `time=<epoch ms>`, then repeated `frame=0x<hex>`. On Unix the interrupted PC is the first `frame=` line (`:1058-1062`). Windows writes `code=0` (`:1264-1268` comment). | Raw `open`/`write` (`O_TRUNC` for the header, `O_APPEND` for frames) or `CreateFileW`/`WriteFile` (`CREATE_ALWAYS`, `FILE_APPEND_DATA`), no heap, formatted into a 160-byte `StackBuf` (`:938`) | `parse_crash_info` (`recovery.rs:906`), unknown keys ignored |
| `crash.modules` | `write_modules_file` (`lib.rs:1422`), at **install** time, once per session. `snapshot_modules` is per platform (Apple `:1462`, Linux `:1622`, Windows `:1918`) | One line per module: `<base_hex>\t<size_hex>\t<code_id>\t<name>` | `std::fs::write`, a plain non-atomic write, skipped when the snapshot is empty | `read_modules` (`recovery.rs:861`); also accepts the 3- and 2-column legacy shapes |
| `crash.minidump` | Nobody in this repository | Minidump | n/a | `read_minidump` (`recovery.rs:409`) bundles it as an `ExtraFile` |
| `panic.info` | The panic hook | JSON `PanicInfo` (`panic_info.rs`) | `std::fs::write` from the hook, not signal-safe | `PanicInfo::read_from` |
| `panic.unwinding` | `Recorder::drop` when the thread is panicking (`runtime.rs:1142`) | Empty marker | Normal thread | `panic_is_recent` (`recovery.rs:477`) |
| `scope.json`, `context.json` | The recorder (`bugsee-core`) | JSON | temp file and rename | `recover_one` (`runtime.rs:1708`), `build_abnormal_exit` (`recovery.rs:624`) |
| `sessions/<gen>.alive`, `.beat`, `.lock`, `.recover.lock`, `.attempts` | `session.rs`, `claim.rs`, `recovery.rs` | Marker, heartbeat, OS lock files, counter | | `find_pending_bounded`, `claim_pending`, `gc_orphans` |

Two lists of names exist outside the owning modules: `health.rs:397` hard-codes `"panic.info" | "panic.unwinding" | "crash.info" | "crash.modules"` to exclude crash evidence from the "last activity" stamp, and `bugsee-native` defines `MODULES_NAME` itself (`lib.rs:105`), commented "MUST match `bugsee_core::recovery::MODULES_NAME`".

### 2.3 How recovery reads the evidence and builds the report

`find_pending_bounded` (`recovery.rs:80`) lists `sessions/*.alive`, asks `session_is_crashed` (`:174`, OS lock `Held`/`Free`/`Vanished`/`Unknown` through `claim::probe`, then the legacy pid and heartbeat rules), and for each dead session builds a `PendingSession` (`:36`) with **root-only** paths: `parts/<gen>/crash.minidump`, `crash.info`, `panic.info` (`:133-136`). `build_report` (`:278`) then decides:

1. `has_native = minidump.is_some() || crash_info.is_some()`.
2. Native and a snapshot that is fresh (`is_fresh`, `:945`, 10 s window) with signal `SIGABRT`: `build_correlated` (`:365`), one managed event.
3. Native otherwise: `build_native` (`:703`), the thin native variant. It re-reads `crash.info` (`read_signal_info`, `:355`), `crash.modules` (`parts_dir.join(MODULES_NAME)`, `:732` and again in `native_frame_signature`, `:803-812`), and attaches the minidump.
4. No native, a recent lone panic snapshot (`panic_is_recent`): `build_fatal_panic` (`:320`).
5. Otherwise `build_abnormal_exit` (`:624`), always `AppExit::Unknown`.

`runtime.rs` drives it: `recover_claimed` (`:1612`) claims, counts the attempt (`bump_attempts`, cap `MAX_RECOVERY_ATTEMPTS = 3`, `:56`), calls `recover_one` (`:1708`), which calls `build_report`, applies the persisted scope, `before_send` and the blacklists, queue admission (`Admission::Full` defers through `launch_deferred`, `:1750-1757`, re-run by the worker at `:1958`), enqueues, then `recovery::discard` (`:427`). Four call sites call `discard`, all of them `remove_dir_all` the parts directory: the attempts cap (`runtime.rs:1631`), a report dropped by `before_send` or a blacklist (`:1733`), `Admission::Duplicate` (`:1745`), and successful delivery (`:1808`). (The poison-pill abandon and the attempts cap are one site.) `gc_orphans` (`recovery.rs:554`) deletes `parts/<gen>` of any generation without a marker and removes free lock files.

### 2.4 The existing backend contract

`crates/bugsee-native-api/src/lib.rs` is dependency-free (299 lines): `CrashSignals` (a 16-bit set with `resolve`, `:59-135`), `BackendConfig` (`#[non_exhaustive]`; `crash_info_path`, `crash_signals`, `:169-200`), `BackendGuard: Send` (`:203`), and `trait CrashBackend { name(); install(&BackendConfig) -> io::Result<Box<dyn BackendGuard>> }` (`:206-221`). It says nothing about *what happens* during a crash: a backend is a black box that "leaves behind what next-launch recovery needs". The only implementation is `InProcessBackend` (`bugsee-native/src/lib.rs:143-168`); the facade installs it through `install_with(&*default_backend(), config)` (`bugsee/src/api.rs:219-222`) and again, with `bugsee_native::install(path)`, after a fork (`api.rs:835`, the code #88 changes).

### 2.5 Duplication and coupling that would hurt out-of-process work

1. **Format knowledge is split across crates with no shared definition.** Writers format `crash.info` and `crash.modules` in `bugsee-native`; readers parse them in `bugsee-core`; the file names are defined in both (`lib.rs:105` versus `recovery.rs:26-31`) and in a third list (`health.rs:397`). A monitor or WER helper would be a fourth and fifth copy of the writer.
2. **The marker state machine is the writer.** `WRITING`, `OWNER`, `FRAMED`, `EARLY`, `IN_FLIGHT`, `GEN` and the chain slots (`:2330-2428`) are the in-process writer's bookkeeping, but they are interleaved with detection and with the host-call logic in `handler`. A send point added to `finish_fatal`, `finish_original_report` and `report_sent_abort` (the three fatal branches, which the out-of-process doc's table lists at 5.3) would be threaded through all of it.
3. **The decision is a different shape on each OS.** Unix decides after the host ran; Windows declares `may_recover` with the event and reverses it through `ON_RECOVERED`. The send rule ("send only on the fatal branch") must be implemented against both; today there is no named step to hang it on. Windows already has the cleaner seam (`windows_hooks.rs` is documented as self-contained: marker writing is passed in as function pointers, `:31-33`); Unix has none.
4. **`handle_event` and `on_crash` fuse header, frames and flush.** On Windows a `may_recover` event writes header **and** frames and only the watchdog and flush are skipped (`lib.rs:280-289`, `:1282`). A send step cannot be inserted without separating "write local evidence" from "tell someone else".
5. **Recovery hard-codes root paths in three places** (`find_pending_bounded`, `build_native`, `native_frame_signature`), so a `dump.<claimant>/` overlay cannot be introduced in one place. `recovery.rs` also mixes marker liveness, evidence resolution and report building, and `build_correlated` and `build_fatal_panic` are near-copies (`:320-400`).
6. **`discard` can only delete** (`:427`, four call sites), but the handshake needs release-only discards under a live monitor lock.
7. **The lock primitive is private to core.** `claim::probe`/`try_claim` and `session::take_lock` (`claim.rs:91-138`, `session.rs:98`) are the right primitives for `monitor.lock` and `dump.claim`, but they sit in `bugsee-core`. A separate monitor binary or a WER `cdylib` that must not link `zip`, `zstd` and `serde_json` cannot use them.
8. **`bugsee-native` depends on `bugsee-core`** (`Cargo.toml`) only for `crash_flush` (`lib.rs:320-345`). The dependency is one-way and acceptable, but it means anything the handler imports from core is part of the crash path; the sink contract must not add to it.
9. **No named policy layer.** `accepts_code`/`signal_kind` (`:249-272`), the exception-to-signal map (`:1114`), `HANDLER_BUDGET_SECS`, the in-flight flush budget (`:320`) and the noop-loop counters live next to the handler that uses them, each behind its own `cfg`.

---

## 3. Target design

```
 front-ends (detect, normalise)                shared policy                 sinks (act on evidence)
 ┌──────────────────────────────┐             ┌──────────────────┐          ┌──────────────────────────────┐
 │ unix::handler                │──CrashEvent▶│ accept by kind   │          │ InProcessWriter (always)     │
 │ windows_hooks                │             │ verdict vocab    │─────────▶│   header / unwind / commit / │
 │ (later) Mach, exit observer  │             │ budget, watchdog │  SinkSet │   retract                    │
 └──────────────────────────────┘             │ DumpLevel        │          │ OopSender  (OOP, commit only)│
 ┌──────────────────────────────┐             └──────────────────┘          │ CrashObserver* (notify only) │
 │ panic hook (managed, normal  │── panic.info via layout ──┐               └──────────────┬───────────────┘
 │ thread, not a CrashEvent)    │                           ▼                              │ writes
 └──────────────────────────────┘                 ┌─────────────────────────────────────────▼─────────┐
 out-of-process writers (monitor dump engine,     │ bugsee-evidence: layout · format · parse · store · │
 WER helper, exit observer, supervisor)  ────────▶│ handshake · lock · bootclock   (one writer module,  │
                                                  │ one reader module, versioned)                       │
                                                  └─────────────────────────────────────────┬─────────┘
                                                                                            │ reads
                                                  bugsee-core::recovery:  resolve ▶ wait on writers ▶ build report
```

### 3.0 Two execution classes, used by every rule below

- **Class S (crash time).** Code that can run in a signal handler, a UEF or a CRT hook: no heap allocation, no `std` I/O, no locks except the in-process atomics and spin latches the handler already uses, only raw syscalls, bounded stack. The stack bound is real: Rust gives spawned threads an alternate stack of a few KiB, and the unwinder needs about 3 to 5.4 KiB of it (`lib.rs:847-875`), so a new S function must not grow the handler's frame budget. Rule: `size_of::<CrashEvent>() <= 512` and no S function takes a buffer larger than 256 bytes on the stack (the existing `StackBuf` is 160, `:938`).
- **Class N (normal).** Everything else: install, guard drop, the panic hook, recovery, the monitor, the WER helper (**[U]** whether the WER callback environment tolerates allocation is a spike of OOP-5; the helper is written to class S limits until that is settled).

### 3.1 (a) Front-ends and `CrashEvent`

A front-end owns *detection*: how the event reached us, what the host did about it, what to do with the host's own handler. It produces a `CrashEvent` and calls the sink set at fixed points. It owns no evidence formatting and no file I/O.

```rust
// bugsee-native-api  [P]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CrashEvent {
    pub kind: EventKind,        // Signal | Exception | CrtAbort | InvalidParameter | PureCall | HeapCorruption
    pub origin: Origin,         // Fault | SentSignal | NestedAbort | RecoveredFaultAbort | CrtSynthetic
    pub may_recover: bool,      // a host may still handle this and carry on (Windows `CrashContext.may_recover`)
    pub frames: FrameDemand,    // Full | HeaderOnly (report_sent_abort asks for the header only, lib.rs:3293-3298)
    pub signo: i32,             // already the recorded value (Apple SIGBUS is recorded as SIGSEGV, lib.rs:2785)
    pub code: i32,              // si_code; 0 on Windows
    pub native_code: i32,       // exception code / NTSTATUS; 0 on Unix
    pub address: usize,         // fault address
    pub pc: usize, pub fp: usize, pub sp: usize,
    pub tid: u32,
    pub fault_seq: u64,         // per-process fault sequence number (the request identity of the OOP doc, 5.3 item 4)
    pub time_ms: i64,           // 0 = the sink stamps it when it writes, which keeps today's clock reads
    pub saved: SavedRegs,       // fixed [usize; 34] + len: the registers kept in the chain slot across the host call
    pub ctx: *const c_void,     // ucontext_t* or EXCEPTION_POINTERS*; valid only during the call
}
```

Rules:

- **No allocation, fixed size, `Copy`.** A test pins `size_of` and alignment (section 6, M3).
- **`ctx` is borrowed and call-scoped.** A sink that needs it later (the sender) must use it inside the call; the registers a *nested* abort needs are in `saved`, which the front-end fills from the chain slot before invoking the host (the out-of-process doc's "save locally, send only when fatal", 5.3).
- **Windows synthetic events** (CRT invalid-parameter, purecall, abort: `dispatch_synthetic`, `windows_hooks.rs:337-345`) carry an `EXCEPTION_POINTERS` whose `ContextRecord` is null. The event says so (`origin = CrtSynthetic`), so a sender knows it has no register context to send.
- **The recorded vocabulary is decided by the front-end.** `exception_to_signal` (`lib.rs:1114`) and the Apple `SIGBUS` to `SIGSEGV` rewrite (`:2785`) happen before the event is built; sinks never map platform codes.
- **Platform contexts stay behind `cfg`.** `CrashEvent` itself compiles on every target (including iOS and the other stub targets) so that a monitor client or a sender sink can be written once. Constructing one is `cfg(unix)` / `cfg(windows)` in the front-end modules.
- **The panic hook is not a `CrashEvent` producer.** It is a class N, allocating, JSON-writing observer of a *managed* failure; it never runs in a signal context and a panic is not a native fault. It keeps writing `panic.info`, but through `bugsee-evidence::layout` for the path and file name (section 3.4), so the hook and recovery share one definition. Its flush call (`flush_in_flight`, `bugsee-panic/src/lib.rs:266`) uses the same `DEFAULT_BUDGET` as the native handler through the shared policy constant (3.2). Opt-in `report_panics_from_hook` and the worker-thread path stay as they are.
- **The termination hook stays a separate, non-crash facility.** It is out of the pipeline; it only matters here because a signal it does not serve is what the exit observer classifies (`Terminated`, section 4).
- **The Windows front-end already has the right shape.** After M5, `windows_hooks.rs` keeps its dispatch (owner lock, `FATAL_REPORTED`, `ABORT_PENDING`, `RecoveredIph`) unchanged and replaces its two function-pointer callbacks (`OnEvent`, `OnRecovered`) with the sink set; `CrashContext` becomes the construction input of `CrashEvent`.

**FFI and the C API.** Hosts never see `CrashEvent`: the C API (`bugsee-ffi/src/lib.rs`) only sets options (`bugsee_options_set_native_crash_capture`, `:514`, which becomes a `CrashSignals`) and, later, the dump level and monitor mode, all carried through `LaunchOptions` into `BackendConfig`. The FFI crate gains setters but no new crash-time code.

### 3.2 (b) Shared policy

Policy is the part of the decision that does not depend on how the event was detected. It lives in `bugsee-native::policy` (class S where it runs at crash time) and in the contract crate where a backend must see it.

| Policy | Today | After |
|---|---|---|
| `CrashSignals` resolution | `bugsee-native-api` (`resolve`), consumed by the install code and by `accepts_code` (`lib.rs:249`) | Unchanged in the contract crate. The *accept-by-kind* function (`accepts_code`, `signal_kind`) moves to `policy` and is shared by Unix (`SELECTED_MASK` check, `:3410`) and Windows (`Selection.accepts`, `windows_hooks.rs:70-79`), with the exception map (`exception_to_signal`) beside it as a pure function that is unit-tested on every OS |
| Fatal versus recovered | Unix: computed in `handler` from `HostOutcome` and `host_declined` (`:3047`, `:3205`); Windows: `may_recover` plus `RecoveredIph` | **One vocabulary and one ordering, two deciders.** `Verdict { Fatal, Recovered }` and the rule "a sink sees `begin` before the host runs and exactly one of `commit`/`retract` afterwards" are shared. The deciders stay per front-end: the Unix one needs `sigaction` state and register snapshots; the Windows one needs the owner lock and the CRT's own sequencing. The pure parts (the noop-loop counter `is_noop_loop`, `:2847`, and the `SIGABRT`-is-always-fatal rule, `:3206`) move to `policy` and are tested without a signal |
| Handler budget, watchdog | `HANDLER_BUDGET_SECS` (`:311`), Unix `Watchdog` (`:362`), Windows thread (`:495-570`) | One `budget` module: the constant, `Watchdog::arm()/disarm()` per platform behind one interface, the in-flight flush budget (`:320`) and an `ack_budget(reserve)` helper that encodes the out-of-process rule `ack_timeout + fallback_reserve <= HANDLER_BUDGET_SECS` once, instead of twice in two crates |
| Dump level (#17-D6) | Does not exist | `DumpLevel { Off, Minimal, Stacks }` in `bugsee-native-api`, a new `BackendConfig` field (allowed by `#[non_exhaustive]`), default `Minimal`. See 3.4 for how recovery uses what was recorded |

**Dump level semantics [P, per owner decision #17-D6].**

- `Off`: today's evidence only; no dump engine is engaged.
- `Minimal` (default): every thread's frames as addresses, thread names, the exception record, the module list, and the crashed thread's PC/SP/FP/LR. Nothing from memory is uploaded. The dump stays on the machine and is unwound locally at the next launch, then deleted. **The local unwind is a later step, after the first dump engine** (OOP-4/OOP-6). Until that step lands, `Minimal` behaves as the first engine's `frame=` output plus modules, and no dump is bundled.
- `Stacks` (opt-in): the small minidump with stack memory and all registers, capped at 2 MB, no heap. It is uploaded and cannot be redacted. A full-memory dump is never offered. Once #116 exists, the report handler may remove the dump from a single report.
- The in-process backend has no dump engine, so for it all three levels are equal; the level is carried, not interpreted. The effective level is `min(configured, what the active backend can do)`, and the monitor records the level it actually used in `crash.done` (3.4).

### 3.3 (c) Sinks

```rust
// bugsee-native-api  [P]
/// # Safety
/// Every method may run in a signal handler or a CRT hook (class S).
pub unsafe trait EvidenceSink: Sync {
    /// Cheap and first: persist what must survive even if everything after this faults.
    /// Returns a ticket; `Ticket::NONE` when this event is not the one in flight.
    fn begin(&self, ev: &CrashEvent) -> Ticket;
    /// The expensive step: complete the local evidence (frames). Idempotent per ticket.
    fn unwind(&self, ev: &CrashEvent, t: Ticket) {}
    /// The process is dying of this event. Send or finalise. Called once per event, on the fatal branch only.
    fn commit(&self, ev: &CrashEvent, t: Ticket) -> Outcome { Outcome::Done }
    /// The host recovered: retract what `begin` and `unwind` wrote, if it is still ours.
    fn retract(&self, ev: &CrashEvent, t: Ticket) {}
}

/// Read-only notification. Cannot fail, cannot own completeness, must stay within the budget.
pub trait CrashObserver: Sync {
    fn on_begin(&self, _: &CrashEvent) {}
    fn on_commit(&self, _: &CrashEvent) {}
    fn on_retract(&self, _: &CrashEvent) {}
}
```

**Ordering rules (normative).**

1. **Header first.** `begin` runs before the host's handler is called (Unix) and before anything else the hook does (Windows). It is the existing `record_header` / `write_marker` step, and only the first fault in flight writes (`:2821-2845`); a later one gets `Ticket::NONE` and writes only if it turns out fatal (`report_unrecorded`, `:2903`).
2. **Then the decision.** Nothing is sent and nothing is decided in `begin`. On Unix the decision follows the host call; on Windows it arrives with the event (`may_recover`) and can be reversed by `ON_RECOVERED`.
3. **`unwind` may run early** for a small alternate stack (`must_complete_before_host`, `:3381`) or at `commit` time. Either way it runs before `commit` sends anything.
4. **Send only on the fatal branch.** The sender implements only `commit`. A recovered event costs the monitor nothing: `retract` reaches the in-process writer and observers and the sender's `retract` is the default no-op (this is the out-of-process doc's "nothing to cancel").
5. **Local evidence completes before any other process is involved** [P, a change from the out-of-process doc's wording; open decision 3]. In `commit`, the in-process writer's `unwind` and a header-only fallback are done first, then the sender sends and waits for its bounded ack, then the in-flight flush. This is the doc's own phase order ("after the marker header is complete and before the in-flight event flush", 5.3) with the fallback made unnecessary: nothing needs writing after an ack timeout, because the local evidence is already complete. It makes the fallback-must-not-clobber rule structural rather than a convention (the late writer no longer exists).
6. **Exactly-once and no re-entry.** Per ticket, `commit` xor `retract`, at most once; a fault inside a sink method must not re-enter the sink set (`WRITING == tid` check, `:3418`, which stays in the in-process writer).
7. **Budget.** Each phase runs under `budget::arm()`, as today on Unix; on Windows `handle_event` keeps its single wrap (`lib.rs:280`) and OOP-4 sets the ack phase inside it, as the out-of-process doc already says.

**Composition.**

```rust
// bugsee-native  [P]: a leaked, fixed-capacity struct published through an AtomicPtr, exactly like MARKER_PATH (lib.rs:172-199)
pub struct SinkSet {
    primary:   &'static dyn EvidenceSink,         // always the InProcessWriter
    secondary: [Option<&'static dyn EvidenceSink>; 2],
    observers: [Option<&'static dyn CrashObserver>; 2],
}
```

- **Chain** is the default: `begin`, `unwind`, `retract` go to the primary and then the secondaries in order; `commit` runs primary then secondaries. **Fallback** is expressed by `Outcome`, not by a second composition mode: a secondary that needs a fallback returns `Outcome::Failed` and the set does nothing further, because the primary already completed (rule 5). Adding a second composition mode is deferred until a sink needs it.
- **Observer slot.** Observers are notified of `begin`/`commit`/`retract` after the sinks, with their results ignored. #17 needs it for OOP-3 (the exit observer tells the monitor that the in-process handler recorded a fatal event); the concrete payload is defined there ([U]).
- **No allocation at crash time.** `SinkSet` is built at install (class N), leaked, and read with one atomic load. Replacement on relaunch publishes a new set and leaks the old one, the same policy and the same reason as the marker path ("a handler on another thread may still be reading the old one", `lib.rs:167-171`).
- **Decorating backend instead of a second backend.** `BackendConfig` gains `with_sink(Arc<dyn EvidenceSink + Send + Sync>)` (wrapped to keep `Debug`/`Clone`). The monitor crate's `MonitorBackend::install` spawns the monitor, builds its sender, calls `InProcessBackend.install(config.with_sink(sender))`, and returns a guard that owns both. In-process and out-of-process are therefore the same backend with zero or one extra sink. The monitor crate depends on `bugsee-native-api`, never on `bugsee-native`, and `bugsee-native` never on the monitor (the out-of-process doc's crate-boundary rule, 5.1, now realised by the trait instead of a "CrashSink" static slot; **the `CrashSink` of that document is this `EvidenceSink`**, see decision 4).
- **Other front-ends are other backends.** A backend that brings its own detection (Android's platform handler through Crashpad, OOP-11) is a `CrashBackend` of its own and contributes evidence through section 3.4's contract; it does not pretend to be a sink.

**`InProcessWriter`.** The Unix marker state machine (`WRITING`, `OWNER`, `FRAMED`, `EARLY`, `IN_FLIGHT`, `GEN`, `lock_writing`, `complete_report`, `drop_marker`, `report_is_complete`) moves behind `EvidenceSink`, unchanged, as the primary sink. The chain slots and `HostOutcome` stay in the Unix front-end (they are about the host call, not about evidence). On Windows the writer is the current `on_crash` split into `begin` (header), `unwind` (frames) and `commit` (flush); `retract` is `discard_marker`. The same writer calls the formatting functions of 3.4 on both platforms, which is where the byte-identity argument rests.

### 3.4 (d) The evidence store contract

One crate, **`bugsee-evidence`** (section 3.6 explains placement), with these modules and rules.

| Module | Class | Content |
|---|---|---|
| `layout` | S and N | Every file and directory name as a `const &str` plus the byte form for C-path building; `session_root(data, gen)`, `dump_dir(root, claimant)`, `dump_tmp(root, claimant)`. `bugsee-core`'s `MINIDUMP_NAME`, `CRASH_INFO_NAME`, `MODULES_NAME`, `PANIC_INFO_NAME` and the `health.rs` exclusion list become re-exports of these |
| `format` | **S** | `core`-only formatting into a caller buffer: `ByteWriter` (the current `StackBuf`), `crash_info::header(&mut w, signo, code, addr, time_ms, pc)`, `crash_info::frame(&mut w, pc)`, `modules::line(...)` (class N, install time), `exit::render(...)` (class N). No heap, no `std` |
| `parse` | N | `crash_info`, `modules`, `exit`, `done`: the readers (`parse_crash_info`, `read_modules`, `ModuleEntry` move here from `recovery.rs`), each returning a typed value and tolerant of unknown keys |
| `store` | N | Atomic write (temp and rename), directory staging (`dump.<claimant>.tmp/` renamed once to `dump.<claimant>/`), `monitor.start`, `monitor.done`, `crash.done` writers |
| `lock` | N | The lock primitive of `bugsee-core/src/claim.rs` (`fcntl(F_SETLK)` on Unix, `LockFileEx` on Windows, the in-process registry, `probe` with its four outcomes), moved here with core re-exporting the same names |
| `bootclock` | N | `CLOCK_BOOTTIME` / `mach_continuous_time` / `GetTickCount64` and a boot id where the OS has one (Linux `boot_id`; Windows has none and falls back to wall clock, [U] macOS source) |
| `signal` | S and N | The platform-code vocabulary: `exception_to_signal` and `signal_name`, so both halves of the mapping are one module (#89 changes `signal_name`; see section 8) |

The syscalls of the in-process writer (`open`/`write` with `O_TRUNC` or `O_APPEND`, `CreateFileW`) stay in `bugsee-native`, because they are crash-time and per-platform; what moves is *what bytes are written*. The monitor, the WER helper and the exit observer are class N (or class-S-limited) programs that write the same bytes with `store`.

**Versioning.** The format version is a property of the *contract*, not a new line in every file, because the refactor PRs may not change a byte. Rules: (1) absence of a `format` key means version 1, which is today's format; (2) a later writer may add `format=<n>` to `crash.info` and `crash.exit`, and readers ignore keys they do not know (already true: `parse_crash_info` ends in `_ => {}`, `recovery.rs:906-940`); (3) a change that old readers cannot tolerate is a new file name, not a changed file; (4) `crash.modules` keeps the 4-column shape and the reader keeps the 3- and 2-column legacy shapes but writers never emit them.

**Files and who writes them.** (`R` = session root `parts/<gen>/`, `D` = inside `dump.<claimant>/`.)

| File | Where | Writer | Format | Completeness gate |
|---|---|---|---|---|
| `crash.info` | R | In-process writer only (header, then frames appended) | As in 2.2; optional new keys `backend=`, `monitor_version=` | A present file is a *native crash happened*: never written for an exit-only death |
| `crash.modules` | R | In-process, install time | 4-column | Install-time snapshot, never replaced by another writer |
| `crash.minidump` | R or D | An engine writer | Minidump | R: today's behaviour. D: only inside a complete directory |
| `crash.info`, `crash.modules`, `crash.minidump` | D | The writer that won `dump.claim` | Same formats | The directory exists under its final name only after the one atomic rename; `crash.done` inside it is written last |
| `crash.done` | D | The claimant | `claimant=<name>` then `level=<off\|minimal\|stacks>` and optional `format=` | Names the writer and the dump level actually used |
| `dump.claim` | R | First writer to `O_EXCL`/`CREATE_NEW` it | Claimant name and creation time, written after locking | Arbiter between **dumps** only |
| `monitor.start` | R | The host, before spawning | Temp and rename; boot-clock time, boot id, wall-clock time | Read only when `monitor.lock` probes `Vanished` |
| `monitor.lock` | R | The monitor, from its start to its last write | OS lock; never removed by the monitor | `Held`/`Free`/`Vanished`/`Unknown` through `lock::probe` |
| `monitor.done` | R | The monitor, last of all | Empty or `format=` | Marks "no more writes" |
| `crash.exit` | R | Exit observer, supervisor or monitor | `key=value`, below | A single atomic file; used whenever present |
| `.stall` | `sessions/<gen>.stall` | Recovery and `gc_orphans` | First-observation clock stamp | A resolver input, not evidence |
| `panic.info`, `panic.unwinding`, `scope.json`, `context.json` | R | `bugsee-panic` / `bugsee-core`, class N | JSON / marker | **Managed evidence:** written and read only by core and the panic crate; named in `layout` so the lists agree, but their formats are not part of the shared contract |

**`crash.exit` (class N, one atomic file).**

```
format=1                 # optional; absent means 1
class=FastFail           # optional: LowMemory | MemoryLimit | NotResponding | UserRequested | Unknown
                         #           | FastFail | Signaled | Terminated | ExitCode
exit_code=3221226505     # the OS exit code as reported, unsigned decimal; Windows NTSTATUS-shaped values, Unix only for a normal exit
signal=9                 # Unix: terminating signal, decoded from the wait status; never folded into exit_code
core=0                   # Unix: core-dump flag
rss_kb=..., threads=..., app_state=...   # heartbeat mirror, optional
time=<epoch ms>
```

- **Class names are the owner's #17-D14 names**: `AppExit::LowMemory`, `MemoryLimit`, `NotResponding`, `UserRequested`, `Unknown` (the meanings of the Android SDK's exit reasons), plus the four new desktop classes `FastFail`, `Signaled`, `Terminated`, `ExitCode`. The four new names are checked with the backend before OOP-3 lands. The out-of-process doc's 5.4 still reads `AppExit::OomKilled`; that is superseded by `AppExit::LowMemory` (section 4 edits it).
- **`class=` wins when present. When absent, the SDK derives it** from the other keys, in this order [P, table to be fixed by OOP-3]: NTSTATUS `0xC0000409` or `0xC0000374` is `FastFail`; any `signal` is `Signaled` (with `signal=9` plus a monitor-recorded memory hint `LowMemory` or `MemoryLimit`, and `SIGTERM`/`SIGINT` without a host handler `Terminated`); a non-zero `exit_code` is `ExitCode`; else `Unknown`.
- **`exit_code` is never a Unix wait status.** The Unix writer decodes the status into `exit_code` (only for a normal exit) and `signal`; this removes the ambiguity between an NTSTATUS and a wait status.
- `crash.exit` only **enriches** the abnormal-exit report (domain, signature grouping after backend agreement); it never changes which report branch is chosen (section 3.5).

**`crash.done`.** Content is `claimant=<name>`, plus `level=` [P], which lets recovery decide what may be bundled by what was *recorded*, not by what the recovering process is configured for. Rule: a dump is bundled only if the recorded level is `Stacks` **and** the recovering process's own level is still `Stacks` (the privacy-narrowing of the two).

**Handshake (the out-of-process doc's 5.4, as contract rules).** The rationale and the failure analysis stay in that document; the rules are:

1. **Ownership while writing.** The monitor takes `monitor.lock` at startup and holds it to its last write; the host writes `monitor.start` before spawning. A `monitor.start` younger than the 3 s startup grace, consulted only when the lock probes `Vanished`, counts as `Held` for every wait and discard decision.
2. **Completeness gates, one per class.** Dump artifacts count only inside a complete `dump.<claimant>/` whose `crash.done` exists; `dump.*.tmp/` is ignored; `crash.exit` is used whenever present; `monitor.done` is the last write. Root `crash.info`, root `crash.modules` and any root minidump are never replaced by a non-in-process writer.
3. **Overlay.** `dump.<claimant>/` files win over root files, **except** that a root `crash.info` carrying `frame=` lines is never overridden by a frameless directory `crash.info`. Two complete directories resolve to the lexicographically smallest name.
4. **`dump.claim` arbitrates between dumps only**, with the bounded lock retry of `session.rs:98-110` (20 tries at 2 ms), takeover of an abandoned claim, and release-and-remove of the staging directory on every abandon path.
5. **Stalled lock.** A `Held` `monitor.lock` is treated as `Free` once recovery's own first observation (persisted in `sessions/<gen>.stall`) is older than **10 s** [P; the out-of-process doc leaves the cap as "a few seconds past the dump deadline", and 10 s is that bound given the 2 s ack timeout and the 5 s handler budget] with the progress stamp unchanged. The clock is the boot clock with the boot id; wall clock where the boot id is unavailable (always on Windows).
6. **One owner at a time.** The monitor holds `monitor.lock` while writing; the next launch holds the per-generation claim (`claim_pending`). The monitor does not deliver.
7. **Release, do not delete, while a writer may be alive.** `discard` gets a release-only mode (3.5).

### 3.5 (e) One report builder

The report builder keeps its precedence exactly: native crash (with or without panic correlation), then a lone panic snapshot, then abnormal exit. `crash.exit` only enriches. What changes is how the inputs are obtained and where the code lives.

`recovery.rs` becomes three modules behind the same public surface:

| Module | Contents | Moves from |
|---|---|---|
| `recovery::liveness` | `find_pending*`, `session_is_crashed`, heartbeat and marker rules, `claim_pending`, attempts, `gc_orphans`, the stall clock | `recovery.rs:67-270`, `:494-610` |
| `recovery::resolve` | **One evidence resolver**: given `parts/<gen>` it returns a `ResolvedEvidence` through the overlay (`dump.<claimant>/` first, root as fallback, completeness gates applied), and it is re-run after any wait. `find_pending_bounded`, `build_native` and `native_frame_signature` stop joining root paths themselves | `recovery.rs:133-136`, `:732`, `:803-812` |
| `recovery::build` | `build_report_with(&ResolvedEvidence, ts, &BuildOptions)` and the branch builders; `build_correlated` and `build_fatal_panic` share their body | `recovery.rs:278-410`, `:624-960` |

**Wait on writers** is a step between resolve and build: with a live `monitor.lock` the launch pass waits inside its *remaining* recovery budget and re-resolves; the worker's pass **defers and never waits**. A deferral needs its own throttled re-scan flag, because the worker re-runs only when `launch_deferred` is set (`runtime.rs:1958`); `Admission::Full` (`:1750-1757`) is the template for the shape of the deferral (undo the attempt, drop the launch claim, set a flag), not a mechanism to reuse as is.

**Compatibility is preserved on purpose.** `build_report(&PendingSession, i64)` and `PendingSession` keep their signature and fields: external tests call `build_report(&pending, ts)` (`wire_conformance_extra.rs`, `launch_recovery.rs`) and all three `PendingSession` struct literals are in `recovery.rs` itself (`:124`, `:1020`, `:1073`). `build_report` becomes `build_report_with(&resolve(pending), ts, &BuildOptions::default())`. The resolver derives the dump directory and `crash.exit` from `parts_dir`, so no field is added to `PendingSession` in the base PRs.

**`discard`.** It becomes `discard(data_dir, pending, DiscardMode)` with `Delete` (today's behaviour, used by all four call sites in the base PRs) and `Release` (keep the parts directory and any dump, remove the liveness marker and the attempts counter so the claim is released, and let the stall clock and retention sweep dispose of the rest). OOP-1 switches the sites to choose the mode from the resolved writer state; the base only adds the parameter.

**`gc_orphans`** gains the guard probes (skip a directory with a `Held` `monitor.lock`, a young `monitor.start`, or a `Held` `dump.claim`; `Unknown` waits a grace period measured from the first observation in `.stall`). This is OOP-1, since it needs the boot clock of `bugsee-evidence`.

**Minimal-level local unwind.** When it lands (after the first dump engine, per #17-D6) it is a stage inside `resolve` that turns a `dump.<claimant>/crash.minidump` recorded at level `Minimal` into thread frames for `build`, then marks the dump for deletion. It needs a minidump reader and therefore sits behind a Cargo feature in core; nothing in the base prepares it except `ResolvedEvidence` having a `dump` slot.

### 3.6 Crate placement, `cfg` boundaries, and what is allowed to depend on what

```
bugsee-native-api   (no deps)   CrashSignals, BackendConfig, DumpLevel, CrashBackend, BackendGuard,
                                CrashEvent, EvidenceSink, CrashObserver, Ticket, Outcome
bugsee-evidence     (std; libc on unix; no bugsee-* deps)   layout, format, parse, store, lock, bootclock, signal
bugsee-core         -> bugsee-evidence      recovery (liveness / resolve / build), session, claim (re-export)
bugsee-native       -> bugsee-native-api, bugsee-evidence, bugsee-core (crash_flush only)
                                front-ends (unix, windows), policy, budget, InProcessWriter, SinkSet
bugsee-panic        -> bugsee-core, bugsee-evidence (layout only)
bugsee-monitor      -> bugsee-native-api, bugsee-evidence      sender sink, MonitorBackend, monitor server, dump engine
bugsee-wer (cdylib) -> bugsee-evidence      a writer only; links neither core nor native
```

- **Where does evidence-format code belong?** Not in `bugsee-native-api`: that crate is the dependency-free *runtime* contract between the facade and backends, and the lock primitive needs `libc` and `windows` FFI. Not in `bugsee-core`: a separate monitor binary and a WER `cdylib` would link `zip`, `zstd`, `serde_json`, `getrandom` and `sha1` (`bugsee-core/Cargo.toml`) to write four small files. A new, small, std-only crate is the cheapest unit that a monitor binary, a cdylib and the handler can all depend on (decision 1).
- **Why `CrashEvent` stays in `bugsee-native-api` and not in `bugsee-evidence`.** The event is the runtime contract between a front-end and a sink; the evidence crate is the on-disk contract between writers and the reader. They change at different rates and have different consumers: the monitor *client* needs the first, the monitor *server* and the WER helper the second.
- **`cfg` boundaries.** Types and traits compile on every target. Front-ends are `cfg(unix)` (Linux, Android, macOS) and `cfg(windows)`; every other target keeps today's stub (`bugsee-native/src/lib.rs:1-75`), so iOS still links. `format` and `layout` are target-independent; `lock` and `bootclock` carry the per-platform bodies that `claim.rs` has today.
- **`unsafe`.** The existing rule (DESIGN section 5: `unsafe` concentrates in `bugsee-native` and `bugsee-ffi`) is extended by one named location: `bugsee-evidence::lock` and `::bootclock` (the code is moved from core, not new). `format` and `layout` are `#![forbid(unsafe_code)]`.

---

## 4. How OOP-1 to OOP-12 plug in, and the revised plan

Roles: **FE** front-end, **SK** sink, **WR** evidence writer (a program that writes through `bugsee-evidence`), **RS** resolver or recovery work, **BK** backend.

| Piece | Role | Plugs in as | What it must not do |
|---|---|---|---|
| OOP-1 recovery contract | RS | `recovery::resolve` overlay, wait-on-writers, release-only `discard`, `gc_orphans` probes, `crash.exit` reader, exit-class domain, dump-level gate. Fixtures write the files; no monitor code | Re-hard-code root paths; add fields to `PendingSession` |
| OOP-2 monitor foundation | BK + SK | `bugsee-monitor` with `MonitorBackend` (decorating `InProcessBackend` with a sender sink), spawn/reap, endpoint, `monitor.start` and `monitor.lock` via `evidence::store`/`lock`, `BackendConfig` growth (`with_sink`, `dump_level`) | Depend on `bugsee-native`; write its own lock or file formats |
| OOP-3 Windows exit observer | WR (+ observer) | The monitor holds the host handle and writes `crash.exit` with `evidence::exit`; the `CrashObserver` slot tells it what the in-process handler already recorded | Write `crash.info` for an exit-only death |
| OOP-4 Windows dump | SK + WR | The UEF, VEH and CRT send points are **one `commit` call each through the existing `SinkSet`** (`may_recover == false` events send, `may_recover` events send nothing, per the doc); the engine writes `dump.<claimant>/` with `store` | Add a send call inside `windows_hooks.rs`; implement `may_recover` again |
| OOP-5 WER helper | WR | `cdylib` using `bugsee-evidence` only: `dump.claim`, `dump.<claimant>/`, `crash.done`, DACL checks | Link core or native |
| OOP-6 Linux dump | SK + FE change | Sender `commit` on the three fatal branches; the one front-end change is filling `CrashEvent.saved` from the chain slot before the host call | Reimplement `finish_fatal` |
| OOP-7 macOS | SK + FE change | Same as OOP-6; the macOS context synthesis is the sender's | Same |
| OOP-8 exit evidence and supervisor | WR | `crash.exit` writers (wait-status decode, cgroup OOM, job-object hints) | Invent a second exit format |
| OOP-9 orphaned evidence | RS | Retention sweep and monitor-side-delivery option as resolver/liveness features; the sweep runs after the recovery pass | Delete under a `Held` lock |
| OOP-10 hardening, packaging | none | Fuzz the `parse` and `store` modules and the endpoint decoder; benchmarks | n/a |
| OOP-11 Android | BK | A `CrashBackend` of its own (the platform handler through Crashpad), importing its dump into the contract as a writer at the right time ([U]: Android is unproven in-process, per the out-of-process doc) | Pretend to be a sink |
| OOP-12 Apple extension | WR + RS | A new evidence kind: a name in `layout`, a module in `parse`, a resolver arm, a builder branch. Shows the contract's extension path | Reuse a private format |

**Owner decisions recorded here (already taken, not reopened).**

- **#17-D6, dump level:** three levels `Off`, `Minimal` (default), `Stacks` (3.2). The `Minimal` local unwind is a later step after the first dump engine.
- **#17-D14, exit classes:** the nine names of 3.4. Grouping of abnormal-exit signatures by class needs the backend owners' agreement and is not part of the base.

**Revised OOP order and scope.**

1. **Base PRs M0 to M9 (section 6)** come first and change no behaviour.
2. **OOP-1 (#117), re-scoped** onto the base: resolver overlay and handshake reads, release-only `discard`, `gc_orphans` probes, `crash.exit` reader and exit-class domain, the dump-level attach gate (replacing the doc's "attach option": `Stacks` recorded in `crash.done` and still allowed), the boot-clock stall cap, the deferral flag. Fixture writers use `bugsee-evidence::store`, so the files they write are produced by the same module the monitor will use.
3. **OOP-2** then adds no format or lock code, only the monitor.
4. **OOP-3, OOP-6, OOP-7, then OOP-4, OOP-5, OOP-8 to OOP-12** keep the doc's dependency order, with the difference that none of OOP-4, OOP-6, OOP-7 touches handler logic beyond the front-end's one `saved` fill.

The out-of-process doc's section 11 is amended minimally (a pointer and the renamed class), not rewritten.

---

## 5. Specific coupling answers

- **Windows hooks.** `may_recover` (`windows_hooks.rs:66`) is exactly `CrashEvent.may_recover`. The owner lock (`acquire_owner`, `:261`), `FATAL_REPORTED`, `ABORT_PENDING`, `IPH_PENDING` and `RecoveredIph` (`:214-254`) are front-end bookkeeping and stay. The two callbacks (`ON_EVENT`, `ON_RECOVERED`, `:141-142`) are replaced by `SinkSet::begin/unwind/commit` and `SinkSet::retract`. For a `may_recover` event the front-end calls `begin` and `unwind` (today's behaviour: header and frames are written, only watchdog and flush are skipped), not `commit`.
- **Unix handler.** The three fatal entries each end in exactly one `commit`: `finish_fatal` (`:2929`), `finish_original_report` (`:3233`), `report_sent_abort` (`:3299`, with `frames = HeaderOnly`). `drop_marker` (`:3219`) becomes `retract`. `record_header` becomes `begin`; `complete_report` and `report_unrecorded` become `unwind`.
- **Fork child.** `install_fork_hook` clears `MARKER_PATH` in a fork child (`:181-193`); the `SinkSet` pointer takes the same hook so a child records nothing rather than something misattributed. The facade's revive path (`api.rs:835`) installs through the same `install_with` after M7; #88 changes that block, so M7 rebases onto it (section 8).
- **Panic hook and termination hook.** See 3.1; neither enters the sink set.

---

## 6. Migration plan

Every PR: no behaviour change, byte-identical `crash.info`/`crash.modules` and report output, `cargo build --workspace --all-targets`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --all --check` green, plus the Windows host for anything marked W. **Risk** marks: **H** signal-handler code path or Windows hook, **M** moves code that handlers or locks use, **L** additive or test-only.

| # | PR | What changes | Test strategy | Risk |
|---|---|---|---|---|
| **M0** | Characterization tests (tests only) | Golden files captured from `main`: (1) `crash.info` and `crash.modules` produced by real crashes in the existing subprocess harness (`bugsee-native/tests/crash_subprocess.rs`, `crash_matrix.rs`, `crash_windows.rs`), with `time=` and addresses masked; (2) `crash_json` and `ReportMeta` of the four report branches (native, correlated, fatal panic, abnormal exit) and of a minidump-only session, from fixtures through `find_pending` and `build_report` | These *are* the safety net for every later PR; they must pass on `main` first | L |
| **M1** | `bugsee-evidence` skeleton: `layout`, `parse`, `signal` | Names defined once (removes "MUST match", `lib.rs:103-105`, and the `health.rs:397` list); `parse_crash_info`, `read_modules`, `ModuleEntry`, `signal_name` move; core re-exports `recovery::ModuleEntry` and the name constants (both `pub` today) | M0 goldens; existing recovery unit tests unchanged; new proptests `parse(render(x)) == x` for `crash.info` and `crash.modules`, including the legacy 3- and 2-column forms | L |
| **M2** | `format` module; writers use it | `StackBuf` becomes `ByteWriter`; the four marker writers (`lib.rs:1018`, `:1077`, `:1337`, `:1376`) and `write_modules_file` format through it; syscalls stay in place | M0 byte goldens (the load-bearing check); the small-alternate-stack tests in `crash_matrix.rs` (the formatter must not grow handler frames); `#[inline(never)]` and buffer sizes kept | **H** (W) |
| **M3** | Contract types (additive) | `CrashEvent`, `EvidenceSink`, `CrashObserver`, `Ticket`, `Outcome`, `DumpLevel`, `BackendConfig::{dump_level, with_sink}` in `bugsee-native-api`. Unused outside tests | New contract tests: `size_of::<CrashEvent>() <= 512` and layout; a recording sink pins the ordering rules of 3.3 (`begin` before `commit`/`retract`, exactly once, the sender gets nothing on `retract`); a test-global allocator that panics proves no allocation on the event path; `CrashSignals` tests unchanged | L |
| **M4** | Extract `policy` and `budget` | Move-only: accept-by-kind, exception map, `is_noop_loop` and its counters, `HANDLER_BUDGET_SECS`, both `Watchdog`s, the flush budget; pure parts become testable on every OS | Existing `crash_signals.rs`, `crash_coexist*.rs`, `crash_hooks_windows.rs`, `crash_windows.rs`; the exception-code mapping tests already run on every platform | **H** (W) |
| **M5** | Windows onto the sink | `InProcessWriter` (Windows body: `begin`/`unwind`/`commit`/`retract` from `on_crash`, `discard_marker`); `windows_hooks.rs` takes a `SinkSet` instead of two function pointers; `handle_event` builds `CrashEvent` | `crash_windows.rs`, `crash_hooks_windows.rs`, `crash_coexist_windows.rs` on the real Windows host; M0 goldens; a recording-sink test through a real hooked event shows `begin`, `unwind`, then `commit` (fatal) or `retract` (host invalid-parameter handler returned), and no `commit` for a `may_recover` event | **H** (W) |
| **M6a** | Unix: `InProcessWriter` behind the trait, handler unchanged | Wrap the existing functions as trait methods and call them through `SinkSet` with the same arguments and order | `crash_matrix.rs`, `crash_subprocess.rs`, `crash_coexist.rs`, `crash_signals.rs`, `bugsee/tests/crash_e2e_matrix.rs`, `fork_safety.rs`; a recording-sink subprocess test per path (recovered host, declining host, nested abort, sent abort, small alternate stack, second fault in flight) comparing the call sequence to a table | **H** |
| **M6b** | Unix: move the marker state machine into the writer | `WRITING`/`OWNER`/`FRAMED`/`EARLY`/`IN_FLIGHT`/`GEN` leave `posix`; chain slots and `HostOutcome` stay | Same suites; M6a's sequence table must still hold; a stress test of two threads faulting concurrently with a recovering host (the case the latches exist for) | **H** |
| **M7** | `SinkSet` slot, `with_sink`, observer slot | Publish `SinkSet` through an atomic pointer exactly like `MARKER_PATH`; the fork hook clears it; `install_with` and the revive path pass `BackendConfig` through; with no extra sink the set is `{primary}` | M6 tables; a test sink observing a real crash and a `retract`; a fork test (child records nothing); the facade tests `native_recovery_e2e.rs`, `crash_signals.rs` | **H** |
| **M8** | Split `recovery.rs`; `build_report_with` | `liveness`, `resolve`, `build` modules; `ResolvedEvidence`; `build_report` delegates; `build_correlated` and `build_fatal_panic` share a body; overlay seam present, root-only behaviour. `PendingSession` unchanged | M0 report goldens; `recovery_e2e.rs`, `wire_conformance_extra.rs`, `launch_recovery.rs`, `multiprocess.rs`, the `recovery.rs` unit tests (3 `PendingSession` literals untouched); new test that `resolve` returns exactly what the old inline joins returned for every fixture | M |
| **M9** | Move `claim.rs`'s lock primitive and the boot clock to `bugsee-evidence`; `discard(.., DiscardMode)` with only `Delete` used | Core re-exports the same paths; `discard` gains the parameter, all four call sites pass `Delete` | `claim.rs` tests, `session.rs` tests, `multiprocess.rs`, `crash_flush_e2e.rs` on all three OSes and the Windows host; a test that `Release` leaves the parts directory and removes the marker | M (W) |
| **OOP-1 (#117)** | Re-scoped onto M0 to M9 | As in section 4, item 2 | The out-of-process doc's OOP-1 test list, with the fixtures written by `bugsee-evidence::store` | M |

Notes on order: M0 first; M1 and M3 are independent of each other and may overlap; M2 needs M1; M4 before M5 and M6a; M7 after M6b and M5; M8 needs M1; M9 needs M8 (it moves the primitives M8's `liveness` calls) and must precede OOP-2. M5 and M6a are the two PRs most worth reviewing slowly.

**Risk spots, in the order to worry about them.** (1) M6a/M6b: the handler's ordering, the latch and the 16 chain slots; the failure mode is a missing or truncated `crash.info` or a hang, not a test failure. (2) M5 and the Windows hooks: the owner lock, `FATAL_REPORTED` and `RecoveredIph` interplay with the new calls; Windows-only and exercised on the real host. (3) M2: a formatter that uses more stack than `StackBuf` will turn a small-alternate-stack crash into a double fault. (4) M7: the new atomic load and the fork hook. Each is guarded by M0's goldens and by a recording-sink sequence test that is *new* and pins today's behaviour before the code moves.

---

## 7. Open decisions for the owner

Mobile SDK behaviour is not a deciding factor here: these are structure and naming decisions, none changes what an application observes.

**1. Where the evidence format lives.**
Options: (A) a new std-only crate `bugsee-evidence`; (B) a module in `bugsee-native-api`; (C) a feature of `bugsee-core`.
Recommendation: **A.** B would give the "dependency-free contract crate" `libc` and Windows FFI and mix two contracts; C makes the monitor binary and the WER `cdylib` link the archive and JSON stack. The cost of A is one more published crate to version; the crate is small and has no `bugsee-*` dependencies.

**2. Whether the lock primitive moves with it.**
Options: (A) move `claim.rs`'s primitive and `bootclock` into `bugsee-evidence` and re-export from core; (B) a second crate `bugsee-lock`; (C) leave it in core and duplicate it in the monitor.
Recommendation: **A.** One crate for "everything a separate writer needs"; C violates the premise of this issue; B is cleaner on paper but splits two things that always ship together.

**3. Ordering of local evidence and the send (rule 5 of 3.3).**
Options: (A) local evidence complete first, then the send and bounded ack, then the flush; (B) the out-of-process doc's wording: send first, local marker as the fallback after a timeout.
Recommendation: **A.** It costs a few milliseconds for a local unwind that is the proven path, removes the post-timeout write and the "fallback must not clobber" rule, and keeps the 5 s budget arithmetic simple. B only wins if the unwind could delay the dump enough to matter, which is [U] until OOP-6 measures it. This changes the out-of-process doc's 5.3 wording; the amendment is listed in section 4.

**4. Names.**
Options for the sink: `EvidenceSink` (this document) or `CrashSink` (the out-of-process doc, 5.1 and D12); for the event: `CrashEvent` or `FaultEvent`; for the crate: `bugsee-evidence` or `bugsee-crash-format`.
Recommendation: `EvidenceSink`, `CrashEvent`, `bugsee-evidence`. The sink does not only handle crashes (it also retracts), and the crate holds more than a format. Rename the out-of-process doc's `CrashSink` to match when it is next edited.

**5. Whether the base lands as one chain or in two stages.**
Options: (A) M0 to M9 as ten PRs before OOP-1; (B) stage 1 = M0, M1, M8, M9 (the recovery side) and start OOP-1, stage 2 = M2 to M7 (the handler side) in parallel with OOP-1 and before OOP-2.
Recommendation: **B.** OOP-1 touches only recovery, so it need not wait for the handler refactors; the handler refactors are the risky ones and need Windows host time. OOP-2 is the first PR that needs both stages.

The following are **not** open because the owner already decided them (#17-D6, #17-D14) or they are technical details the steps settle: the dump-level names and default, the exit-class names, the 10 s stall cap, the `crash.done` fields.

---

## 8. Interactions with parallel work

- **#88 (fork revive, `crates/bugsee/src/api.rs`).** The revive path installs with `bugsee_native::install(path)` after a fork (`api.rs:835`), bypassing `BackendConfig`/`CrashSignals`. M7 needs both install paths to go through `install_with`; if #88 lands first, M7 builds on its result, otherwise #88 should keep the call site isolated (one function) so M7 changes one place.
- **#89 (`signal_name`, `recovery.rs`).** `signal_name` (`recovery.rs:952`) moves to `bugsee-evidence::signal` in M1. If #89 has landed, M1 moves the new version; if not, the author of #89 should know that the function is about to move and that its mapping now sits next to `exception_to_signal`.
- **Docs.** The only edits outside this file are a pointer line in `DESIGN.md` and a pointer plus the renamed exit class in `docs/design/out-of-process-monitor.md`.
