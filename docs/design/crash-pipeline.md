# Unified crash pipeline: shared front-end and back-end contracts — design

**Status:** Proposal for maintainer review. Docs only, no code changes. Tracks issue #118; it is the base the re-scoped OOP-1 (#117) is built on, and it revises the plan of `docs/design/out-of-process-monitor.md` (issue #17).
**Base:** `main` at `71da152` (after #87, #119 and #120). Code citations are `file:line` at that commit; the two later PRs touched only `api.rs`, `recovery.rs` (from `signal_name` on) and two test files, and every other citation is unchanged.
**Parallel work (both landed on `main` while this doc was in review):** #88 (via #119) made `install_native` in `crates/bugsee/src/api.rs` the single install point for launch and the fork-child revive; #89 (via #120) made `signal_name` in `crates/bugsee-core/src/recovery.rs` name `SIGTRAP` and use per-OS `SIGBUS` numbering. The text below describes the code after both (section 9).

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

Migration is ten refactor PRs (M1 to M9, with M6 in two parts) plus one test-only PR (M0), each with no behaviour change and byte-identical wire output (section 6), then the re-scoped OOP-1.

---

## 2. Current state (verified)

### 2.1 Who detects what

| Front-end | Mechanism | Detects | Fatal-vs-recovered decision | Writes |
|---|---|---|---|---|
| **Unix handler**, `bugsee-native/src/lib.rs`, module `posix` (`:2264`), `handler` (`:3394`) | `sigaction` for `SIGABRT, SEGV, BUS, ILL, FPE, TRAP` (`SIGNALS`, `:2270`), alternate stack (`:2310`), chained to the previous handler (`PREVIOUS`, `:2323`) | Faults and sent signals in the selected set (`SELECTED_MASK`, `:2294`) | Made **after** the host handler ran: `finish_fatal` when no host handler or the host declined (`host_declined`, `:3205`; `SIGABRT` always fatal), `drop_marker` when the host recovered (`:3219`); loop guard `is_noop_loop` (`:2847`) | `crash.info` header before the host runs (`record_header`, `:2821`), frames at `complete_report` (`:2769`), `report_unrecorded` (`:2903`), `finish_original_report` (`:3233`), `report_sent_abort` (`:3299`) |
| **Windows hooks**, `bugsee-native/src/windows_hooks.rs` | UEF (`unhandled_filter`, `:367`), a first-position VEH for heap corruption only (`vectored_filter`, `:395`), CRT invalid-parameter (`:402`), purecall (`:461`) and `SIGABRT` (`:479`) hooks, all chained and kept armed | Exceptions that reach the UEF, heap corruption, CRT fail-fast paths | **Declared with the event**: `CrashContext.may_recover` (`:56-67`). `false` for UEF, VEH, purecall and a default-disposition `SIGABRT`; `true` when a host invalid-parameter handler or a non-default `SIGABRT` disposition (a host function, or `SIG_IGN`) may return (`:402-461`, `:479-530`). Only a host invalid-parameter handler that returns, or leaves by an exception, triggers `ON_RECOVERED` (`RecoveredIph`, `:214-254`) | The callback `handle_event` (`lib.rs:276`) writes header and frames in one go (`on_crash`, `lib.rs:1256`); `discard_marker` (`lib.rs:294`) deletes the file when the host recovered |
| **Panic hook**, `bugsee-panic/src/lib.rs:175` | A chained `panic::set_hook` | Every Rust panic | None. Runs in a normal thread context (allocates, serialises JSON, writes a file); `likely_fatal` only decides whether to drain the capture worker | `panic.info` (`PanicInfo::write_to`, `bugsee-core/src/panic_info.rs`), `SNAPSHOT_PATH` (`:74`) |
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

`find_pending_bounded` (`recovery.rs:80`) lists `sessions/*.alive`, asks `session_is_crashed` (`:174`, OS lock `Held`/`Free`/`Vanished`/`Unknown` through `claim::probe`, then the legacy pid and heartbeat rules), and for each dead session builds a `PendingSession` (`:36`) with **root-only** paths: `parts/<gen>/crash.minidump`, `crash.info`, `panic.info` (`:121-123`). `build_report` (`:278`) then decides:

1. `has_native = minidump.is_some() || crash_info.is_some()`.
2. Native and a snapshot that is fresh (`is_fresh`, `:945`, 10 s window) with signal `SIGABRT`: `build_correlated` (`:365`), one managed event.
3. Native otherwise: `build_native` (`:703`), the thin native variant. It re-reads `crash.info` (`read_signal_info`, `:355`), `crash.modules` (`parts_dir.join(MODULES_NAME)`, `:735` and again in `native_frame_signature`, `:803-812`), and attaches the minidump.
4. No native, a recent lone panic snapshot (`panic_is_recent`): `build_fatal_panic` (`:320`).
5. Otherwise `build_abnormal_exit` (`:624`), always `AppExit::Unknown`.

`runtime.rs` drives it: `recover_claimed` (`:1612`) claims, counts the attempt (`bump_attempts`, cap `MAX_RECOVERY_ATTEMPTS = 3`, `:56`), calls `recover_one` (`:1708`), which calls `build_report`, applies the persisted scope, `before_send` and the blacklists, queue admission (`Admission::Full` defers through `launch_deferred`, `:1750-1757`, re-run by the worker at `:1958`), enqueues, then `recovery::discard` (`:427`). Four call sites call `discard`, all of them `remove_dir_all` the parts directory: the attempts cap (`runtime.rs:1631`), a report dropped by `before_send` or a blacklist (`:1733`), `Admission::Duplicate` (`:1745`), and successful delivery (`:1808`). (The poison-pill abandon and the attempts cap are one site.) `gc_orphans` (`recovery.rs:554`) deletes `parts/<gen>` of any generation without a marker and removes free lock files.

### 2.4 The existing backend contract

`crates/bugsee-native-api/src/lib.rs` is dependency-free (299 lines): `CrashSignals` (a 16-bit set with `resolve`, `:59-135`), `BackendConfig` (`#[non_exhaustive]`; `crash_info_path`, `crash_signals`, `:169-200`), `BackendGuard: Send` (`:203`), and `trait CrashBackend { name(); install(&BackendConfig) -> io::Result<Box<dyn BackendGuard>> }` (`:206-221`). It says nothing about *what happens* during a crash: a backend is a black box that "leaves behind what next-launch recovery needs". The only implementation is `InProcessBackend` (`bugsee-native/src/lib.rs:143-168`); the facade installs it through one helper, `install_native` (`bugsee/src/api.rs:65-71`: `BackendConfig::new(path).with_crash_signals(..)` then `install_with(&*default_backend(), config)`), used at launch (`api.rs:238`) and again after a fork (`api.rs:859`), both with the host's `CrashSignals` (since #119).

### 2.5 Duplication and coupling that would hurt out-of-process work

1. **Format knowledge is split across crates with no shared definition.** Writers format `crash.info` and `crash.modules` in `bugsee-native`; readers parse them in `bugsee-core`; the file names are defined in both (`lib.rs:105` versus `recovery.rs:26-31`) and in a third list (`health.rs:397`). A monitor or WER helper would be a fourth and fifth copy of the writer.
2. **The marker state machine is the writer.** `WRITING`, `OWNER`, `FRAMED`, `EARLY`, `IN_FLIGHT`, `GEN` and the chain slots (`:2330-2428`) are the in-process writer's bookkeeping, but they are interleaved with detection and with the host-call logic in `handler`. A send point added to `finish_fatal`, `finish_original_report` and `report_sent_abort` (the three fatal branches, which the out-of-process doc's table lists at 5.3) would be threaded through all of it.
3. **The decision is a different shape on each OS.** Unix decides after the host ran; Windows declares `may_recover` with the event and reverses it through `ON_RECOVERED`. The send rule ("send only on the fatal branch") must be implemented against both; today there is no named step to hang it on. Windows already has the cleaner seam (`windows_hooks.rs` is documented as self-contained: marker writing is passed in as function pointers, `:29-31`); Unix has none.
4. **`handle_event` and `on_crash` fuse header, frames and flush.** On Windows a `may_recover` event writes header **and** frames and only the watchdog and flush are skipped (`lib.rs:280-289`, `:1282`). A send step cannot be inserted without separating "write local evidence" from "tell someone else".
5. **Recovery hard-codes root paths in four places** (`find_pending_bounded`, `build_native`, `native_frame_signature`, and `dead_status`, which `discard` uses to settle the session's health record from `pending.minidump` and `pending.crash_info`, `recovery.rs:433-460`), so a `dump.<claimant>/` overlay cannot be introduced in one place. `recovery.rs` also mixes marker liveness, evidence resolution and report building, and `build_correlated` and `build_fatal_panic` are near-copies (`:320-400`).
6. **`discard` can only delete** (`:427`, four call sites), but the handshake needs release-only and deferring discards under a live monitor lock.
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

- **Class S (crash time).** Code that can run in a signal handler, a UEF or a CRT hook: no heap allocation, no `std` I/O, no locks except the in-process atomics and spin latches the handler already uses, only raw syscalls, bounded stack. The stack bound is real: Rust gives spawned threads an alternate stack of a few KiB, and the unwinder needs about 3 to 5.4 KiB of it (`lib.rs:847-875`), so a new S function must not grow the handler's frame budget. Rule: `size_of::<CrashEvent>() <= 128` (it holds a pointer to the saved registers, not the registers), and no new S function may take a stack buffer larger than the existing `StackBuf` (160 bytes, `:938`). The Windows `on_crash` already holds a 512-byte frames array (`:1274`); that is existing and is not a precedent. A step that adds an S frame is checked on the small-alternate-stack tests (M2, M6a).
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
    pub saved: *const SavedRegs, // null in the base; OOP-6 points it at registers kept in the chain slot across the host call
    pub ctx: *const c_void,     // ucontext_t* or EXCEPTION_POINTERS*; valid only during the call
}
```

Rules:

- **No allocation, fixed size, `Copy`.** A test pins `size_of` and alignment (section 6, M3).
- **`ctx` is borrowed and call-scoped.** A sink that needs it later (the sender) must use it inside the call; the registers a *nested* abort needs are what `saved` will point at. **That is new work, not existing state:** the chain slot today keeps only `sig`, `code`, `addr`, `pc`, `fp`, the generation and an `sp` that is the *handler frame's* stack pointer (`:2340-2351`); the 34-word `Snapshot` (`:2956`) is used only to detect whether the host changed registers. The out-of-process doc (5.3, items 1 and 3) plans to store the snapshot in the chain slot before `call_host` and read it back in `finish_original_report`; OOP-6 does that, and it also has to keep the original event's identity (`tid`, `fault_seq`) and every sink's ticket there. In the base PRs `saved` is null, and `finish_original_report` builds its event from the fields the slot has. `CrashEvent.sp` must never be filled from `slot.sp`.
- **Windows synthetic events** (CRT invalid-parameter, purecall, abort: `dispatch_synthetic`, `windows_hooks.rs:337-345`) carry an `EXCEPTION_POINTERS` whose `ContextRecord` is null. The event says so (`origin = CrtSynthetic`), so a sender knows it has no register context to send.
- **The recorded vocabulary is decided by the front-end.** `exception_to_signal` (`lib.rs:1114`) and the Apple `SIGBUS` to `SIGSEGV` rewrite (`:2785`) happen before the event is built; sinks never map platform codes.
- **Platform contexts stay behind `cfg`.** `CrashEvent` itself compiles on every target (including iOS and the other stub targets) so that a monitor client or a sender sink can be written once. Constructing one is `cfg(unix)` / `cfg(windows)` in the front-end modules.
- **The panic hook is not a `CrashEvent` producer.** It is a class N, allocating, JSON-writing observer of a *managed* failure; it never runs in a signal context and a panic is not a native fault. It keeps writing `panic.info` to the path `Recorder::panic_info_path` gives it (`SNAPSHOT_PATH`), which core builds from `layout`, so the hook and recovery share one definition without `bugsee-panic` depending on the evidence crate. Its flush call (`flush_in_flight`, `bugsee-panic/src/lib.rs:267`) uses the same `DEFAULT_BUDGET` as the native handler through `bugsee_core::crash_flush::DEFAULT_BUDGET` (3.2). Opt-in `report_panics_from_hook` and the worker-thread path stay as they are.
- **The termination hook stays a separate, non-crash facility.** It is out of the pipeline; it only matters here because a signal it does not serve is what the exit observer classifies (`Terminated`, 3.4).
- **The Windows front-end already has the right shape.** After M5, `windows_hooks.rs` keeps its dispatch (owner lock, `FATAL_REPORTED`, `ABORT_PENDING`, `RecoveredIph`) unchanged and replaces its two function-pointer callbacks (`OnEvent`, `OnRecovered`) with the sink set; `CrashContext` becomes the construction input of `CrashEvent`.

**FFI and the C API.** Hosts never see `CrashEvent`: the C API (`bugsee-ffi/src/lib.rs`) only sets options (`bugsee_options_set_native_crash_capture`, `:514`, which becomes a `CrashSignals`) and, later, the dump level and monitor mode, all carried through `LaunchOptions` into `BackendConfig`. The FFI crate gains setters but no new crash-time code.

### 3.2 (b) Shared policy

Policy is the part of the decision that does not depend on how the event was detected. It lives in `bugsee-native::policy` (class S where it runs at crash time) and in the contract crate where a backend must see it.

| Policy | Today | After |
|---|---|---|
| `CrashSignals` resolution | `bugsee-native-api` (`resolve`), consumed by the install code and by `accepts_code` (`lib.rs:249`) | Unchanged in the contract crate. The *accept-by-kind* function (`accepts_code`, `signal_kind`, `cfg(windows)` today) moves to `policy`; Unix keeps its inline `SELECTED_MASK` test (`:3410`), which reads the same `CrashSignals` bits, and unifying the two is not required. It is used by Windows (`Selection.accepts`, `windows_hooks.rs:70-79`), with the exception map (`exception_to_signal`) beside it as a pure function that is unit-tested on every OS (it stays in `bugsee-native`; only the reader's `signal_name` goes to `bugsee-evidence`) |
| Fatal versus recovered | Unix: computed in `handler` from `HostOutcome` and `host_declined` (`:3047`, `:3205`); Windows: `may_recover` plus `RecoveredIph` | **One vocabulary and one ordering, two deciders.** `Verdict { Fatal, Recovered }` and the rule of 3.3 (a sink sees `begin` before the host runs, then at most one of `commit`/`retract`) are shared. The deciders stay per front-end: the Unix one needs `sigaction` state and register snapshots; the Windows one needs the owner lock and the CRT's own sequencing. The `SIGABRT`-is-always-fatal rule (`:3206`) is a named constant of `policy`; the noop-loop counter `is_noop_loop` (`:2847`) stays in the Unix front-end with `HostOutcome`, which it takes |
| Handler budget, watchdog | `HANDLER_BUDGET_SECS` (`:311`), Unix `Watchdog` (`:362`), Windows thread (`:495-570`) | One `budget` module: the constant, `Watchdog::arm()/disarm()` per platform behind one interface (the in-flight flush budget stays `bugsee_core::crash_flush::DEFAULT_BUDGET`, which `bugsee-panic` also uses, `bugsee-panic/src/lib.rs:267`), and an `ack_budget(reserve)` helper that encodes the out-of-process rule `ack_timeout + fallback_reserve <= HANDLER_BUDGET_SECS` once, instead of twice in two crates |
| Dump level (#17-D6) | Does not exist | `DumpLevel { Off, Minimal, Stacks }` in `bugsee-native-api`, a new `BackendConfig` field (allowed by `#[non_exhaustive]`), default `Minimal`. `bugsee-core` does not depend on that crate, so the recovery side has its own small enum (the recovering process's level, the "recovery-local field of the launch options" of OOP-1) that the facade converts; the on-disk spelling (`level=`) is defined once in `bugsee-evidence::layout`. See 3.4 for how recovery uses what was recorded |

**Dump level semantics [P, per owner decision #17-D6].**

- `Off`: today's evidence only; no dump engine is engaged.
- `Minimal` (default): every thread's frames as addresses, thread names, the exception record, the module list, and the crashed thread's PC/SP/FP/LR. Nothing from memory is uploaded. The dump stays on the machine and is unwound locally at the next launch, then deleted. **The local unwind is a later step, after the first dump engine** (OOP-4/OOP-6). Until that step lands, `Minimal` behaves as the first engine's `frame=` output plus modules, and no dump is bundled.
- `Stacks` (opt-in): the small minidump with stack memory and all registers, capped at 2 MB, no heap. It is uploaded and cannot be redacted. A full-memory dump is never offered. Once #116 exists, the report handler may remove the dump from a single report.
- The in-process backend has no dump engine, so for it all three levels are equal; the level is carried, not interpreted. The effective level is `min(configured, what the active backend can do)`, and the monitor records the level it actually used in `crash.done` (3.4).

### 3.3 (c) Sinks

```rust
// bugsee-native-api  [P]
/// # Safety
/// `begin`, `commit` and `retract` may run in a signal handler or a CRT hook (class S) and must obey its rules.
/// `unwind`, and a `commit` under `Ticket::NONE` that writes the whole report (which unwinds), are class S *best effort*: the unwinder takes the allocator lock (`lib.rs:300-305`, `:873-875`), so it
/// can fault or hang, and it always runs inside its own watchdog phase after the header is on disk.
pub unsafe trait EvidenceSink: Sync {
    /// Cheap and first: persist what must survive even if everything after this faults.
    /// Returns a ticket; `Ticket::NONE` when this event is not the one in flight. A `Ticket` is a small fixed-size value, one slot per sink (primary and two secondaries), so `SinkSet` passes one composite ticket around and OOP-6 can keep it in the chain slot.
    fn begin(&self, ev: &CrashEvent) -> Ticket;
    /// The expensive local step: complete the local evidence (frames). Idempotent per ticket.
    fn unwind(&self, ev: &CrashEvent, t: Ticket) {}
    /// The process is dying of this event. Send or finalise. At most once per event, on the fatal branch only.
    /// Under `Ticket::NONE` (no `begin` ran for this event, or it was not the one in flight) a writer that owns
    /// local evidence writes the whole report (header and frames).
    fn commit(&self, ev: &CrashEvent, t: Ticket) -> Outcome { Outcome::Done }
    /// The event is decided fatal, before anything is sent: bookkeeping only (the Unix writer clears `EARLY` here,
    /// as `finish_fatal` does first today, `:2943-2944`).
    fn fatal_decided(&self, t: Ticket) {}
    /// The fault's flight is over on this path, whatever its outcome (decrements the in-flight count). Called only on the paths where the Unix handler returns normally (see 3.3, `InProcessWriter`).
    fn end(&self) {}
    /// The host recovered: retract what `begin` and `unwind` wrote, if it is still ours.
    fn retract(&self, t: Ticket) {}
}

/// Read-only notification of decided events only (there is no pre-decision notification: the out-of-process doc,
/// 5.3, rejects any message before the fatal decision). Cannot fail, cannot own completeness, class S.
pub unsafe trait CrashObserver: Sync {
    fn on_commit(&self, _: &CrashEvent) {}
    fn on_retract(&self) {}
}
```

**Ordering rules (normative).**

1. **Header first.** `begin` runs before the host's handler is called (Unix) and before the host's filter or handler is called (Windows). It is the existing `record_header` / `write_marker` step, and only the first fault in flight writes (`:2821-2845`); a later one gets `Ticket::NONE`.
2. **Then the decision.** Nothing is sent and nothing is decided in `begin`. On Unix the decision follows the host call; on Windows it arrives with the event (`may_recover`) and can be reversed for an invalid-parameter event whose host handler returned (`ON_RECOVERED`).
3. **An event's life is a path, not a fixed pair.** `begin` is at most once per event, and `commit` and `retract` are each at most once, never both. An event may reach `commit` **without** `begin` and with a `NONE` ticket, and today does on Unix: the second fault in flight (`report_unrecorded`, `:2903`), the original fault of a nested `abort()` that was not first in flight (`finish_original_report`, `:3256-3272`), and a sent `SIGABRT` inside a host handler (`report_sent_abort`, which never runs `record_header`, `:3423-3440`). An event may also end **undecided**, with neither call: a Windows `may_recover` `SIGABRT` keeps its marker whether or not the host recovers (the out-of-process doc, 5.3), and a host invalid-parameter handler that ends the process itself is never told to us. These are today's behaviours, kept. `retract` carries only a ticket because on Windows the settle point (`RecoveredIph::drop`, `windows_hooks.rs:219-254`) is not tied to one event: the front-end holds the ticket of the last admitted event and passes it when the settle condition holds.
4. **`unwind` may run early** for a small alternate stack (`must_complete_before_host`, `:3381`), on the fatal branch, or, on Windows, for a `may_recover` event that gets `begin` and `unwind` and no decision (today's behaviour). It never runs after `commit`.
5. **Send only on the fatal branch, and only the sink's `commit`.** The sender implements only `commit`; a recovered event costs the monitor nothing. This is a prediction on Unix, not a fact: a host `SIGABRT` handler that returns from `raise()` keeps the process alive after `commit` (`host_declined` is always true for `SIGABRT`, `:3205-3207`), so such an event costs one needless send, the same accepted gap the out-of-process doc lists for Windows.
6. **The fatal sequence is fixed and owned by `SinkSet`, not by any sink, and no sink's `Outcome` alters it (a `Failed` or timed-out secondary does not stop the later steps)** [P; open decision 3]. `SinkSet::fatal(ev, t)` runs: (0) the primary's `fatal_decided`; then, **if the event has a ticket** (its header is on disk): (1) the secondaries' `commit` (the bounded send and ack), (2) the primary's `unwind`, if it has not run early, (3) the primary's `commit` (finalise); **if it has `Ticket::NONE`** (no header of its own yet): the primary's `commit` first, which writes the whole report under its one latch and watchdog phase exactly as `report_unrecorded` does today (`:2910-2925`), then the secondaries' `commit`; finally (4) the in-flight flush, once, after the last sink, and only where it runs today (not when the marker path is null, not for a `may_recover` event, not in a path with no chain slot). Rationale: no process other than ours is waited on before this event has local evidence of its own, and *this event's* truncating header write never lands after a send, so the out-of-process doc's append-only rule (5.3) holds for the event itself. **Across threads it does not yet:** while a ticketed event waits for its ack, another thread's `report_unrecorded`, not-first `finish_original_report` or `report_sent_abort` can still truncate `crash.info` (`report_is_complete` needs `FRAMED == OWNER` and `EARLY != OWNER`; the first holds only after an early unwind, and step (0) clears the second), the same race the host call already allows today but with a longer window. In the base PRs (no secondaries) nothing changes. OOP-6 closes it by making `fatal_decided` mark the generation as dying and `report_is_complete` honour that mark; until then the out-of-process monitor's dump and the root `crash.info` of a second concurrent fault can disagree, which the resolver's overlay rule (3.4) tolerates. This is that document's phase order ("after the marker header is complete and before the in-flight event flush", 5.3). The flush (`flush_inflight_events`, `:342`, which also raises the dying flag) is deliberately **not** inside any sink's `commit`: today it runs at the end of `finish_fatal` (`:2951`), `finish_original_report`, `report_sent_abort` (`:3320`) and `on_crash` (`:1283`), and it must stay last whatever sinks exist. Observers are notified after the last sink's `commit` and before the flush.
7. **No re-entry, and sinks are thread-safe at crash time.** The Unix front-end keeps the `WRITING == tid` check at the top of `handler` (`:3418`), answered by a query on the primary. OOP-6, the first PR with a real secondary, adds a guard around the secondaries' `commit` (not around the flush, whose own fault re-enters `handler` today), because a different signal raised inside a secondary after the latch is released re-enters `handler` as a fresh fault (handlers run `SA_ONSTACK|SA_SIGINFO` with an empty mask, `:2591-2593`). On Unix several threads can be in `commit` at once (only Windows serialises through its owner lock), so a secondary must be safe for concurrent calls. The guard is a tid-keyed atomic table like `CHAIN` and `NOOP` (`:2353`, `:2407`), not a `thread_local!`, whose first access can allocate.
8. **Budget.** Each phase runs under `budget::arm()`, as today on Unix; on Windows `handle_event` keeps its single wrap (`lib.rs:280`) and OOP-4 sets the ack phase inside it, as the out-of-process doc already says.

**Composition.**

```rust
// bugsee-native  [P]: a leaked, fixed-capacity struct published through an AtomicPtr, exactly like MARKER_PATH (lib.rs:172-199)
pub struct SinkSet {
    primary:   &'static dyn EvidenceSink,         // always the InProcessWriter
    secondary: [Option<&'static dyn EvidenceSink>; 2],
    observers: [Option<&'static dyn CrashObserver>; 2],
}
```

- **One ordering, no composition modes.** `begin` and `retract` go to the primary and then the secondaries; the fatal branch is rule 6. A secondary's `Outcome` never changes the sequence: after `Failed` or a timeout (a dead, unreachable or slow monitor is the common fallback), `SinkSet::fatal` still runs the remaining secondaries, the primary's `unwind` and `commit`, the observers and the flush. For a ticketed event only the header is local while the secondaries run; the frames are written after them (step 2), so nothing may short-circuit on `Failed`. A second composition mode is deferred until a sink needs it.
- **Observer slot.** Observers are notified after the sinks, with results ignored. #17 needs it for OOP-3 (the exit observer tells the monitor that the in-process handler recorded a fatal event); the concrete payload is defined there ([U]).
- **No allocation at crash time.** `SinkSet` is built at install (class N), leaked, and read with one atomic load. Replacement on relaunch publishes a new set and leaks the old one, the same policy and the same reason as the marker path ("a handler on another thread may still be reading the old one", `lib.rs:167-171`). **Lifecycle rule for sinks that own an OS resource (binding on OOP-2):** leaking keeps a path's bytes valid but not a descriptor, so any fd or handle a published sink uses must live as long as the leaked sink. Dropping the guard of a replaced monitor must never `close` the endpoint (the number could be reused by the host's next `open`, and a late `commit` would write the crash record into it); it may `shutdown` the socket (send with `MSG_NOSIGNAL` on Unix, so later sends fail instead of raising a signal) or `dup2` `/dev/null` onto the number, and then leaks the descriptor or handle. This applies to a relaunch inside one process. A fork child, which shares the parent's socket, must never `shutdown` it (that would sever the parent's live connection); it `close`s or `dup2`s its inherited copy, as the out-of-process doc requires. The sender then returns `Failed` and rule 6 carries on. The M7 and OOP-2 tests include a relaunch while a test sink's `commit` is blocked, asserting the old sink's descriptor is not reused.
- **Decorating backend instead of a second backend.** `BackendConfig` gains `with_sink(Arc<dyn EvidenceSink + Send + Sync>)` (wrapped to keep `Debug`/`Clone`). `InProcessBackend` lives in `bugsee-native`, which the monitor crate must not depend on, so the monitor crate does not call it. Instead the **facade composes**: it builds the in-process backend (from `bugsee-native`), asks the monitor crate for a sender and a guard (`bugsee_monitor::connect(config) -> (sender sink, guard)`), and installs `InProcessBackend` with `config.with_sink(sender)`; the guard is kept beside the backend guard. If the monitor cannot start, the facade installs the in-process backend with no sink and says so. In-process and out-of-process are therefore the same backend with zero or one extra sink, and the dependency arrows stay as in 3.6. (An alternative is a `MonitorBackend` that takes an inner `Box<dyn CrashBackend>` from the facade; both keep the monitor crate off `bugsee-native`, and OOP-2 chooses.) **The `CrashSink` of the out-of-process doc (5.1, D12) is this `EvidenceSink`**, see decision 4.
- **Other front-ends are other backends.** A backend that brings its own detection (Android's platform handler through Crashpad, OOP-11) is a `CrashBackend` of its own and contributes evidence through section 3.4's contract; it does not pretend to be a sink.

**`InProcessWriter`.** The Unix marker state machine (`WRITING`, `OWNER`, `FRAMED`, `EARLY`, `GEN`, `lock_writing`, `complete_report`, `drop_marker`, `report_is_complete`) moves behind `EvidenceSink`, unchanged, as the primary sink. The chain slots, `HostOutcome`, and the top-of-handler `WRITING == tid` check (`:3418`, answered by a query on the writer) stay in the Unix front-end. The in-flight count `IN_FLIGHT` **moves into the writer**, because `record_header` increments it and writes the header in one latched step (`:2829-2842`); splitting the two would let a later fault's report be truncated by an earlier fault's header. `begin` therefore does the increment inside its latch and returns `Ticket::NONE` when the fault is not the first in flight. The decrement (`end_flight`) happens on each of the three exits after `record_header` (`:3463`, `:3494`, `:3503`), including recovered faults that got no ticket, through a new trait method `end(&self)`. It is called only on those three exits (host absent or declined and fatal, fatal after the host, recovered), **not** on the nested-abort and sent-abort paths nor the early `die_of` exits, which never decrement today: decrementing there would let another thread's `record_header` count as first and truncate a report that is complete (`record_header` does not check `report_is_complete`, `:2821-2845`). On Windows `end` is a no-op (there is no in-flight count, and the settle point is not tied to one event). On Windows the writer is the current `on_crash` split into `begin` (header), `unwind` (frames) and `commit` (finalise, no flush; the flush moves to `SinkSet::fatal`); `retract` is `discard_marker`. The same writer calls the formatting functions of 3.4 on both platforms, which is where the byte-identity argument rests.

### 3.4 (d) The evidence store contract

One crate, **`bugsee-evidence`** (section 3.6 explains placement), with these modules and rules.

| Module | Class | Content |
|---|---|---|
| `layout` | S and N | Every file and directory name (with a `POST_MORTEM` set of the files written after the process died, which the last-activity stamp of `health.rs` must ignore) as a `const &str` plus the byte form for C-path building; `session_root(data, gen)`, `dump_dir(root, claimant)`, `dump_tmp(root, claimant)`. `bugsee-core`'s `MINIDUMP_NAME`, `CRASH_INFO_NAME`, `MODULES_NAME`, `PANIC_INFO_NAME` and the `health.rs` exclusion list become re-exports of these |
| `format` | **S** | `core`-only formatting into a caller buffer: `ByteWriter` (the current `StackBuf`), `crash_info::header(&mut w, signo, code, addr, time_ms, pc)`, `crash_info::frame(&mut w, pc)`, `modules::line(...)` (class N, install time), `exit::render(...)` (class N). No heap, no `std` |
| `parse` | N | `crash_info`, `modules`, `exit`, `done`: the readers (`parse_crash_info`, `read_modules`, `ModuleEntry` move here from `recovery.rs`), each returning a typed value and tolerant of unknown keys |
| `store` | N | Atomic write (temp and rename), directory staging (`dump.<claimant>.tmp/` renamed once to `dump.<claimant>/`), `monitor.start`, `monitor.done`, `crash.done` writers |
| `lock` | N | The lock primitive of `bugsee-core/src/claim.rs` (`fcntl` byte-range locks on Unix (`F_SETLK`, `claim.rs:569`; `F_OFD_SETLK` only in the Linux exclusion self-test, `:578`), `LockFileEx` on Windows, the in-process registry, `probe` with its four outcomes), extracted here with core re-exporting the same names. **Not a pure move:** `claim.rs` calls `crash_flush::is_dying` (`:93`, `:109`), `util::random_hex` (`:205`) and `util::warn_once` (`:285`, `:299`), `probe` and `Probe` are `pub(crate)`, and `reset_after_fork` must stay wired to core's fork hook, so these become injected hooks or small local replacements |
| `bootclock` | N | **New code (nothing like it exists in core today):** `CLOCK_BOOTTIME` / `mach_continuous_time` / `GetTickCount64` and a boot id where the OS has one (Linux `boot_id`; Windows has none and falls back to wall clock, [U] macOS source) |
| `signal` | N | `signal_name` and `signal_name_for`, the reader's POSIX-number vocabulary (per-OS `SIGBUS` numbering, `SIGTRAP` named; `recovery.rs:961-985`). `exception_to_signal` (the writer's Windows mapping) stays in `bugsee-native::policy`, and a test asserts that every number it produces for a mapped code (not the `_ => 0` fallback) is named by `signal_name_for(n, false)`, the Windows/Linux numbering family (not by `signal_name`, which follows the build host and reads 7 as unknown on Apple; true on `main` since #120; M1 adds the cross-check and changes no output) |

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
| `monitor.start` | R | The host, before spawning | Temp and rename; boot-clock time, boot id, wall-clock time | Read when `monitor.lock` probes `Vanished` or `Free` and `monitor.done` is absent (rule 1) |
| `monitor.lock` | R | The monitor, from its start to its last write | OS lock; never removed by the monitor | `Held`/`Free`/`Vanished`/`Unknown` through `lock::probe` |
| `monitor.done` | R | The monitor, last of all | Empty or `format=` | Marks "no more writes" |
| `monitor.progress` | R | The monitor, from its dump loop (once when it starts handling a death, then once per thread or memory chunk, never from a timer thread) | A monotonic counter | None; a resolver input for the stall cap (rule 5) |
| `crash.exit` | R | Exit observer, supervisor or monitor | `key=value`, below | A single atomic file; used whenever present |
| `.stall` | `sessions/<gen>.stall` | Recovery, `gc_orphans` and the OOP-9 retention sweep (which writes it if missing on a `Held` probe and removes it with the directory) (the wait step writes or updates it **before** it defers, so the first observation is always recorded) | First-observation clock stamp (boot clock and boot id, or wall clock), the last-seen `monitor.progress` counter and the clock stamp of its last change (starting equal to the first observation). The 10 s no-progress cap runs from the later of the first observation and the last change; the 30 s ceiling, and the cap of a `dump.claim` not held by the monitor, run from the first observation, which also serves the `Unknown`-lock grace and the retention age | A resolver input, not evidence. Removed with the directory by `Delete` and by `gc_orphans` when it removes `parts/<gen>` (today neither removes it) |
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
monitor_version=...      # optional, as the out-of-process doc's 5.4 had it for the monitor's records
time=<epoch ms>
```

- **Class names are the owner's #17-D14 names**: `AppExit::LowMemory`, `MemoryLimit`, `NotResponding`, `UserRequested`, `Unknown` (names already used in the report domain, kept where the meaning matches, as decided in #117), plus the four new desktop classes `FastFail`, `Signaled`, `Terminated`, `ExitCode`. The four new names are checked with the backend before OOP-3 lands. The out-of-process doc's 5.4 read `AppExit::OomKilled` in its draft; the pointer edit of this change renames it to `AppExit::LowMemory`.
- **`class=` wins when present. When absent, the SDK derives it** from the other keys, in this order [P, table to be fixed by OOP-3]: NTSTATUS `0xC0000409` or `0xC0000374` is `FastFail`; any `signal` is `Signaled` (with `signal=9` plus a monitor-recorded memory hint `LowMemory` or `MemoryLimit`, and `SIGTERM`/`SIGINT` without a host handler `Terminated`); a non-zero `exit_code` is `ExitCode`; else `Unknown`.
- **`exit_code` is never a Unix wait status.** The Unix writer decodes the status into `exit_code` (only for a normal exit) and `signal`; this removes the ambiguity between an NTSTATUS and a wait status.
- `crash.exit` only **enriches** the abnormal-exit report (domain, signature grouping after backend agreement); it never changes which report branch is chosen (section 3.5).

**`crash.done`.** Content is `claimant=<name>`, plus `level=` [P], which lets recovery decide what may be bundled by what was *recorded*, not by what the recovering process is configured for. Rule [P]: a dump is bundled only if the recorded level is `Stacks` **and** the recovering process's own level is still `Stacks` (the privacy-narrowing of the two).

**Handshake (the out-of-process doc's 5.4, as contract rules).** The rationale and the failure analysis stay in that document; the rules are:

1. **Ownership while writing.** The monitor takes `monitor.lock` at startup and holds it to its last write; the host writes `monitor.start` before spawning. A `monitor.start` younger than the 3 s startup grace, consulted when the lock probes `Vanished` **or `Free`** (a monitor creates `monitor.lock` before it locks it, and a probe in that gap returns `Free`) and `monitor.done` does not exist, counts as `Held` for every wait and discard decision.
2. **Completeness gates, one per class.** Dump artifacts count only inside a complete `dump.<claimant>/` whose `crash.done` exists; `dump.*.tmp/` is ignored; `crash.exit` is used whenever present; `monitor.done` is the last write. Root `crash.info`, root `crash.modules` and any root minidump are never replaced by a non-in-process writer.
3. **Overlay.** `dump.<claimant>/` files win over root files, **except** that a root `crash.info` carrying `frame=` lines is never overridden by a frameless directory `crash.info`. Two complete directories resolve to the lexicographically smallest name.
4. **`dump.claim` arbitrates between dumps only**, with the bounded lock retry of `session.rs:98-110` (20 tries at 2 ms), takeover of an abandoned claim, and release-and-remove of the staging directory on every abandon path.
5. **Stalled lock.** Two caps, both measured by recovery from `sessions/<gen>.stall` and both [P]. (a) A `Held` `monitor.lock`, **and a `Held` `dump.claim` whose recorded claimant is the monitor** (the monitor holds both while it dumps, and the claimant name is written into the claim after it is locked, **at an offset outside the locked byte range** so that recovery can read it on Windows, where a byte-range lock is mandatory and a read of the locked byte fails; if the name cannot be read, the claim gets the 30 s ceiling only), is treated as `Free` once the `monitor.progress` counter has been unchanged for **10 s** (the out-of-process doc leaves this as "a few seconds past the dump deadline"; 10 s is that bound given the 2 s ack timeout and the 5 s handler budget). The 10 s run from the later of the first observation and the last counter change (the last-change stamp starts equal to the first observation, and a missing counter never changes), so an advancing counter restarts the interval. (b) An absolute ceiling of **30 s from the first observation** applies to every `Held` writer lock, whatever its counter does, because recovery cannot see the monitor's internal dump deadline; OOP-2 must keep that deadline under 30 s. A `Held` `dump.claim` of any other claimant (the WER helper writes no counter), or a fresh empty one whose claimant is not yet known, has no counter: only the 30 s ceiling applies to it, and the helper must finish inside it (OOP-5 sets the helper's own deadline below that, [U]; 5.4 notes a WER dump can be slow). The 30 s grace of the `gc_orphans` guard (3.5) governs *deletion* of a fresh empty claim and is not a second wait window. A writer treated as `Free` by either cap is handled as `Release`, never `Delete` (3.5). The clock is the boot clock with the boot id; wall clock where the boot id is unavailable (always on Windows). **Clock skew:** a stored stamp later than now (a backwards wall-clock step) is treated as skew, and the observer rewrites the first-observation and last-change stamps to now, so a deferral is bounded by one cap length after the step (a forward step fires the caps early, the safe direction because `Release` keeps `parts/<gen>`). The OOP-1 tests include a `.stall` stamp one hour in the future with a `Held` lock, which must reach `Release` within the 30 s ceiling of fixture time.
6. **One owner at a time.** The monitor holds `monitor.lock` while writing; the next launch holds the per-generation claim (`claim_pending`). The monitor does not deliver.
7. **Release, do not delete, while a writer may be alive.** `discard` gets the `Release` and `Defer` modes (3.5).

### 3.5 (e) One report builder

The report builder keeps its precedence exactly: native crash (with or without panic correlation), then a lone panic snapshot, then abnormal exit. `crash.exit` only enriches. What changes is how the inputs are obtained and where the code lives.

`recovery.rs` becomes three modules behind the same public surface:

| Module | Contents | Moves from |
|---|---|---|
| `recovery::liveness` | `find_pending*`, `session_is_crashed`, heartbeat and marker rules, `claim_pending`, attempts, `gc_orphans`, the stall clock | `recovery.rs:67-270`, `:494-610`, plus `discard`, `dead_status` and `panic_is_recent` (`:427-493`, the last two read resolved evidence) |
| `recovery::resolve` | **One evidence resolver**: given `parts/<gen>` it returns a `ResolvedEvidence` through the overlay (`dump.<claimant>/` first, root as fallback, completeness gates applied), and it is re-run after any wait. `find_pending_bounded`, `build_native` and `native_frame_signature` stop joining root paths themselves | `recovery.rs:121-123`, `:735`, `:803-812` |
| `recovery::build` | `build_report_with(&ResolvedEvidence, ts, &BuildOptions)` and the branch builders; `build_correlated` and `build_fatal_panic` share their body | `recovery.rs:278-426` (including `read_minidump`) and `:624-835` (the parsers and `signal_name` have already moved to `bugsee-evidence` in M1) |

**Wait on writers** is a step between resolve and build. A writer is live when `monitor.lock` is `Held` (or a young `monitor.start` stands in for it), **or** `dump.claim` is `Held` or empty and freshly created (a WER helper can hold the claim while `monitor.lock` is free or absent, and its staging directory is ignored until the final rename). With a live writer the launch pass waits inside its *remaining* recovery budget and re-resolves; the worker's pass **defers and never waits**. A deferral needs its own throttled re-scan flag, because the worker re-runs only when `launch_deferred` is set (`runtime.rs:1958`); `Admission::Full` (`:1750-1757`) is the template for the shape of the deferral (undo the attempt, drop the launch claim, set a flag), not a mechanism to reuse as is.

**Compatibility is preserved on purpose.** `build_report(&PendingSession, i64)` and `PendingSession` keep their signature and fields: external tests call `build_report(&pending, ts)` (`wire_conformance_extra.rs`) and all three `PendingSession` struct literals are in `recovery.rs` itself (`:124`, `:1106`, `:1159`). `build_report` becomes `build_report_with(&resolve(pending), ts, &BuildOptions::default())`. The resolver derives the dump directory and `crash.exit` from `parts_dir`, so no field is added to `PendingSession` in the base PRs.

**`discard`.** It becomes `discard_with(data_dir, pending, DiscardMode)` (and `discard` stays as the `Delete` form), with three modes. `Delete` is today's behaviour and the only one used by the four call sites in the base PRs. `Release` is for the **post-decision** sites (delivery, the attempts cap, a report dropped by `before_send` or a blacklist, `Admission::Duplicate`) when a writer may still be alive, including a `Held` or fresh empty `monitor.lock` or `dump.claim` treated as `Free` by a cap of rule 5 (5.4): it settles the health record as `Delete` does (`finalize_dead`), removes the pending marker `<gen>.alive` and `.beat` and `.attempts` so the session is not recovered or delivered twice, and **keeps `parts/<gen>` and `.stall`**, which `gc_orphans` (after its guard probes) or the OOP-9 retention sweep delete later; this is the out-of-process doc's "release, not delete" (5.4). `Defer` is for the **pre-build** wait on writers, in two parts. The recovery-side function (`discard_with(.., Defer)`) deletes and writes nothing but the attempt counter: the parts directory, `<gen>.alive`, `.stall` and the live health record all stay, and **it never calls `finalize_dead`**, because the first finished health record written is final and the evidence is incomplete while a writer is alive; it undoes the counted attempt as `undo_attempt` does. The runtime side, in the wait step of `runtime.rs` (the claim guard and the flags live there), updates `.stall`, removes the generation from `launch_attempted` as the `Admission::Full` path does (`:1752`; otherwise the worker's re-scan skips it, `:1598`), sets the throttled re-scan flag and drops the claim, so a later pass finds the session again. OOP-1 switches the sites to choose `Delete` or `Release` from the resolved writer state, and the wait step to use `Defer`; the base (M9) adds the parameter and implements the recovery side of all three modes, calling only `Delete`. The attempts-cap site (`runtime.rs:1630`) runs before the resolve step, so it makes its own cheap writer probe; if a writer is alive it uses `Release`, accepting that the health record is then settled from possibly incomplete evidence (rare: a poison pill with a live writer, and the cap exists to stop retries). `dead_status` and the health record `discard` finalises read the **resolved** evidence (a dump that exists only in a `dump.<claimant>/` directory counts as a crash, not as an abnormal exit), so `discard` takes its inputs from the resolver, not from `PendingSession`'s root paths; in the base, where the resolver is root-only, the result is unchanged.

**`gc_orphans`** gains the guard probes (skip a directory with a `Held` `monitor.lock`, a young `monitor.start` with no `monitor.done` (consulted on a `Vanished` or `Free` lock), a `Held` `dump.claim`, or a `dump.claim` that is empty and freshly created (the 30 s grace of 5.4, since a probe between a helper's create and its lock returns `Free`); `Unknown` waits a grace period measured from the first observation in `.stall`). This is OOP-1, since it needs the boot clock of `bugsee-evidence`.

**Minimal-level local unwind.** When it lands (after the first dump engine, per #17-D6) it is a stage inside `resolve` that turns a `dump.<claimant>/crash.minidump` recorded at level `Minimal` into thread frames for `build`, then marks the dump for deletion. It needs a minidump reader and therefore sits behind a Cargo feature in core; nothing in the base prepares it except `ResolvedEvidence` having a `dump` slot.

### 3.6 Crate placement, `cfg` boundaries, and what is allowed to depend on what

```
bugsee-native-api   (no deps)   CrashSignals, BackendConfig, DumpLevel, CrashBackend, BackendGuard,
                                CrashEvent, EvidenceSink, CrashObserver, Ticket, Outcome
bugsee-evidence     (std; libc on unix; no bugsee-* deps)   layout, format, parse, store, lock, bootclock, signal
bugsee-core         -> bugsee-evidence      recovery (liveness / resolve / build), session, claim (re-export)
bugsee-native       -> bugsee-native-api, bugsee-evidence, bugsee-core (crash_flush only)
                                front-ends (unix, windows), policy, budget, InProcessWriter, SinkSet
bugsee-panic        -> bugsee-core
bugsee-monitor      -> bugsee-native-api, bugsee-evidence      sender sink, MonitorBackend, monitor server, dump engine
bugsee-wer (cdylib) -> bugsee-evidence      a writer only; links neither core nor native
```

- **Where does evidence-format code belong?** Not in `bugsee-native-api`: that crate is the dependency-free *runtime* contract between the facade and backends, and the lock primitive needs `libc` and `windows` FFI. Not in `bugsee-core`: a separate monitor binary and a WER `cdylib` would link `zip`, `zstd`, `serde_json`, `getrandom` and `sha1` (`bugsee-core/Cargo.toml`) to write four small files. A new, small, std-only crate is the cheapest unit that a monitor binary, a cdylib and the handler can all depend on (decision 1).
- **Why `CrashEvent` stays in `bugsee-native-api` and not in `bugsee-evidence`.** The event is the runtime contract between a front-end and a sink; the evidence crate is the on-disk contract between writers and the reader. They change at different rates and have different consumers: the monitor *client* needs the first, the monitor *server* and the WER helper the second.
- **`cfg` boundaries.** Types and traits compile on every target. Front-ends are gated by the existing `target_os` list (linux, android, macos, windows; `lib.rs:3757-3770`), not by `cfg(unix)`, which would also match iOS and the BSDs; every other target keeps today's stub (`mod unsupported`, `bugsee-native/src/lib.rs:3766-3800`), so iOS still links. `format` and `layout` are target-independent; `lock` and `bootclock` carry the per-platform bodies that `claim.rs` has today.
- **`unsafe`.** The existing rule (DESIGN section 5: `unsafe` concentrates in `bugsee-native` and `bugsee-ffi`) is extended by one named location: `bugsee-evidence::lock` and `::bootclock` (`lock` is extracted from core; `bootclock` is new). `format` and `layout` are `#![forbid(unsafe_code)]`.

---

## 4. How OOP-1 to OOP-12 plug in, and the revised plan

Roles: **FE** front-end, **SK** sink, **WR** evidence writer (a program that writes through `bugsee-evidence`), **RS** resolver or recovery work, **BK** backend.

| Piece | Role | Plugs in as | What it must not do |
|---|---|---|---|
| OOP-1 recovery contract | RS | `recovery::resolve` overlay, wait-on-writers (the runtime side of `Defer`), switching the post-decision sites to `Release`, `gc_orphans` probes, `crash.exit` reader, exit-class domain, dump-level gate. Fixtures write the files; no monitor code | Re-hard-code root paths; add fields to `PendingSession` |
| OOP-2 monitor foundation | BK + SK | `bugsee-monitor` with `MonitorBackend` (decorating `InProcessBackend` with a sender sink), spawn/reap, endpoint, `monitor.start` and `monitor.lock` via `evidence::store`/`lock`, `BackendConfig` growth (`with_sink`, `dump_level`) | Depend on `bugsee-native`; write its own lock or file formats |
| OOP-3 Windows exit observer | WR (+ observer) | The monitor holds the host handle and writes `crash.exit` with `evidence::exit`; the `CrashObserver` slot tells it what the in-process handler already recorded | Write `crash.info` for an exit-only death |
| OOP-4 Windows dump | SK + WR | The UEF, VEH and CRT send points are **one `commit` call each through the existing `SinkSet`** (`may_recover == false` events send, `may_recover` events send nothing, per the doc); the engine writes `dump.<claimant>/` with `store` | Add a send call inside `windows_hooks.rs`; implement `may_recover` again |
| OOP-5 WER helper | WR | `cdylib` using `bugsee-evidence` only: `dump.claim`, `dump.<claimant>/`, `crash.done`, DACL checks | Link core or native |
| OOP-6 Linux dump | SK + FE change | Sender `commit` on the three fatal branches; the front-end changes are three, all in the Unix handler: the chain-slot extension that keeps the saved registers, event identity and tickets across the host call (3.1); `fatal_decided` marking the generation as dying and `report_is_complete` honouring it (3.3, rule 6); and the tid-keyed re-entry guard around the secondaries' `commit` (rule 7) | Reimplement `finish_fatal` |
| OOP-7 macOS | SK + FE change | Same as OOP-6; the macOS context synthesis is the sender's | Same |
| OOP-8 exit evidence and supervisor | WR | `crash.exit` writers (wait-status decode, cgroup OOM, job-object hints) | Invent a second exit format |
| OOP-9 orphaned evidence | RS | Retention sweep and monitor-side-delivery option as resolver/liveness features; the sweep runs after the recovery pass | Delete under a `Held` lock |
| OOP-10 hardening, packaging | none | Fuzz the `parse` and `store` modules and the endpoint decoder; benchmarks | n/a |
| OOP-11 Android | BK | A `CrashBackend` of its own (the platform handler through Crashpad), importing its dump into the contract as a writer at the right time ([U]: Android is unproven in-process, per the out-of-process doc) | Pretend to be a sink |
| OOP-12 Apple extension | WR + RS | A new evidence kind: a name in `layout`, a module in `parse`, a resolver arm, a builder branch. Shows the contract's extension path | Reuse a private format |

**Owner decisions recorded here (already taken, not reopened).** Both were taken after the out-of-process document merged and are recorded in the body of #117; that document's section 13 still lists D6 and D14 as open and its D6 row recommends an attach option that defaults to off, so those two rows are superseded by the text below.

- **#17-D6, dump level:** three levels `Off`, `Minimal` (default), `Stacks` (3.2). The `Minimal` local unwind is a later step after the first dump engine.
- **#17-D14, exit classes:** the nine names of 3.4. Grouping of abnormal-exit signatures by class needs the backend owners' agreement and is not part of the base.

**Revised OOP order and scope.**

1. **Base PRs M0 to M9 (section 6)** come first and change no behaviour. By decision 5 the recovery-side stage (M0, M1, M8, M9) may be enough to start OOP-1, and the handler-side stage (M2 to M7) must precede OOP-2.
2. **OOP-1 (#117), re-scoped** onto the base: resolver overlay and handshake reads, the runtime side of `Defer` and the switch of the post-decision sites to `Release`, `gc_orphans` probes, `crash.exit` reader and exit-class domain, the dump-level attach gate (replacing the doc's "attach option": `Stacks` recorded in `crash.done` and still allowed), the boot-clock stall cap, the deferral flag. Fixture writers use `bugsee-evidence::store`, so the files they write are produced by the same module the monitor will use.
3. **OOP-2** then adds no format or lock code, only the monitor.
4. **OOP-3, OOP-6, OOP-7, then OOP-4, OOP-5, OOP-8 to OOP-12** keep the doc's dependency order, with the difference that OOP-4 touches no handler logic, and OOP-6 and OOP-7 touch the Unix handler only in the three ways listed in the OOP-6 row.

The out-of-process doc's section 11 is amended minimally (pointers and the renamed class), not rewritten.

---

## 5. Specific coupling answers

- **Windows hooks.** `may_recover` (`windows_hooks.rs:66`) is exactly `CrashEvent.may_recover`. The owner lock (`acquire_owner`, `:261`), `FATAL_REPORTED`, `ABORT_PENDING`, `IPH_PENDING` and `RecoveredIph` (`:214-254`) are front-end bookkeeping and stay. The two callbacks (`ON_EVENT`, `ON_RECOVERED`, `:141-142`) are replaced by the `SinkSet` calls `begin`, `unwind`, `fatal` and `retract`. For a `may_recover` event the front-end calls `begin` and `unwind` (today's behaviour: header and frames are written, only watchdog and flush are skipped), not `commit`.
- **Unix handler.** The three fatal entries each end in exactly one `commit`: `finish_fatal` (`:2929`), `finish_original_report` (`:3233`), `report_sent_abort` (`:3299`, with `frames = HeaderOnly`). `drop_marker` (`:3219`) becomes `retract`. `record_header` becomes `begin`; `complete_report` becomes `unwind`; `report_unrecorded` and the not-first-in-flight branch of `finish_original_report` (`:3254-3277`) are the primary's `commit` under `Ticket::NONE` (header and frames under one latch, as today); `report_sent_abort` likewise commits under `NONE` with `frames = HeaderOnly`.
- **Fork child.** `install_fork_hook` clears `MARKER_PATH` in a fork child (`:181-193`); the `SinkSet` pointer takes the same hook so a child records nothing rather than something misattributed. The facade's revive path (`api.rs:859`) already reaches `install_with` through the shared `install_native` helper (`api.rs:65-71`, the host's `CrashSignals`, since #119); what M7 adds is that the new `SinkSet` is published there too, with the facade composing the sink set inside that one helper (section 9).
- **Panic hook and termination hook.** See 3.1; neither enters the sink set.

---

## 6. Migration plan

Every PR: no behaviour change, byte-identical `crash.info`/`crash.modules` and report output, `cargo build --workspace --all-targets`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --all --check` green, plus the Windows host for anything marked W. **Risk** marks: **H** signal-handler code path or Windows hook, **M** moves code that handlers or locks use, **L** additive or test-only.

| # | PR | What changes | Test strategy | Risk |
|---|---|---|---|---|
| **M0** | Characterization tests (tests only) | Golden files captured from `main`: (1) `crash.info` and `crash.modules` produced by real crashes in the existing subprocess harness (`bugsee-native/tests/crash_subprocess.rs`, `crash_matrix.rs`, `crash_windows.rs`), with the masked fields (`time=`, addresses) the only allowed difference, which is the precise meaning of "byte-identical" in this plan; (2) `crash_json` and `ReportMeta` of the four report branches (native, correlated, fatal panic, abnormal exit) and of a minidump-only session, from fixtures through `find_pending` and `build_report` | These *are* the safety net for every later PR; they must pass on `main` first | L |
| **M1** | `bugsee-evidence` skeleton: `layout`, `parse`, `signal` | Names defined once (removes "MUST match", `lib.rs:103-105`, and the `health.rs:397` list); `parse_crash_info`, `read_modules`, `ModuleEntry`, `signal_name` move; core re-exports `recovery::ModuleEntry` and the name constants (both `pub` today) | M0 goldens; existing recovery unit tests unchanged; new parser tests on literal fixtures for `crash.info` and `crash.modules`, including the legacy 3- and 2-column forms (the render-then-parse proptests arrive with M2); the `health.rs` list is derived from `layout` keeping exactly its four current names in M1 (no behaviour change); OOP-1 then grows it into a `POST_MORTEM` set in `layout`, covering every file the pipeline writes after death (`crash.exit`, `crash.done`, `dump.claim`, `dump.<claimant>/` and `dump.*.tmp/` directories, `monitor.start`, `monitor.done`, `monitor.progress`), which `newest_mtime` skips, with a test that a `crash.exit` and a fresh `monitor.progress`, each newer than `panic.info` by more than the 5 s panic tail, still yield the fatal-panic report | L |
| **M2** | `format` module; writers use it | `StackBuf` becomes `ByteWriter`; `format` also gets the proptests `parse(render(x)) == x`; the four marker writers (`lib.rs:1018`, `:1077`, `:1337`, `:1376`) format through it (`write_modules_file` formats through a growable install-time `modules::line`, not the fixed buffer, since Windows module paths can exceed 160 bytes); syscalls stay in place | M0 byte goldens (the load-bearing check); the small-alternate-stack tests in `crash_matrix.rs` (the formatter must not grow handler frames); `#[inline(never)]` and buffer sizes kept | **H** (W) |
| **M3** | Contract types (additive) | `CrashEvent`, `EvidenceSink`, `CrashObserver`, `Ticket`, `Outcome`, `DumpLevel`, `BackendConfig::{dump_level, with_sink}` in `bugsee-native-api`. Unused outside tests | New contract tests: `size_of::<CrashEvent>() <= 128` and layout; type-level tests only: layout and size, `Ticket` size, default methods are no-ops, `CrashObserver` default methods; the sequence tests (ordering rules 3 and 6 of 3.3: `begin` at most once, `commit` xor `retract` at most once, `commit` under a `NONE` ticket, secondaries before the primary's `unwind` only for ticketed events, the flush last, nothing sent on `retract`) arrive with `SinkSet` in M5 and M6a, with a *counting* allocator (a panicking one would abort inside its own panic) proving no allocation in `begin`, `retract`, `end` and a ticketed `commit` against the real writer (not `unwind` or a `commit` under `NONE`, best effort); `CrashSignals` tests unchanged | L |
| **M4** | Extract `policy` and `budget` | Move-only (the `cfg(windows)` functions move as they are, the on-every-OS testability claim is for `exception_to_signal` and the pure counters only): accept-by-kind, exception map, `HANDLER_BUDGET_SECS`, both `Watchdog`s; pure parts become testable on every OS | Existing `crash_signals.rs`, `crash_coexist*.rs`, `crash_hooks_windows.rs`, `crash_windows.rs`; the exception-code mapping tests already run on every platform | **H** (W) |
| **M5** | Windows onto the sink | Introduces `SinkSet` (primary only, no publication slot yet; a `#[doc(hidden)]` test-only way to add a secondary sink so the recording-sink tests of M5 and M6a can run before M7) and `InProcessWriter` (Windows body: `begin`/`unwind`/`commit`/`retract` from `on_crash`, `discard_marker`; the flush moves to `SinkSet::fatal`, still last); `windows_hooks.rs` takes it instead of two function pointers; `handle_event` builds `CrashEvent`; the front-end keeps the last admitted event's ticket for the settle point | `crash_windows.rs`, `crash_hooks_windows.rs`, `crash_coexist_windows.rs` on the real Windows host; M0 goldens; a recording-sink test (including a failing secondary, whose sequence must equal a successful send, flush still last) through a real hooked event shows, for the primary-only set, `begin`, `unwind`, then `commit` (fatal) or `retract` (host invalid-parameter handler returned), for a fatal UEF or VEH event with a test secondary that the secondary's `commit` precedes the primary's `unwind`, no `commit` for a `may_recover` event, and the flush after the last sink | **H** (W) |
| **M6a** | Unix: `InProcessWriter` behind the trait, handler unchanged | Wrap the existing functions as trait methods and call them through `SinkSet` with the same arguments and order; the nested-abort and sent-abort paths build their `CrashEvent` from what the chain slot has today (no `saved`), and commit under a `NONE` ticket where no `begin` ran | `crash_matrix.rs`, `crash_subprocess.rs`, `crash_coexist.rs`, `crash_signals.rs`, `bugsee/tests/crash_e2e_matrix.rs`, `fork_safety.rs`; a recording-sink subprocess test per path (recovered host, declining host, nested abort, sent abort, small alternate stack, second fault in flight, null marker path, and a failing secondary whose sequence must equal a successful send) comparing the call sequence, including whether the flush ran, to a table | **H** |
| **M6b** | Unix: move the marker state machine into the writer | `WRITING`/`OWNER`/`FRAMED`/`EARLY`/`GEN`/`IN_FLIGHT` leave `posix` (the increment stays in the same latched step as the header write); chain slots and `HostOutcome` stay in the front-end, which calls `end()` on exactly the paths that call `end_flight` today | Same suites; M6a's sequence table must still hold; a stress test of two threads faulting concurrently with a recovering host (the case the latches exist for) | **H** |
| **M7** | `SinkSet` slot, `with_sink`, observer slot | Publish the `SinkSet` of M5 through an atomic pointer exactly like `MARKER_PATH`; the fork hook clears it; `install_with` passes `BackendConfig` through; the facade's `install_native` (`api.rs:65`) stays the one place that builds the `BackendConfig` for launch and revive; with no extra sink the set is `{primary}` | M6 tables; a test sink observing a real crash and a `retract`; a fork test (child records nothing); the facade tests `native_recovery_e2e.rs`, `crash_signals.rs`, and the Windows host (it republishes the Windows set too) | **H** (W) |
| **M8** | Split `recovery.rs`; `build_report_with` | `liveness`, `resolve`, `build` modules; `ResolvedEvidence`; `build_report` delegates; `build_correlated` and `build_fatal_panic` share a body; overlay seam present, root-only behaviour. `PendingSession` unchanged | M0 report goldens; `recovery_e2e.rs`, `wire_conformance_extra.rs`, `launch_recovery.rs`, `multiprocess.rs`, the `recovery.rs` unit tests (3 `PendingSession` literals untouched); new test that `resolve` returns exactly what the old inline joins returned for every fixture | M |
| **M9** | Extract `claim.rs`'s lock primitive into `bugsee-evidence::lock` (no boot clock: that is new code, added by OOP-1); `discard_with(.., DiscardMode)` with only `Delete` used | Core re-exports the same paths; the three core-private dependencies of `claim.rs` (3.4) become injected hooks; `discard` is public API and keeps its signature as `discard_with(.., DiscardMode::Delete)`; the new `discard_with` takes the mode, and only `Delete` is used until OOP-1 | `claim.rs` tests, `session.rs` tests, `multiprocess.rs`, `crash_flush_e2e.rs` on all three OSes and the Windows host (the `Held`/`Free`/`Vanished`/`Unknown` outcomes and fork reset unchanged); tests of the recovery side only: `discard_with(.., Defer)` leaves the parts directory, `.alive`, `.stall` and the live health record in place, writes no finished health record, undoes the counted attempt, and `find_pending` still lists the session; `Release` settles the health record, removes `.alive`, `.beat` and `.attempts`, keeps `parts/<gen>` and `.stall`, and `find_pending` no longer lists the session. The guard-probe half (`gc_orphans` skips a `Held` directory) and the runtime side of `Defer` (`launch_attempted`, the re-scan flag) are OOP-1 tests, because M9 still has today's `gc_orphans` and no wait step | M (W) |
| **OOP-1 (#117)** | Re-scoped onto M0, M1, M8, M9 (decision 5, option B; the handler-side steps are not prerequisites) | As in section 4, item 2 | The out-of-process doc's OOP-1 test list, with the fixtures written by `bugsee-evidence::store` | M |

Notes on order: M0 first; M1 and M3 are independent of each other and may overlap; M2 needs M1; M5 and M6a need M2 (shared formatters), M3 (the trait types) and M4, and M6a also needs M5 (which introduces `SinkSet` and the writer); M7 after M6b and M5; M8 needs M1; M9 follows M8 only to avoid conflicts in `recovery.rs` and must precede OOP-2. `store`, `exit` and `done` are **new code**, not moved, and no M-step creates them: OOP-1 adds them (decision 5, option B, lets OOP-1 start before the handler PRs), together with the boot clock. M5 and M6a are the two PRs most worth reviewing slowly.

**Risk spots, in the order to worry about them.** (1) M6a/M6b: the handler's ordering, the latch and the 16 chain slots; the failure mode is a missing or truncated `crash.info` or a hang, not a test failure. (2) M5 and the Windows hooks: the owner lock, `FATAL_REPORTED` and `RecoveredIph` interplay with the new calls; Windows-only and exercised on the real host. (3) M2: a formatter that uses more stack than `StackBuf` will turn a small-alternate-stack crash into a double fault. (4) M7: the new atomic load and the fork hook. Each is guarded by M0's goldens and by a recording-sink sequence test that is *new* and pins today's behaviour before the code moves.

---

## 7. Open decisions for the owner

Mobile SDK behaviour is not a deciding factor here: these are structure and naming decisions, none changes what an application observes.

**1. Where the evidence format lives.**
Options: (A) a new std-only crate `bugsee-evidence`; (B) a module in `bugsee-native-api`; (C) a feature of `bugsee-core`.
Recommendation: **A.** B would give the "dependency-free contract crate" `libc` and Windows FFI and mix two contracts; C makes the monitor binary and the WER `cdylib` link the archive and JSON stack. The cost of A is one more published crate to version; the crate is small and has no `bugsee-*` dependencies.

**2. Whether the lock primitive moves with it.**
Options: (A) extract `claim.rs`'s primitive into `bugsee-evidence` (and add the new `bootclock` there) and re-export from core; (B) a second crate `bugsee-lock`; (C) leave it in core and duplicate it in the monitor.
Recommendation: **A.** One crate for "everything a separate writer needs"; C violates the premise of this issue; B is cleaner on paper but splits two things that always ship together.

**3. Ordering of the local unwind and the send (rule 6 of 3.3).**
Options: (A) the out-of-process doc's order: header already on disk, then the bounded send and ack, then the local unwind, then the flush; (B) the local unwind first, then the send.
Recommendation: **A.** The local unwind is not async-signal-safe (it takes the allocator lock) and is the step most likely to fault or hang on a corrupted stack, which is the case the monitor exists for; under B such a fault or a watchdog kill would also cost the dump, under A it costs only the local frames. The price is that the local frames are written in whatever budget the ack leaves (the doc's reserve of at least 1 s), and that the "fallback must not clobber" append-only rule of 5.3 stays in force. B is simpler and makes the fallback a no-op, and wins only if the unwind proves reliable enough on the signal stack, which OOP-6 can measure. The sink contract supports either order (it is one function, `SinkSet::fatal`), so the choice does not change the base PRs.

**4. Names.**
Options for the sink: `EvidenceSink` (this document) or `CrashSink` (the out-of-process doc, 5.1 and D12); for the event: `CrashEvent` or `FaultEvent`; for the crate: `bugsee-evidence` or `bugsee-crash-format`.
Recommendation: `EvidenceSink`, `CrashEvent`, `bugsee-evidence`. The sink does not only handle crashes (it also retracts), and the crate holds more than a format. Rename the out-of-process doc's `CrashSink` to match when it is next edited.

**5. Whether the base lands as one chain or in two stages.**
Options: (A) M0 to M9 as eleven PRs before OOP-1; (B) stage 1 = M0, M1, M8, M9 (the recovery side) and start OOP-1, stage 2 = M2 to M7 (the handler side) in parallel with OOP-1 and before OOP-2.
Recommendation: **B.** OOP-1 touches only recovery, so it need not wait for the handler refactors; the handler refactors are the risky ones and need Windows host time. OOP-2 is the first PR that needs both stages.

The following are **not** open for the owner: the dump-level names and default and the exit-class names (owner decisions #17-D6, #17-D14), and technical details marked [P] above that the steps which need them settle (the 10 s and 30 s stall caps, the `crash.done` fields, the bundle refinement).

---

## 8. Differences from the out-of-process document

Where this document changes or settles something that `out-of-process-monitor.md` says, in one place:

| Topic | Out-of-process doc | This document |
|---|---|---|
| Phase order on the fatal branch | Send, ack, then the in-process marker as fallback; "fallback may only append" | Same order, expressed as `SinkSet::fatal`; the append-only rule stays (decision 3 lists the alternative) |
| Sink slot name | `CrashSink` in `bugsee-native-api` (5.1, D12) | `EvidenceSink` plus `CrashObserver`, composed by the facade (3.3) |
| Recovery data model | `PendingSession` gains `exit_info` and `dump_dir`; paths resolved in `find_pending` (5.4) | `PendingSession` unchanged; a resolver derives them from `parts_dir` and `dead_status`/`discard` read the resolved evidence (3.5) |
| `crash.exit` | `exit_code` may hold a wait status; `oom=1`; class `AppExit::OomKilled` (5.4, draft) | `exit_code` is never a wait status (decoded into `signal`); optional `class=`; D14 names (3.4) |
| `crash.done` | Names the claimant and may list files | `claimant=` and `level=` |
| Dump attach | A recovery option, default off (D6 row) | Bundled only for `Stacks` (owner decision #17-D6); the "recorded and still allowed" refinement is this document's proposal (3.4) |
| `monitor_version=` | A `crash.info` key written by the monitor (5.4) | An optional key of both `crash.info` and `crash.exit` |
| Discard modes | "Release, not delete" at every discard site (5.4) | Three modes: `Delete`, post-decision `Release` (the same semantics as 5.4) and a new pre-build `Defer` that skips health settling (3.5) |
| Progress stamp | A per-session stamp, unnamed in the file list | A named file `monitor.progress` (3.4) |
| Startup reservation | Consulted only when `monitor.lock` probes `Vanished` (5.4) | Also when it probes `Free` and `monitor.done` is absent (3.4, rule 1) |
| Stall clock | From recovery's first observation, while the counter does not change (5.4) | From the later of the first observation and the last counter change; plus an absolute 30 s ceiling from the first observation, which is also the only cap of a `Held` or fresh empty `dump.claim` not held by the monitor (3.4, rule 5) |
| Wait on writers | Triggered by `monitor.lock` | Also by a `Held` or fresh empty `dump.claim`, with the caps of rule 5 (3.5) |
| Stall cap | "A few seconds past the dump deadline" | 10 s without progress, 30 s absolute (3.4, rule 5) |
| Where lock and format code live | `bugsee-core` and `bugsee-native` | `bugsee-evidence` (3.4, 3.6) |

---

## 9. Interactions with parallel work

- **#88 (fork revive, `crates/bugsee/src/api.rs`), landed as #119.** Launch (`api.rs:238`) and the fork-child revive (`:859`) both call `install_native` (`:65-71`), which builds `BackendConfig::new(path).with_crash_signals(..)` and calls `install_with`. That function is where OOP-2's facade composition (3.3) builds the sink set, so M7 and OOP-2 change one place. No conditional remains.
- **#89 (`signal_name`, `recovery.rs`), landed as #120.** `signal_name` (`recovery.rs:961`) and `signal_name_for` move to `bugsee-evidence::signal` in M1 as they are on `main`; M1 adds only the cross-check test against `exception_to_signal` (over mapped codes, against `signal_name_for(n, false)`, as in the 3.4 `signal` row). The M0 goldens are taken from `main` after #120, so they contain `SIGTRAP` and the per-OS names.
- **Docs.** The only edits outside this file are a pointer line in `DESIGN.md` and, in `docs/design/out-of-process-monitor.md`, a pointer in the header, a note at section 11 and the renamed exit class.
