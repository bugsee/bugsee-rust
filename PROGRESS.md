# Bugsee Rust SDK — Progress

_Snapshot: 2026-08-07 · `main` @ `0164a30` · 149 tests on macOS / 121 on Windows, 0 failed · clippy `-D warnings` + fmt clean **on Linux, macOS and Windows** · MSRV 1.88 (`Cargo.lock` committed, CI `--locked`). The Windows figure is lower only because the Apple-gated tests do not compile there; it was measured on a real Windows 11 x64 host, not in CI._

> **Ingestion is verified end to end against a live deployment.** A real crash
> from a real binary routes, symbolicates against uploaded symbols, and groups
> across runs on a live Bugsee deployment. Getting there surfaced six defects across
> several repos — see [Verified against a live deployment](#recent-work--verified-against-a-live-deployment-and-the-six-defects-it-found).

A standalone, cross-platform crash + native-fatal + panic + handled-error reporter,
built in **Bugsee mobile-SDK style**, producing **backend-compatible report bundles**
that ingest into the existing Bugsee backend and viewer unchanged. Design + decision log live
in [`DESIGN.md`](./DESIGN.md); the wire contract is the shared Bugsee report-bundle specification.

## Crates (10)

| Crate | Role |
|---|---|
| `bugsee-evidence` | Std-only (`libc` on Unix) on-disk crash evidence contract: file names, `crash_info` and `crash_modules` readers, signal vocabulary. |
| `bugsee-core` | Pure-`std` capture/persistence/export engine; recovery; queue; signatures. One contained `unsafe` (`kill(pid,0)` liveness probe, unix). |
| `bugsee-panic` | Chained global panic observer + `catch_unwind` boundary guards. |
| `bugsee-native-api` | Dependency-free contract for native fatal-crash backends (`CrashBackend`, `BackendGuard`, `BackendConfig`). Backend crates — in-process, and planned PLCrashReporter (Apple mobile) and Crashpad (Android) — depend on this, not on the SDK or each other. |
| `bugsee-native` | Native fatal-crash handler (POSIX signal on Linux/Android/macOS, own exception filter + CRT hooks on Windows) → allocation-free marker + frame capture + code-id-bearing module map (Mach-O `LC_UUID`, GNU build-id, PE CodeView) for next-launch recovery. |
| `bugsee-monitor` | Out-of-process crash monitor (under construction): the dump engine contract with its per-dump size cap, the platform support probe, and spawn and reap of the monitor process (separate executable, or the host re-executed when it opts in) with role detection and a handshake deadline, the session endpoint (authenticated, bounded, versioned context channel; noise- and byte-flip-tested decoder, a libFuzzer target is still open), the sender sink that hands a fatal fault to the monitor through `BackendConfig::with_sink`, a bounded respawn budget, and the monitor's side of the handshake with next-launch recovery (the `monitor.bgslock` taken at start, a progress counter advanced only by the work being done, the dump published under the dump claim, and `monitor_done.bgsmeta` as its last write, with a check that the session directory still exists before every artifact is written). Opt-in `out-of-process` feature of `bugsee`; Android and iOS compile it as an unsupported stub. |
| `bugsee` | Public facade + default `ureq` HTTP transport + APM. |
| `bugsee-reqwest` | `reqwest` network-capture middleware (sanitized). |
| `bugsee-tracing` | `tracing` `Layer`. |
| `bugsee-log` | `log` adapter. |
| `bugsee-ffi` | Panic-safe C ABI (staticlib/cdylib) for iOS/Android/host embedding. |

## Implementation progress

| Phase | Status | Notes |
|---|---|---|
| 0 — Harness | ✅ | Workspace, mock 3-step API server, bundle validator, subprocess crash runner, CI **matrix across ubuntu/macOS/windows** (build/test/clippy per platform, fmt once) + pinned-MSRV job. |
| 1 — Ingestible bundle (core) | ✅ | Sliding-window capture (time/byte/event caps), length-prefixed part streams, envelope/manifest, Zstd method-93 ZIP, signatures. |
| 2 — Handled errors + caught panics | ✅ | `catch_unwind` guards, panic snapshot, error/cause chains. Follow-ups: `tracing` Layer + `log` adapter done. Subsystem quarantine still open. |
| 3 — Fatal + next-launch + correlation | ✅ (core) | Native handler, session generations + liveness markers, next-launch recovery, panic↔SIGABRT correlation, client-side native dedup signature from frame offsets. **New:** Windows native capture — SEH/VEH handler, PE CodeView module map, marker + frame capture — so all three desktop platforms report fatal crashes. In-flight events are now flushed at crash (bounded 50 ms, signal-safe wake of the capture worker; #13). Open: full out-of-process minidump. |
| 4 — Integrations & APM | ✅ (core) | APM transactions/spans, sysinfo telemetry, reqwest network capture. **New:** the environment is actually populated — OS version, kernel, memory, disk, locale, and app identity (`package_id`/`version`/`build`) via `LaunchOptions::app_version`. Open: sessions / release-health. |
| 5 — Hardening | ✅ (core) | Durable retry queue (backoff, retry cap, blacklist), `before_send`/`before_breadcrumb`, event sampling. **New:** `on_report_dropped` — delivery failure is observable at last; `flush()` alone never could distinguish delivered from discarded. **New:** general PII scrubber (`bugsee_core::scrub`, on by default, `disable_scrubbing()`) and token-bucket rate limiting (`bugsee_core::ratelimit`, on by default, `disable_rate_limiting()`, `DropReason::RateLimited`). |
| 6 — Mobile/FFI | ✅ (core) | `bugsee-ffi` C ABI (`include/bugsee.h`). Open: actual iOS/Android target builds + Swift/Kotlin wrappers. |

## Environment parity with the iOS and Android SDKs

`environment` now carries every key the backend stores (its environment schema
drops undeclared keys) that a Rust process can read. The platform probes run only with
the `telemetry` feature (on by default); without it the environment has the portable
baseline alone: `os_type`, `cpu_count`, `package_id` from the executable name, the
host's `LaunchOptions` identity and `sdk.options`. What fills where with it:

| key | macOS | iOS family¹ | Windows | Linux | Android |
|---|:-:|:-:|:-:|:-:|:-:|
| `platform.version` / `release_name` / `build` | ✓ | ✓ | ✓ | ✓ (os-release) | ✓ (API level / `RELEASE` / `Build.DISPLAY`) |
| `platform.locale` / `locale_extended_info` | ✓ | ✓ | ✓ | ✓ (`LANG`, `LANGUAGE`, `LC_*`) | locale only (`persist.sys.locale`) |
| `platform.supported_abis` | – | – | – | – | ✓ |
| `platform.jailbreak` (probe) | `false` | ✓ (iOS SDK's paths) | `false` | `false` | ✓ (`su`, Magisk, test-keys) |
| `hardware.chipset` | ✓ | – | ✓ | ✓ (`/proc/cpuinfo`) | ✓ (API 31+) |
| `hardware.boot_time` / `device_id` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `hardware.battery` / `charging` | ✓ (IOKit) | – | ✓ | ✓ (sysfs) | when sysfs is readable |
| `hardware.low_power_mode` | ✓² | ✓ | ✓ (battery saver) | – | – |
| `hardware.screen` / `screens` | ✓³ | – | ✓⁴ | pixels only, native mode (DRM) | – |
| `app.uptime_s` / `debugger_attached` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `app` identity from the platform | bundle | bundle | version resource | – | package name |
| `app.extension` / `DTXcode` / `DTSDKName` | ✓ | ✓ | – | – | – |
| `app.debug` | host (`LaunchOptions::app_debug`) | | | | |
| `sdk.options` | effective launch configuration, everywhere | | | | |

¹ iOS, iPadOS, tvOS, visionOS, watchOS. `UIDevice`/`UIScreen` are main-thread-only, so
battery and display metrics are left to the host's Swift layer, as are Android's
(Java-only services). ² Only when the host has Foundation loaded. ³ Only in an AppKit
app (AppKit loaded and the executable inside an `.app` bundle): querying displays connects
a process to the window server, which the SDK never does for a command-line tool or
daemon, even one that links AppKit. ⁴ Logical size and scale only when the thread is per-monitor
DPI-aware or DPI-unaware; a system-aware one gets pixels only.

Free memory, free disk (of the data directory's volume only), battery, low power mode,
displays and the debugger flag are re-sampled for every report, as both mobile SDKs build
a fresh environment per report; on Windows the UTC offset too. The locale and, off
Windows, the UTC offset keep their launch values: they come from the environment
(`LANG`, `LC_*`, `TZ`), and reading `TZ` from the worker would race a host `setenv`. In a
forked child only free memory, disk and the debugger flag are refreshed: CoreFoundation
aborts after `fork`. A crash or abnormal exit recovered at the next launch carries none
of those instantaneous readings (they would describe the new process), the identity of
the release that died when its session recorded it, and no `device_id` when recovered
from another data directory. `sdk.options.storage_mode` (`Disk`/`Memory`) says where the
launch ended up keeping its state.
`hardware.device_id` is a random UUID kept in the data directory (`installation_id`),
never derived from a hardware or OS identifier.

## Behaviour change: PII scrubbing and rate limiting are ON by default (issue #11)

There is no CHANGELOG file in this repo, so this is the migration note. Upgrading
changes what leaves the process:

- **Scrubbing (default on).** Every report is scrubbed at assembly, after
  `before_send`: capture channels, `crash.json`, summary/description/labels/
  attributes, `request.json` (environment) and the session-registration
  environment. Emails, known token shapes, PEM private keys, URL passwords,
  `password=`-style values, card numbers and home-directory user names become
  markers (`[email]`, `[token]`, `[redacted]`, `[card]`, `[user]`). The reporter's
  `email` identity and the dedup `signatures` are never touched; attachments and
  minidumps are opaque and not scrubbed. Tune with `LaunchOptions::scrub(...)`
  (`allow`/`deny`/`sensitive_keys`), disable with `disable_scrubbing()`.
- **Rate limiting (default on).** Non-fatal errors: per signature burst 5, +1/10 s;
  global burst 60, +1/s. Crashes bypass those and use a crash floor (burst 20,
  +1/6 s, never below 1); manual bug reports are exempt. Drops surface as
  `DropReason::RateLimited` and as the `bugsee.reports_suppressed` attribute on
  the next admitted non-crash report; `Recorder::suppressed_reports()` gives the
  running total. Tune with `LaunchOptions::rate_limit(...)`, disable with
  `disable_rate_limiting()`.
- Apps that relied on raw values appearing in reports (an email in a log line, a
  token-looking attribute) must opt out or add `allow` entries.
- `bugsee-ffi` does not expose these options yet (follow-up); it gets the defaults.

## Recent work — the symbol pipeline, end to end (`f224188`, `3e2f9bf`, `51f4dc7`)

Closing the last gap between "a Rust crash arrives" and "a Rust crash is
readable". Landed as three steps across several repos, each validated by a
cross-repo harness that builds a real binary and feeds its real crash documents
to the real backend code.

- **Native crashes are symbolicatable (was a hard blocker).** The backend symbol
  store is keyed on a module's **code id** — Mach-O `LC_UUID` / GNU build-id, the
  same identity `symbolic` extracts from an uploaded symbol file — but the SDK
  reported only base/size/name, so **no upload could ever match, whatever the user
  did**. `bugsee-native` now captures the code id inside the walks it already
  performed (`LC_UUID` from the Mach-O load commands; the GNU build-id from
  `PT_NOTE` during the `dl_iterate_phdr` pass, with bounds-checked note
  iteration), and recovery emits `modules[]`
  (`base_addr`/`end_addr`/`code_id`/`filename`) + `frames[]`
  (`addr`/`module`/`reladdr`) in the backend's existing shape. Both older
  module-map formats still parse, so a marker written by a previous build still
  recovers after an upgrade.
- **Uncaught panics are reported.** The global hook only *captured*; reporting
  happened at a `catch_unwind` boundary — so an uncaught **unwinding** panic (the
  Rust default) unwound out of `main`, dropped the guard, shut the SDK down
  "cleanly", removed the liveness marker, and **was never reported**.
  `Recorder::drop` now keeps the marker when it observes `thread::panicking()`
  (the process is dying *from* this panic) so next-launch recovery reports it via
  `build_fatal_panic`. A panic on a **non-main** thread is reported inline from
  the hook instead — it kills only that thread, so there is no process death for
  recovery to observe, and no crash-time isolation concern either. It is recorded
  as a **non-fatal error** (counting it as a crash would corrupt crash-free-session
  rates), annotated with the thread name. Inline reporting is gated on a
  thread-local guard depth so a panic one of our boundaries will catch is never
  reported twice. Opt-in `report_panics_from_hook` extends inline reporting to
  main-thread panics for short-lived processes that may never restart.
- **Frame attribution fix.** The reported crash site was a panic-runtime frame,
  not user code — every panic unwinds through the same shims, so distinct bugs
  collapsed into one group. Two causes: the `__rustc[<hash>]::` shim namespace
  matched nothing, and `starts_with("bugsee")` hid the **user's** frames whenever
  their crate name began with `bugsee`. Both near-duplicate predicates replaced by
  one `is_internal_frame` in `bugsee-core` matching on the full first path segment.

  ```text
  before: panic at <alloc::boxed::Box<F,A> as ...>::call (boxed.rs:2220)
  after:  panic at bugsee_e2e_app::main (src/main.rs:25)
  ```
- **Self-describing crash documents — the `source_*` triple.** Every `crash.json`
  now carries `source_sdk` (`"rust"`), `source_platform` and `source_arch`.
  Routing previously depended solely on `request.json`'s `environment.sdk.type`,
  but the two documents **do not travel together**: on the backend's
  resymbolication path `crash.json` is fetched from storage while `environment` comes
  from a separate lookup, so a missing environment left the
  crash unroutable and it fell through to the platform-guessing branches.
  `environment.sdk.type` remains the fallback. All three values come from one
  source of truth shared with the `environment` builder, so a document cannot
  contradict its own environment. `source_arch` deliberately reports the
  **symbol-pipeline** spelling (`aarch64` → `arm64`): the backend's
  arch normalization only strips ISA suffixes, it does not translate between
  vocabularies, so the Rust spelling would never match its own symbols.
- **Supporting work in the other repos:** the backend gained Windows **PDB** support
  (MSF magic sniffing, `symbolic`-based debug-id
  identification) and Rust native frame symbolication against the symbol store;
  `bugsee-cli` gained PDB discovery + upload; the shared wire specification
  documents the triple, including the load-bearing arch-normalization rule.
- **Cross-repo integration harness** (`tests/integration/rust_worker_e2e.py`):
  generates a Cargo project, builds it **twice** (`panic = "abort"` and
  `"unwind"`) with `debug = 1` + `-Wl,--build-id`, crashes it three ways, recovers,
  and feeds the real `crash.json` to the real backend Rust crash processor. Load-bearing
  assertion: the runtime `code_id` matches the one read back off the built binary,
  proving three-way identity agreement (SDK runtime ↔ CLI upload ↔ backend
  normalization).

## Recent work — backend ingestion wired end-to-end (merged)

Cross-repo change landing the Rust ingestion contract (DESIGN §15, now closed).
**All six changes are merged** — the ingestion
path is live, not just code-complete. Routing keys off **`crash.json`'s
`source_sdk`**, with `environment.sdk.type == "rust"` as the fallback for
documents that predate the field — required because Rust reports an OS-typed
`platform.type`, so a `macos` report would otherwise land in the backend's
Apple/Mach-O branch.

- **`rust` (this repo):** `Environment.sdk` now carries `type: "rust"`
  (`model/environment.rs::SDK_TYPE`) — it previously had **no** `type` field at
  all, so the backend had nothing to route on.
- **Backend processing:** a new Rust crash processor handling the managed variant (panic /
  handled error, `cause` chain) and the thin native variant (`signal{…}`,
  minidump when present), routed from the bundle-ingest dispatch; the platform
  handling documents that the bare OS names must not be folded into `web`; per-OS
  SDK-version entries were added (their absence logged an *error* on every
  Rust bundle). **24 tests** cover it, including 7 that
  exercise the real ingest dispatch (mutation-checked: breaking the
  discriminator fails 5 of them).
- **Backend application model:** `rust` umbrella application type (per-session OS rides
  `platform.type`, modelled on `javascript`), a flat minimum-SDK-version
  floor, the matching version check, the MCP application-list enum, and
  `rust` added to the **symbol-storage routing** (per-app symbol store and its
  jobs, and the reprocess switch) so Rust minidumps can actually be symbolicated.
- **Signature contract settled:** client signatures unprefixed, server appends
  `"s."`-prefixed; grouping matches on any element of the flat array. Found + fixed a real
  integration defect while testing: the shared managed signature builder takes
  its location from the *deepest* `cause`, but Rust cause links carry no
  backtrace, so every handled error with a source chain produced no server
  signature and an "Unknown location" summary.

## Recent work — 4th adversarial pass (Opus-verified), fully resolved (`68823c8`, `82a1fed`)

A fourth review: **Fable** finders across 8 risk dimensions → **Opus** skeptics
adversarially verifying each finding (2 lenses, default-to-refute). 34 unique
findings → 25 confirmed, 5 contested, 4 refuted. **Outcome: all 25 confirmed +
all 5 contested + the deferred F1 are fixed and pushed (CI green); the 4 refuted
are non-bugs, left alone.** Fixes shipped in two commits — the confirmed 5 high +
9 medium (`68823c8`), then the 5 contested + F1 (`82a1fed`) — all validated
(fmt · clippy `-D warnings` · 104 tests · MSRV `--locked`; the Linux-only native
paths, cfg'd out on the macOS dev host, are exercised by the ubuntu CI runner and
were pre-verified by inspection against `crash-handler` 0.6.3 + `libc`).

- **Durable queue (high):** a forced `flush()` no longer burns the durable
  60-retry cap while offline — forced attempts are decoupled from the counter, so
  a still-deliverable crash bundle can't be deleted in ~1.3 s. Retry now **resumes
  at the presigned PUT** via a persisted `.endpoint` sidecar instead of re-POSTing
  `create_issue` (no duplicate issues / no duplicate-verdict drop of an un-uploaded bundle).
- **PII (high):** failed-request network entries scrub the URL out of reqwest's
  error `Display` (was leaking full credential-bearing URLs); header redaction is
  unified onto the normalized param matcher (`signature`/`csrf`/`api_key` no
  longer leak).
- **Native (high/med):** the guaranteed crash marker is written **before** the
  non-async-signal-safe Linux unwinder (a re-fault loses only frames, not the
  report); the module map now records module **size** so recovery rejects
  out-of-module PCs (ASLR-stable native signatures); Linux fault address read
  through the real `siginfo_t` layout (was always `0x0`); arm64e return addresses
  PAC-stripped (`xpaci`).
- **Signatures (high):** `normalize_frame` strips the rustc `::h<16hex>` hash
  inside the real `"{sym} (file:line)"` frame → build-stable dedup/blacklist
  (previously the hash survived, changing the signature every recompile).
- **Robustness (med):** `process_report` reclaims its hard-linked report dir on
  every error path (no leak on disk-full); relaunch with `native_crash_capture=
  false` uninstalls the previously-installed handler; the HTTP transport uses one
  `ureq::Agent` with connect/read/write timeouts (a stalled connection no longer
  wedges the uploader thread); rotation/eviction/telemetry run on a wall-clock
  deadline (steady capture traffic can't starve the sliding window); manifest
  `files[]` `type` uses the shared `events`/`traces` base (the user/system split
  stays in the filename).
- **Refuted (not bugs):** FFI second-panic (already guarded), app_token in error
  strings (unreachable), recovered-env attribution (env is correct), cross-thread
  panic-snapshot overwrite (not a real race).

Two tests were passing *because of* bugs and were corrected: the FFI lifecycle
flush (the old offline flush "succeeded" by deleting the queued report) and the
`events.user`/`traces.user` manifest-type assertions.

**Follow-up — the 5 contested findings + F1 (all adjudicated real, now fixed):**
- **F5** — cap the `capture_error` `source()` walk at 32 links: a cyclic chain no
  longer hangs the caller and a pathologically deep chain no longer overflows the
  recursive `crash.json` serialization.
- **F18** — bound the report backlog (separate in-flight counter, drop-newest
  NON-crash reports over the cap, never crashes), restoring the module's stated
  RSS invariant under a report storm (`report_at` bypassed the capture counter).
- **F23** — the form/fragment redactor also splits pairs on `;` (some stacks use
  it as a separator), so `mode=full;session_token=…` redacts the token.
- **F24** — add `passphrase` and `pwd` to the sensitive stem list.
- **F28** — an empty liveness marker (pid write failed on a full disk / died in
  the O_EXCL-create→pid-write window) is recovered once it is older than a 30 s
  grace window, instead of being skipped and its generation leaked forever.
- **F1** — the FFI `bugsee_flush` returns a distinct `Timeout` (`BUGSEE_TIMEOUT`
  in `bugsee.h`) when the SDK is launched but the queue didn't drain, vs
  `NotLaunched` only when it was never launched (added `Bugsee::is_launched()`).

## Recent work — three adversarial-review passes + native dedup (`524198f`)

Multi-agent reviews across concurrency, recovery/durability, wire/PII, native/FFI,
and build/MSRV. Fixed (all validated):

- **Concurrency:** drop the old `Recorder` outside the global lock (`launch_with`/`stop`);
  `Recorder::drop` ends the session only on a genuine clean join (detached ⇒ keep marker);
  `transport::deliver` no longer holds the session lock across the network call.
- **Recovery/durability:** pid-liveness + empty-marker skip (don't destroy a live shared-dir
  peer / emit a phantom crash); per-pending `catch_unwind` + attempt-cap; `gc_orphans` for
  marker-less parts and orphaned queue sidecars; `build_native` always emits `signal`;
  aborting-panic `domain` is `null`; blacklist writes append-only.
- **PII/wire:** `is_sensitive_param` normalized-substring (was exact-match — leaked
  `accessToken`/`authorization`/`session`/`cookie`/…); recursive JSON body key-redaction +
  drop unknown content types; URL-fragment credential redaction; `error_entry` body/reason pairing.
- **Native safety:** Apple `on_crash` decodes `EXC_SOFT_SIGNAL`/`EXC_BAD_ACCESS`;
  `mach_to_signal` unknown → UNKNOWN; `StackBuf::dec` `i64::MIN`-safe; `report_caught`
  blocking-lock snapshot cleanup; `0x00`-delimited signature hashing.
- **Native crash dedup signature (new capability):** crash handler captures the crashing
  thread's frame PCs async-signal-safely (Apple: `ucontext` pc/fp + fault-safe
  `mach_vm_read_overwrite` FP-walk; Linux/Android: `backtrace::trace_unsynchronized`);
  module map written at install and rewritten by the handler from a live table (`crash_modules.bgsfile`; #109); recovery computes
  `native_signature` from ASLR-invariant `pc − base` offsets → local blacklist can now
  suppress a native crash-on-launch loop. Proven by a real macOS SIGSEGV subprocess test.
- **Build:** MSRV → 1.86 (icu/idna floor), `Cargo.lock` committed, CI msrv `--locked`.

## Recent work — verified against a live deployment, and the six defects it found

The first end-to-end run against a live Bugsee deployment (build → upload symbols →
crash → recover → deliver → read the issue back). It passed, but only after six
defects came out — every one of them invisible to the existing tests, because
each sat in a seam between two repos.

**What the run proves.** Issue `6a747da3…`: routed as a Rust native crash
(SIGSEGV), frames resolved, and both runs grouped onto one issue
(`events_count: 2`). The resolution is not circumstantial — the SDK emits
addresses only (`{addr, module, reladdr}`, no name/file/line key exists in the
payload), yet the summary reads `core::ptr::write_volatile (mod.rs:2171)`, so
the symbol and line can only have come from server-side symbolication against
the dSYM we uploaded. The canonicalization chain held on real artifacts:
`bugsee-cli` declared `ab98e80b-042c-…` (lower-dashed), the backend stores dSYM
ids upper-dashed, the SDK reports dashless — three spellings reconciled on a
byte-exact index.

The defects, in the order they blocked things:

1. **Every Rust report was silently discarded** (backend, merged). The issue
   service summed the `platform.jailbreak` flag; an absent value turned the
   running total into `NaN`, which fails document validation and
   throws the report away. iOS/Android never tripped it because they always send
   the key. **Not Rust-specific** — the browser SDK omits it too. Fixed on both
   sides: the backend tolerates absence, and the SDK now emits
   `platform.jailbreak: false` (`984c14e`).
2. **The SDK could not see the rejection** (`66f0135`). The API answers
   application errors with `ok:false` and **HTTP 200**, but the transport only
   inspected the envelope for 4xx/5xx. The error degraded to "no endpoint in
   response", the report was dropped, and the server's explanation was thrown
   away. The known duplicate and too-many-similar verdicts were reachable only on a 4xx too — so
   the latter skipped the signature blacklist entirely.
3. **Nothing could observe a dropped report** (`1b2a456`). `flush()` returns
   "the queue is empty", and the queue drains on success *and* on permanent
   failure alike — so it returned `true` while the server accepted nothing.
   `LaunchOptions::on_report_dropped` now reports `DropReason`, and the e2e
   harness fails on a drop instead of reporting a clean run.
4. **A fully symbolicated stack rendered empty** (backend and viewer fixes). The SDK sends the crashing thread as a bare top-level
   `frames[]` — a symbolication input, not a display shape — and no consumer
   reads that. The backend now reconstructs `threads: [{crashed: true, …}]`.
5. **Frame data was an opaque string** (backend fix). Structured parsing was
   skipped for *demangled* symbols, which is every Rust frame. Real document:
   1 of 6 frames had structured data, now 5 of 6.
6. **The user's own code was missing from the stack** (backend fix).
   The symbol lookup returns the whole inline chain and the symbolicator kept
   only the first result — the innermost inlined callee — so
   `bugsee_deploy_e2e::main (main.rs:25)`, inlined at the crash address, appeared
   nowhere. **73%** of addresses in a Rust binary carry a chain (0.05% in a real
   iOS dSYM). The shared contract now returns chains; Rust expands them, Apple
   deliberately does not (see below).

**The environment was also near-empty** and is now populated: OS version, kernel,
memory, disk and locale (`f69a041`, `89e28fe`), plus app identity via
`package_id`/`version`/`build` and `LaunchOptions::app_version` (`205aa72`). Three
fields the SDK sent were being dropped on ingest — `app.name`/`app.path` were
Rust-only inventions (the other SDKs use `package_id`), while `hardware.arch` was
right and the schema was missing it.

## Recent work — Windows native capture, and the CI that made it verifiable

Windows was nominally supported and, for fatal crashes, entirely a stub: the
handler installed, the process died, and nothing was recorded. Panics and
handled errors worked (pure Rust), but an access violation produced no report.
Meanwhile the *backend* half had been finished months earlier — `bugsee-cli`
discovers and uploads PDBs, the backend has PDB handling with debug-id
keying, and the canonicalization handles the GUID+age form. A whole symbol
pipeline sat idle waiting for crashes the client could not capture.

**The CI matrix went in first, deliberately** (`ubuntu` / `macOS` / `windows`,
`fail-fast: false`). The platform-specific code IS the product here, and a
single runner compiled and ran barely half of it. It paid for itself before the
implementation started, catching three things invisible from Linux: a
`crash-context` transitive MSRV bump that had already broken the pinned-MSRV job
unnoticed, five dead-code errors, and a `normalize_locale` that was unreachable
on Windows. During the implementation it caught two more — a duplicate
`on_crash` from a catch-all `cfg` that still matched Windows, and an
`append_frames` with no caller. Every one would have merged green before.

Three pieces, each verified where it could be:

- **PE module map.** The parsing is split from the Win32 enumeration and kept
  pure (`cfg(any(windows, test))`) so the risky half runs in the suite on every
  host. A CodeView GUID is stored **mixed-endian** — first three fields
  byte-swapped, last eight verbatim — and the age is appended as lowercase hex
  but **omitted when zero**. Get either wrong and you get a plausible id that
  matches no symbol file ever, invisible without an end-to-end upload. Verified
  against the SHARED canonicalization vectors (a fixture shared with the backend), so the SDK emits the canonical form by
  construction rather than by coincidence.
- **Marker writing.** `CreateFileW`/`WriteFile`, producing the same document the
  unix path writes byte for byte, so recovery needs no platform knowledge. The
  prepared path had to change type — `PathChar` is `u8` on unix and `u16` on
  Windows — because the old lossy `to_string_lossy` + ANSI route would resolve
  to the wrong path under a profile like `C:\Users\Ünal`, losing the marker on
  exactly the machines least able to report it.
- **Frame capture.** Frame 0 comes from `ExceptionAddress`, not from the stack
  walk: the walk begins inside the handler, and using it alone would report our
  own code as the crash site — the misattribution that once collapsed every Rust
  panic into one group.

**A new test closes the gap both suites left.** `crash_subprocess.rs` proved a
real crash writes a marker; `recovery_e2e.rs` proved recovery reads one — but
from markers it wrote itself. A platform whose handler emitted a marker recovery
could not use, or whose module map came out empty, passed both.
`bugsee/tests/native_recovery_e2e.rs` drives the whole client path in-process
(install → real fault → relaunch → recover → deliver) and asserts the delivered
`crash.json` is *usable*: modules carrying `code_id`, frames resolved to
modules, a client dedup signature. No network or credentials, so it runs in the
ordinary matrix — and it passes on Windows.

**The PDB hop is now proven on real hardware** (Windows 11 x64, 2026-08-07).
The whole workspace — 121 tests — passes natively there, including the two that
had only ever run in CI: a real SEH access violation producing a marker, and our
PE CodeView parse agreeing with `symbolic` on a real PE. Then the full
`deployment_e2e.py` round trip against a live deployment: build with a PDB → upload →
crash → recover → deliver, twice.

Both events grouped onto **one** issue, and the frames **resolved** —
`core::ptr::write_volatile()` at `library/core/src/ptr/mod.rs:2194`, function
and line, from a report that carries nothing but addresses. The identity match
is exact rather than inferred: `bugsee-cli` keyed the upload on
`77d8e168-d091-40ed-aad3-1206b1809c77-1`, the crash reported
`77d8e168d09140edaad31206b1809c771`, and those are the same string once
canonicalized. That is the mixed-endian CodeView GUID+age formatting confirmed
against the authority both the CLI and the backend use.

**What the run cost to get there** — the harness had never executed on Windows,
and carried three defects that each stopped it dead (fixed in `0164a30`): a
missing `.exe` suffix; a crash check applying the POSIX death-by-signal rule,
which is *inverted* on Windows, where an access violation arrives as a large
positive NTSTATUS (`0xC0000005`) rather than a negative returncode; and a native
path interpolated into `path = "..."`, a TOML **basic** string, so `E:\bugsee\rust`
parsed as `E:<backspace>ugsee<CR>ust` — cleanly, pointing the dependency at a
directory that does not exist and reporting a path that looks correct.

**One finding is the backend's, not ours.** The issue came back
`symbolication_status = "missing_sym"` with an empty key despite our module
resolving, because a Windows module map necessarily includes ~25 Microsoft
system DLLs whose symbols nobody can upload. So the issue is unaddressable by
key via the MCP tools, permanently rather than transiently.

**Two limitations, recorded rather than hidden.** Frames after index 0 may
include a few handler frames — `RtlCaptureStackBackTrace` starts where it is
called and no skip count is reliable across optimisation levels; they are
deterministic so grouping is unaffected, but a displayed stack can carry them
until a CONTEXT-based `RtlVirtualUnwind` replaces the capture. And stack
overflow stays unreliable in-process: frame 0 survives because it is seeded from
the exception record, but the walk may yield nothing with the guard page
consumed. That is the out-of-process backend's problem, not something in-process
can fix.

## Open items

### Earlier — CLI ergonomics, cross-SDK adoption, canonicalization

- **CLI ergonomics** — `bugsee-cli` gained `--type rust` with per-host discovery
  (dSYM / ELF-with-build-id / PDB), preflight advice when the host project lacks
  `debug = 1` / `split-debuginfo = "packed"` / `-Wl,--build-id`, and a
  `nothing-found` diagnostic. Smoke-testing a real `cargo build --release` caught
  the case that mattered: a correctly-configured macOS build puts a **symlinked**
  `.dSYM` at the profile root, and the first implementation told the user to fix
  settings that were already correct.
- **Cross-SDK `source_*` adoption** — merged in the Android SDK; in progress
  in the iOS SDK (not yet released); the shared wire specification documents the
  **mirror rule** — each `source_*` key is a *copy* of an environment value from
  the same source of truth, never an independent probe, and a producer omits any
  key it has no counterpart for. That is why only Rust emits `source_arch`.
  JavaScript is deferred (parallel work in flight).
- **Symbol UUID canonicalization (backend)** — the backend now canonicalizes
  symbol image UUIDs when it stores or reads them, plus a migration for stored
  records, and it is live on staging. Those values are compared byte-exact; three producers wrote
  three spellings of one identity and lookups silently found nothing.
  **The Rust SDK needs no change** — `bugsee-native` already emits `LC_UUID` as
  lowercase dashless hex (`hex_lower`), which *is* the canonical form. The
  backend's ingestion-side port landed too, driven byte-for-byte from a
  shared vector table.

### Next up — actionable now

1. **`missing_sym` never clears on Windows, and the issue never gets a key.**
   Backend-side, surfaced by the round trip above. A Windows module map always
   carries ~25 Microsoft system DLLs that no one can supply symbols for, so the
   issue stays `missing_sym` and keyless even when the application's own frames
   resolve — which means `get_issue` / `get_issue_resource` cannot address it at
   all. Android NDK almost certainly has the same shape. Either
   known-unsymbolicatable system modules should not count toward the status, or
   key assignment should not wait on complete symbolication.
2. **JavaScript `source_*` adoption** — deferred, not dropped: there is parallel
   work in flight on that SDK. Findings are held for whoever owns it. Note the
   browser SDK is also the remaining producer exposed to the
   `platform.jailbreak` class of bug — the backend fix protects it now, but its
   environment platform is still just `{type, os, locale}`.
3. **Environment fields `utc_offset`, `hardware.model` and Windows `locale` are
   now populated** (#16), in `crates/bugsee/src/hostinfo.rs` — the one place in
   the host crate that calls the OS, so the `unsafe` stays out of core. No new
   dependencies: `libc` (already in the tree) on unix, hand-declared
   `kernel32`/`advapi32` calls on Windows. `utc_offset` is `localtime_r`
   `tm_gmtoff` / `GetTimeZoneInformation` (the `time` crate refuses a local
   offset in a multithreaded process). `hardware.model` is `sysctl hw.model` on
   macOS/iOS, DMI `product_name` then the device-tree `model` on Linux, and the
   SMBIOS `SystemProductName` registry value on Windows; firmware placeholders
   ("To Be Filled By O.E.M.") are reported as absent, and Android reports none.
   Windows `locale` falls back to the first preferred UI language (`GetUserPreferredUILanguages`, then `GetUserDefaultLocaleName`) when the POSIX
   variables are unset. Windows code is type-checked and clippy-clean but its
   tests have not been run on real hardware.

### Decided against

- **Expanding inline frames on the Apple path.** The chain plumbing is shared and
  in place (backend side), but Apple deliberately keeps selecting
  the first chain entry; the reasoning is recorded in the backend. **The decision is
  about value, not risk** — the risk has a known fix, below.

  *Value:* 0.05% of addresses in a real iOS dSYM carry a chain, and on the one
  real iOS crash fixture **none** of the 3 app frames does (22 of its 25 frames
  are system libraries, whose `.symcache` files we have no sample of).

  *Risk, and its fix:* the signature takes its location from one frame chosen by
  two index-sensitive steps — a fixed-size truncation of the last frames and `skipFrames` from
  per-app merging rules. Both are fixed by counting **physical** call frames:
  an inline entry consumes no skip budget and is skipped with the parent it
  belongs to (expanded entries already carry `inlined: true`), with a sibling
  option for anyone who wants the opposite. Both sites
  should go through one shared physical-frame accessor — otherwise the rule
  is an implicit invariant that nothing enforces and a future positional
  heuristic would silently break.

  *Why it is not a small change:* `mergingRules` is **client-supplied**, not a
  backend setting — the backend has none, it rides the crash document from the
  SDK (in both the iOS and Android SDKs). A new option is therefore public API in three SDKs, each needing a
  release, and inert until expansion ships. `skipFrames` is also applied
  **client-side** for Android's own signature, so skip semantics must stay
  consistent across both sides or the two signatures diverge for one crash.

  Revisit only if a real iOS case shows a hidden user frame.

### Deferred review findings — need a decision before building

1. ~~**Native `signatures` wire placement (confirm).**~~ **RESOLVED** — the backend keeps
   client signatures and *appends* its own `"s."`-prefixed ones; grouping matches on any element of
   the flat array, so both are live keys. Sending `[<client sig>]` unprefixed is correct
   (same convention as the backend's Android native-crash path). See DESIGN §15.
2. **Cross-thread panic↔crash tid match** (DESIGN §195). Correlation is time-window only;
   no thread-id check. Practically mitigated (reliable snapshot cleanup + strict window),
   but a full fix needs a kernel tid on Linux — and Apple's mach-port vs pthread-id
   namespaces make a portable version fragile.
3. **Cross-instance queue/recovery exclusivity.** Multiple processes sharing a data dir can
   double-deliver a recovered/queued report. A lock-file fix risks a *permanent block* if
   the holder dies, so it needs real design (the server already dedups).
4. ~~**`crash-handler` crate resolves a private Apple libproc symbol** (App-Store sensitivity).~~
   **RESOLVED (#15).** The symbol is `proc_get_wakemon_params`, `dlsym`'d from libproc in
   `crash-handler` 0.8 `src/mac/state.rs` (no public header; used to lift the wakeups
   resource limit before handling `EXC_RESOURCE`). It was reachable on macOS whenever
   `crash-handler`'s Mach backend was installed. Chosen option: our own handler — macOS
   already uses the SDK's POSIX signal handler plus the Apple frame-capture code, and
   `crash-handler` is a Windows-only dependency (#20), so no Mach-exception backend, fork
   or upstream change was needed. Verified: `nm -u` of a release `libbugsee_ffi.dylib`
   shows only public `libproc.h` imports (`proc_listallpids`/`proc_pidinfo`/
   `proc_pidpath`/`proc_pid_rusage`, from `sysinfo` via the `telemetry` feature, which is
   a default feature and always on in `bugsee-ffi`) and no `_dlsym` import. CI enforces
   this on the release `libbugsee_ffi.dylib` (macOS job); `tests/macos_no_private_api.rs`
   additionally scans the `bugsee-native` test binary. Privacy manifest: this crate ships
   no `PrivacyInfo.xcprivacy`. Apple's required-reason API enforcement applies to
   iOS/iPadOS/tvOS/visionOS/watchOS submissions; for macOS a manifest is optional, but an
   app that adds one should declare the categories the SDK can touch: file timestamp
   (`stat`), disk space (volume capacity keys, and `getfsstat`, whose `statfs` result
   carries free space — not named in Apple's list, so declare it conservatively), and
   system boot time (`mach_absolute_time`/uptime/`sysctl`, via `telemetry`). Based on
   reading the code and Apple's docs, not a real submission.
5. **Dependency-spec dedup** (LOW): centralize `zip`/`backtrace` in `[workspace.dependencies]`.

### Architecture to revisit — crash-handling backend

We are fully in-process: marker on disk, next-launch recovery. That matches the documented
in-process pattern (the reference implementations' in-process backends write to disk and
send on the next run), and the hard half — recovery, panic↔signal correlation, client-side
dedup — already works on two platforms.

But **in-process stack-overflow handling cannot be made reliable**. The guard page is already
consumed, so the handler runs in whatever few hundred bytes remain; our `StackBuf` is 160
bytes and heap-free, which suits it, but that is not the same as robust. Windows compounds it:
the top-level exception filter can be overwritten by other components, a second fault
re-enters the handler, and module enumeration must avoid the loader lock. The established
reporters all state that writing a minidump from inside the faulting process is unsafe, which
is why they offer an out-of-process option everywhere.

**Direction:** build-time backend selection, as the reference implementations do — in-process
(today's default, no extra binary) or out-of-process (a monitor process, the only way stack
overflow and heap corruption become genuinely reliable). It has to be a *build-time choice*
rather than a change of default, because out-of-process means shipping and launching a second
executable, and we are a library — we cannot impose that on a host's packaging.

**Do not block the Windows work on this.** Windows native capture is a total gap today (the
handler is a no-op stub), and every piece of it — marker format, the PE module map with a
debug-id `code_id`, next-launch recovery — is backend-independent. Revisit alongside the
Phase 3 out-of-process minidump, which is the same machinery. `minidumper` /
`minidumper-child` (same authors as `crash-handler`) already implement the monitor pattern in
Rust and are worth evaluating before building one.

### Remaining phase work

- Phase 2: subsystem quarantine (auto-disable a repeatedly-faulting integration).
- Phase 3: full out-of-process minidump (desktop) — see the backend note below, which is the same machinery.
- Phase 4: sessions / release-health: SDK half done, experimental and off by default (#12: eager session registration plus local session records; the backend has no session-health ingest, see DESIGN.md §10).
- Phase 6: iOS/Android target builds; Swift/Kotlin language wrappers.
- CI: ~~cross-platform matrix~~ **done**; loom/miri/fuzz jobs still open — fuzzing is
  newly justified now that `pe_debug_id` parses headers of arbitrary third-party
  DLLs, and the marker/module-map readers parse files a crash can truncate mid-write.

- Follow-ups from #27 (#48): macOS/iOS `platform.locale` now comes from
  CoreFoundation's preferred language; `hardware.manufacturer` is reported
  (Linux DMI `sys_vendor`, Windows `SystemManufacturer`, `Apple`, Android
  `ro.product.manufacturer`); Android now reports `hardware.model` from
  `ro.product.model`.
