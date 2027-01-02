# Bugsee SDK for Rust

Crash, native-fatal (signal / SEH), panic and handled-error reporting for Rust
applications, in the style of the Bugsee mobile SDKs. Reports are standard Bugsee
report bundles, so they ingest into the existing Bugsee backend and dashboard
unchanged.

> **Status: pre-release (0.1.0).** The API may still change and the crates are not
> yet published to crates.io. See [`PROGRESS.md`](./PROGRESS.md) for what is done
> and what is open.

## Quick start

```rust
use bugsee::{Bugsee, LaunchOptions};
use std::time::Duration;

fn main() {
    let _guard = Bugsee::launch_with(
        LaunchOptions::new("<your_app_token>")
            .app_version(bugsee::app_version!())
            .app_debug(cfg!(debug_assertions)),
    )
    .expect("bugsee launch");

    Bugsee::event("app_started");
    Bugsee::set_attribute("tier", "premium");

    // ... your application ...

    Bugsee::flush(Duration::from_secs(5));
}
```

Dropping the guard shuts the SDK down. Fatal crashes are recovered and sent on the
next launch, so give the process a data directory that survives restarts
(`LaunchOptions::data_dir` or `BUGSEE_DATA_DIR`).

### Where to launch

No crash handler is installed until `Bugsee::launch` (or `launch_with`) runs
(or until `Bugsee::start_early` arms them, below), so a crash before that is not
reported. Launch as early as you can: make it the first
statement of `main`, ahead of any work that can fail, and read the app token and
data directory from constants, flags or the environment rather than from
something that needs the application to be up. If you use `#[tokio::main]`, the
runtime starts before your body does, so launch from a plain `main` and build the
runtime by hand afterwards. An application embedding the SDK through the C
interface launches from wherever its host allows.

The crash handlers are process-wide, so threads that already exist when `launch`
runs are covered too. Stack-overflow coverage on a thread depends on the platform
and on how the thread was created; the `bugsee-native` crate docs describe it.
Code that runs before `main` (static constructors, the language runtime's own
start-up) is not covered today.

If the host needs crash capture before it can launch, `Bugsee::start_early(&options)`
(C: `bugsee_start_early`) arms only the native crash handlers and the panic
observer ahead of `launch`, using the same options value. A crash in between is
reported by the next launch, and `launch` takes the early start over. Call
`stop` (or drop the returned guard) on every clean exit path if `launch` may
never come, or the next launch reports one abnormal exit; or opt in to
`LaunchOptions::end_early_at_exit` (C: `bugsee_options_set_end_early_at_exit`),
which ends the early session when the process exits. Nothing logged before
`launch` is buffered, and there is no load-time constructor for the C library.

## Debuginfo

The stacks of panics and handled errors are symbolized inside the running
process, from the debuginfo and symbols it was built with. Keep at least line
tables in your release profile, and do not strip them from what you ship:

```toml
[profile.release]
debug = "line-tables-only"
```

On macOS the line tables are not part of the executable either: build with
`split-debuginfo = "packed"` and ship the `.dSYM` next to the binary. Without it,
file names and line numbers are lost once the build directory is gone, or on
another machine.

On Windows this matters most. A build with no debuginfo at all has only public
symbols there, so an internal function is named after the nearest public symbol
before it: a frame can carry the name of a different function. The debuginfo is
in a `.pdb` file, which has to be next to the executable (or the DLL that holds
the SDK) for the frames to be named from it.

## Out-of-process monitor (opt-in)

A build with the cargo feature `out-of-process` (off by default; with it off nothing
of it is compiled and no dependency is added) can run a small companion process, the
**monitor**, that outlives the host. The in-process crash handler is always
installed and stays the safety net; the monitor is an extra sink, so it can only add
to a crash report, never replace what the in-process handler writes.

- `LaunchOptions::monitor_mode` (C: `bugsee_options_set_monitor_mode`) chooses:
  `Auto` (the default: use the monitor where the target supports it, the executable
  is found and it has something to do, otherwise the in-process handler, silently),
  `InProcess` (never), `SeparateBinary` (the `bugsee-monitor` executable; asks for it
  by name and logs once when it cannot start) and, for Rust hosts only,
  `ReExec` (the host's own binary again, which needs `bugsee::monitor::run_if_monitor()`
  first in `main`; `Auto` never picks it). `Bugsee::crash_backend()` (C:
  `bugsee_crash_backend`) says which one a launch got.
- **The monitor has no dump engine yet** (only a no-op one), so it adds a process and
  no crash data: until one ships, `Auto` stays in-process and the monitor runs only
  when asked for by name (`SeparateBinary`, or `ReExec` for Rust hosts).
- **Packaging.** The monitor is a separate executable built from the `bugsee-monitor`
  crate, of the same version as the library. Cargo does not install a dependency's
  binaries, so ship it yourself: next to your executable, or (for a host that loads
  the C library, such as an interpreter) next to the shared library (loaded by an
  absolute path: for a relative one set `monitor_path` or `BUGSEE_MONITOR`), or point at it
  with `monitor_path` / `BUGSEE_MONITOR`. The executable runs with the host's permissions, so install it where only your installer can write, as for the library itself. It is looked for nowhere else (never on
  `PATH`, never in the current directory unless a relative path you gave is read against it). A missing, non-executable or
  other-version file means the in-process handler.
- **Cost.** One extra process per launch, started by `launch` and ended by `stop`
  (about 35 ms to start and under 250 ms to stop in a debug build; a stop that has to end a
  stuck monitor takes up to about 5 s more): worth knowing for hosts
  that run many short-lived processes, such as command-line tools or one-process-per-request
  scripts. A monitor that died moments after it started, or a host that crashes while its
  monitor is still starting, followed by a relaunch within about three seconds, can put that crash's
  report off to a later launch (recovery waits for the start reservation to expire);
  it is never lost. A forked child runs with the in-process handler only, and an early start
  (`start_early`) is covered in-process until `launch` starts the monitor.

## Crates

| Crate | Role |
|---|---|
| `bugsee` | Public facade, default HTTP transport, APM. Start here. |
| `bugsee-core` | Capture, persistence and export engine. |
| `bugsee-evidence` | On-disk crash evidence contract: file names, readers, renderers, signal vocabulary. |
| `bugsee-panic` | Panic observer and `catch_unwind` boundary guards. |
| `bugsee-native`, `bugsee-native-api` | Native fatal-crash handler and its backend contract. |
| `bugsee-monitor` | Out-of-process crash monitor (opt-in `out-of-process` feature of `bugsee`; no dump engine yet, see above). |
| `bugsee-reqwest` | `reqwest` network-capture middleware. |
| `bugsee-tracing`, `bugsee-log` | `tracing` layer and `log` adapter. |
| `bugsee-ffi` | C ABI for embedding in iOS, Android and other hosts. |
| `bugsee-capi` | The C interface `libbugseesdk`: header, export list and library, still growing; every function is exported, and those not built yet answer `UNSUPPORTED`. See [`crates/bugsee-capi`](./crates/bugsee-capi/README.md). |

## Documentation

- [`DESIGN.md`](./DESIGN.md): architecture and decision log.
- [`PROGRESS.md`](./PROGRESS.md): current status.
- Wire format: see DESIGN.md §16.

## Development

```sh
cargo build --workspace --all-targets
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
scripts/check-features.sh   # non-default feature combinations of the facade
```

MSRV is 1.89 and `Cargo.lock` is committed (CI builds with `--locked`).

### macOS and iOS checks

Hosted macOS runners are scarce, so CI does not run the macOS and iOS jobs on pull
requests or pushes (they remain available through a manual `workflow_dispatch`).
macOS and iOS are verified locally with `scripts/ci-macos.sh` before merge:

```sh
scripts/ci-macos.sh                  # everything CI used to run on macOS
scripts/ci-macos.sh --quick          # skip release builds, the desktop sample and the feature tests
scripts/ci-macos.sh --section ios    # one of: workspace, private-api, ios, sample
```

It needs an up-to-date stable toolchain (CI uses the latest stable) with `clippy` and
`rustfmt`, the `aarch64-apple-ios` and `aarch64-apple-ios-sim` rustup targets and the
desktop sample's pinned toolchain; it installs nothing and prints the command for
anything missing. Build output goes to `target/ci-macos` (override with
`CARGO_TARGET_DIR`). It prints a pass/fail summary and exits non-zero on failure.

### Sample app

[`apps/desktop-sample`](./apps/desktop-sample) is a desktop app (a GUI built with
[gpui-ce](https://github.com/gpui-ce/gpui-ce)) for trying the SDK by hand: launch
options, reports, errors, panics, native crashes, logs, attachments and network
capture, across several windows and displays. It is not part of the SDK: it sits outside
the workspace with its own lockfile and toolchain, so none of the commands above build
it. See its README for how to run it on macOS, Linux and Windows.

## License

MIT. See [LICENSE](./LICENSE).
