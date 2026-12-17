# Bugsee desktop sample

An interactive desktop app for trying the Bugsee Rust SDK by hand: launch it with
different options, trigger reports, errors, panics and native crashes, and watch what
the SDK reports back.

**It is not part of the SDK.** It lives outside the Cargo workspace (this crate has its
own empty `[workspace]` table and its own `Cargo.lock`), so `cargo build --workspace`,
the MSRV job and every `--locked` job at the repository root never compile it, and
nothing in `crates/` depends on it. It is never published or released.

> **Warning: the crash buttons kill the process.** The red buttons in the *Crashes*
> tab of an SDK actions window really fault, abort or overflow the stack, and every
> window of the app goes with it. That is the point: the SDK records the crash and
> sends it on the next launch. The buttons stay disabled until you tick the "I
> understand" box.

## What it does

A main window and three kinds of window you can open any number of times, on any
display, and drag anywhere afterwards. The app quits when the last window closes, so
keep the main window open if you want to launch, relaunch or open more windows.

- **Main window.** Launch options (app token, endpoint, data directory, and the
  options that toggle native crash capture, panic reporting from the hook, system
  telemetry, release health, scrubbing and rate limiting), launch / relaunch, the SDK
  status (launched, capturing, storage mode and directory, crash-recovery
  availability, suppressed reports), pause, resume, flush and shutdown, the list of
  displays with a launcher per display, and the list of open windows.
- **SDK actions** (tabs):
  - *Reports*: a quick `upload`, a composed report (summary, description, labels,
    attributes, severity), a report discarded after creation, and a snapshot taken
    now and uploaded three seconds later.
  - *Errors*: `capture_error` with a source chain, `Result::capture`, and
    `capture_message` at each level.
  - *Logs and events*: `Bugsee::log` at each level, the same line through the `log`
    and `tracing` adapters, a burst of 200 lines, events with parameters, value
    traces and breadcrumbs.
  - *Identity*: `set_email`, and typed attributes (set, clear, clear all).
  - *Attachments*: queue text or a file and upload a report that carries them.
  - *Network*: a `reqwest` request through the Bugsee middleware, captured into the
    next report.
  - *Performance*: a transaction with two spans.
  - *Crashes*: panics (on a worker thread, inside `bugsee::guard`, swallowed by plain `catch_unwind`,
    on the UI thread)
    and native crashes, one button per kind (below).
- **UI playground.** Tabs of controls with no SDK involvement: buttons, checkboxes, a
  switch, single-choice chips, colour swatches, an animated progress bar, single- and
  multi-line text inputs, a filterable 5,000-row virtual list with selection, vertical
  and horizontal scrolling, and a readout of the window's position and display that
  follows it when you drag it to another monitor.
- **Console.** Everything the sample did plus what the SDK called back about
  (`before_send`, `on_report_dropped`, flush results), with filters, text search,
  follow and clear. Times are UTC.

### Native crash buttons

| Platform | Kinds |
|---|---|
| macOS, Linux | `SIGSEGV` (null write), `SIGBUS` (mapped-file overrun), `SIGILL`, `SIGFPE` (x86-64 only), `SIGTRAP`, `SIGABRT` (C `abort` and Rust `process::abort`), stack overflow |
| Windows | access violation, illegal instruction, integer divide by zero (x86-64 only), breakpoint (`int3`), CRT `abort()`, Rust `process::abort` (a fast-fail that no in-process handler sees), stack overflow, CRT invalid parameter, pure virtual call |

These are real faults, not `raise(sig)`. Each can run on the UI thread or on a worker
thread. To see a crash reported, relaunch with the same data directory and wait for the
SDK to deliver it; the console shows `report queued` when the recovered crash is handed to the SDK's
upload queue (`before_send`), and `report dropped` when the SDK abandons it (rejected, rate-limited, retries exhausted).

## Configuration

Nothing secret is stored in the source. Defaults come from the environment and can be
changed in the main window before (re)launching:

| Variable | Meaning |
|---|---|
| `BUGSEE_APP_TOKEN` | Application token. If unset the SDK is not launched until you enter one. |
| `BUGSEE_ENDPOINT` | API base URL, if you do not use the default. |
| `BUGSEE_DATA_DIR` | SDK data directory. Use a directory that survives restarts to see crash recovery. |

```sh
BUGSEE_APP_TOKEN=<token> BUGSEE_DATA_DIR=$HOME/.bugsee-sample cargo run
```

## Building and running

The sample needs Rust 1.96 or newer (a transitive dependency of gpui-ce raises its own
1.95 floor). `rust-toolchain.toml` pins **1.97.1**, the version CI and the author use, so
rustup installs it on first use; keep it and `.github/workflows/desktop-sample.yml` in
step. This is far above the SDK's own 1.89 MSRV, which the sample does not affect. Run
everything from this directory.

```sh
cd apps/desktop-sample
cargo run            # build and start
cargo test           # unit tests, including real crash-signal checks
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

### macOS

Install Xcode (from the App Store or Apple Developer downloads), start it once and
install its components, then `xcode-select --install` and select it with
`sudo xcode-select --switch /Applications/Xcode.app/Contents/Developer`. That is what
gpui-ce's own guide asks for; the Command Line Tools alone may be enough, since this
release compiles its Metal shaders at run time, but that is untested here. Rendering
uses Metal. Tested on Apple silicon.

### Linux

Wayland and X11 are both supported; the app picks Wayland when `WAYLAND_DISPLAY` is set
and X11 when `DISPLAY` is. Install the development packages (Debian and Ubuntu names):

```sh
sudo apt-get install -y libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev \
  libx11-dev libxcb-shape0-dev libxcb-xfixes0-dev libfontconfig-dev pkg-config
```

Running also needs a graphical session and a Vulkan or OpenGL driver. The build and the
tests do not need a display; the windows themselves have not been exercised under a
Linux desktop by the author, only compiled, linted and unit-tested in a Linux container
(and by the CI workflow).

### Windows

Install the MSVC toolchain via rustup, the Visual Studio C++ build tools and a Windows
SDK. Rendering uses Direct3D 11 (feature level 11.0). No extra features are needed.

## Layout

```
apps/desktop-sample/
  Cargo.toml, Cargo.lock, rust-toolchain.toml   own workspace root, lockfile and toolchain
  src/main.rs          startup: logging adapters, SDK launch from the environment, first window
  src/config.rs        launch options from the environment and the form
  src/sdk.rs           launch, relaunch, flush, shutdown and the status readout
  src/crash.rs         the crash and panic triggers
  src/console.rs       the in-app log shared by every window
  src/net.rs           the reqwest + middleware request
  src/values.rs        parsing of attribute, parameter and label text
  src/ui.rs            small widget helpers
  src/windows/         main window, SDK actions, UI playground, console
```

## UI framework

[gpui-ce](https://github.com/gpui-ce/gpui-ce), the community edition of Zed's GPUI.

- **License:** Apache-2.0, compatible with this repository's MIT license for a sample
  that is built from source and not redistributed. The dependency graph is otherwise
  permissive (MIT, Apache-2.0, BSD, ISC, Zlib, Unicode, CC0, CDLA-Permissive-2.0, with
  two MPL-2.0 crates); check it again before you distribute a binary.
- **Version:** `gpui-ce`, `gpui_ce_platform` and `gpui_ce_elements` are pinned to exactly
  `0.3.0` from crates.io, with the committed `Cargo.lock`.
- **Platforms:** macOS, Windows, Linux (Wayland and X11), plus iOS, Android and the web,
  which this sample does not target.
- **A 0.3.0 quirk:** on macOS the backend holds an internal lock while it runs the
  start-up callback, so opening a window from that callback deadlocks. `main.rs` opens
  the first window from a spawned task instead. Revisit when upgrading.
- **Multiple windows and displays:** `App::displays()` lists the displays,
  `WindowOptions::display_id` and `window_bounds` place a window on one, and
  `Window::display` and `Window::bounds` report where a window is now. On Linux under
  X11, gpui-ce enumerates X screens rather than individual monitors, so a typical
  multi-monitor desktop may list a single display there; Wayland lists each output.

## Keeping the lockfile current

The sample's `Cargo.lock` is separate from the SDK's, and CI builds it with `--locked`.
When a change to `crates/` adds or bumps a dependency, run `cargo update -w` in this
directory and commit the lockfile, or the sample workflow will fail. That workflow is
optional (do not make it a required check: it only runs when these paths change).
