# Rust SDK integration harness

An end-to-end check of the **producer** side: a real binary is crashed in several
ways, and the reports the SDK writes are checked, including that the identity the
SDK reports for each module matches the identity of the built binary.

What `sdk_e2e.py` does:

1. **Generates** a throwaway Cargo project that depends on this SDK by path.
2. **Builds it in release**, **twice** — once `panic = "abort"`, once
   `panic = "unwind"` — with the settings a real user needs for symbolication
   (`[profile.release] debug = 1` and, on Linux, `-C link-arg=-Wl,--build-id`).
   The two panic strategies take completely different paths through the SDK, so
   both must be covered.
3. **Crashes it for real**, three times:
   - an **aborting panic** → SIGABRT → recovery *correlates* signal + snapshot;
   - an **unwinding panic** (the Rust **default**) → no signal at all; the
     marker is retained because `Recorder::drop` sees `thread::panicking()`;
   - a genuine **SIGSEGV** (null-pointer write) → the native variant.
4. **Relaunches** the app so the SDK's next-launch recovery turns each marker
   into a report bundle, queued on disk (delivery points at an unreachable
   endpoint, so the bundle stays put).
5. **Extracts `crash.json`** from each queued `*.bundle.zip` and asserts on it.

The load-bearing assertion is the **`code_id` the SDK reports at runtime must
equal the identity `symbolic` reads from the built binary**. If those two ever
diverge, symbol upload silently resolves nothing, and *only* a test like this
notices.

## Running

```sh
python3 tests/integration/sdk_e2e.py
```

Options:
- `--keep` — keep the generated project + data dir for inspection
- `--allow-skip-symbolic` — do not fail when the `symbolic` check cannot run (package missing, binary unreadable, no objects found); the `code_id` check is then skipped

## Requirements

- a Rust toolchain (`cargo`)
- Python 3 for the harness itself; on Python older than 3.14 also `zstandard`
  or `pyzstd` (`pip install zstandard`), to read the Zstd-compressed bundle entries
- the `symbolic` Python package (`pip install symbolic`) for the `code_id`
  cross-check, which is the load-bearing check; if the check cannot run, the run fails unless
  `--allow-skip-symbolic` is passed, in which case that check is skipped with a
  message and the run cannot be trusted as a full pass

Exit code is non-zero on any assertion failure, so it can gate CI.

---

# `deployment_e2e.py` — against a real deployment (opt-in)

`sdk_e2e.py` deliberately points delivery at `http://127.0.0.1:1/v2`, a dead
address, so it never exercises transport, auth or symbol upload. The default
transport tests use a local mock server for the same reason: no network, no
credentials, fully deterministic.

`deployment_e2e.py` covers the real round trip, and only when you ask for it.
The address and the token come **only** from the environment, and the script
stops with a message naming every missing variable. It drives
the path an actual user walks:

```
build (debug info + build id)
  -> bugsee-cli debug-files upload --type rust
  -> crash against the deployment
  -> relaunch; next-launch recovery delivers the bundle
  -> repeat, so there are two events to compare
```

It asserts what it can locally: the binary died on a real signal, and
`Bugsee::flush` reported the outbound queue **actually drained** (so a bundle
left sitting on disk is a failure, not a pass). It does **not** assert on frames
or grouping, which live on the deployment. It ends by printing what to check and
the `code_id` to match against.

```sh
export BUGSEE_APP_TOKEN=...            # never pass as an argument
export BUGSEE_ENDPOINT=<base url>      # BASE url, no /v2
python3 tests/integration/deployment_e2e.py
```

Options: `--runs N` (default 2), `--skip-upload`, `--keep`.

One thing that will bite otherwise:

- **`BUGSEE_ENDPOINT` is the base url, not the `/v2` one.** `bugsee-cli`
  appends `/v2/apps/<token>/…` itself while the SDK wants the `/v2` url, and
  both read this same variable. The script takes the base, passes it through to
  the CLI, and appends `/v2` for the SDK; it rejects a `/v2` value rather than
  silently producing `/v2/v2/…`.

Requirements: a Rust toolchain, `bugsee-cli` (on `PATH`, or at `BUGSEE_CLI`),
and `symbolic` for the `code_id` readout, which degrades to a warning.
