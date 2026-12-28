#!/usr/bin/env bash
# Runs, on a developer's Mac, everything CI used to run on hosted macOS runners.
#
#   scripts/ci-macos.sh                     all sections
#   scripts/ci-macos.sh --quick             skip release builds, the desktop sample and the feature tests
#   scripts/ci-macos.sh --section <name>    one section: workspace | capi | private-api | ios | sample
#                                           (repeatable)
#   scripts/ci-macos.sh --help
#
# Mapping (job / step -> section / step below):
#   ci.yml  test (macos-latest)           -> workspace: fmt, build, test, native-release, clippy, features
#                                            (the features step mirrors the ubuntu-only `features` job)
#   (no hosted job)                       -> capi: header, declaration file and export list against the
#                                            Rust definitions, the dylib and the static object that
#                                            scripts/capi-build.sh makes, a C smoke test against both
#   ci.yml  macos-no-private-api          -> private-api: build, imports
#   ci.yml  ios (both targets)            -> ios: clippy + staticlib build per target
#   desktop-sample.yml (macos-latest)     -> sample: build, test, clippy
# CI runs `cargo fmt` only on Linux; it is included here as a cheap pre-push check.
#
# Nothing is installed: missing rustup targets/components are reported with the
# command that adds them. Build output goes to CARGO_TARGET_DIR (default
# target/ci-macos) so it does not fight an IDE build. Exits non-zero on any failure.
set -euo pipefail

# CDPATH makes `cd` print its destination, which would pollute captured paths.
unset CDPATH
# Resolve symlinks (bash 3.2 has no `readlink -f`) so a linked script finds the real repo.
self="$0"
while [ -L "$self" ]; do
  link="$(readlink "$self")"
  case "$link" in /*) self="$link" ;; *) self="$(dirname "$self")/$link" ;; esac
done
caller_pwd="$PWD"
self="$(cd -P "$(dirname "$self")" && pwd -P)/$(basename "$self")"
root="$(cd -P "$(dirname "$self")/.." && pwd -P)"
if [ ! -f "$root/Cargo.toml" ] || [ ! -d "$root/apps/desktop-sample" ]; then
  echo "error: $root is not the bugsee-rust repo root" >&2; exit 2
fi
cd "$root"

quick=0
sections=()
while [ $# -gt 0 ]; do
  case "$1" in
    --quick) quick=1 ;;
    --section)
      [ $# -ge 2 ] || { echo "--section needs a name" >&2; exit 2; }
      sections+=("$2"); shift ;;
    -h|--help) sed -n '2,/^set -euo/p' "$self" | sed '$d;s/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
  shift
done
[ ${#sections[@]} -gt 0 ] || sections=(workspace capi private-api ios sample)
for s in "${sections[@]}"; do
  case "$s" in workspace|capi|private-api|ios|sample) ;; *) echo "unknown section: $s" >&2; exit 2 ;; esac
done

if [ "$(uname -s)" != "Darwin" ]; then
  echo "ci-macos.sh must run on macOS" >&2; exit 2
fi

# A relative override is relative to where the script was run, as with cargo.
case "${CARGO_TARGET_DIR:-}" in
  "") CARGO_TARGET_DIR="$root/target/ci-macos" ;;
  /*) ;;
  *) CARGO_TARGET_DIR="$caller_pwd/$CARGO_TARGET_DIR" ;;
esac
export CARGO_TARGET_DIR
export CARGO_TERM_COLOR=never
export RUST_BACKTRACE=1
# Hosted Actions sets CI=true, which makes golden checks strict; match it, and
# never let a stray BUGSEE_BLESS rewrite goldens during verification.
export CI=true
unset BUGSEE_BLESS
# An env toolchain would override the sample's rust-toolchain.toml pin.
unset RUSTUP_TOOLCHAIN RUSTC RUSTFLAGS CARGO_BUILD_RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_TARGET
# Never let rustup download a toolchain behind our back.
export RUSTUP_AUTO_INSTALL=0
mkdir -p "$CARGO_TARGET_DIR"
# Absolute, so the sample (built from its own directory) uses the same root.
CARGO_TARGET_DIR="$(cd "$CARGO_TARGET_DIR" && pwd)"
export CARGO_TARGET_DIR

results=()   # "PASS|FAIL|SKIP<TAB>section/step"
failed=0
missing=0

record() { results+=("$1	$2"); [ "$1" = FAIL ] && failed=1; return 0; }

want() { local s; for s in "${sections[@]}"; do [ "$s" = "$1" ] && return 0; done; return 1; }

# step <section/step> <command...>: run, stream output, record the result.
step() {
  local name="$1"; shift
  echo
  echo "=== $name: $*"
  if "$@"; then record PASS "$name"; else record FAIL "$name"; fi
}

skip() { record SKIP "$1 ($2)"; }

need_component() { # <toolchain> <component>
  local out; out="$(rustup component list --installed --toolchain "$1" 2>/dev/null || true)"
  grep -q "^$2-" <<<"$out" || {
    echo "missing component $2 for toolchain $1; add it with: rustup component add $2 --toolchain $1" >&2
    missing=1
  }
}
need_target() { # <toolchain> <target>
  local out; out="$(rustup target list --installed --toolchain "$1" 2>/dev/null || true)"
  grep -qx "$2" <<<"$out" || {
    echo "missing target $2 for toolchain $1; add it with: rustup target add $2 --toolchain $1" >&2
    missing=1
  }
}

# --- preflight -------------------------------------------------------------
sdk_tc="$(rustup show active-toolchain | awk '{print $1}')"
echo "root:       $root"
echo "target dir: $CARGO_TARGET_DIR"
echo "toolchain:  $(rustc --version) ($sdk_tc)"
case "$sdk_tc" in stable-*) ;; *) echo "warning: active toolchain is not stable; CI uses the latest stable (rustup update stable)" >&2 ;; esac
echo "quick:      $quick   sections: ${sections[*]}"

if want workspace || want ios; then need_component "$sdk_tc" clippy; fi
if want workspace; then need_component "$sdk_tc" rustfmt; fi
ios_targets=(aarch64-apple-ios aarch64-apple-ios-sim)
if want ios; then for t in "${ios_targets[@]}"; do need_target "$sdk_tc" "$t"; done; fi

sample_dir="$root/apps/desktop-sample"
sample_tc=""
if want sample && [ "$quick" = 0 ]; then
  sample_tc="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$sample_dir/rust-toolchain.toml")"
  tcs="$(rustup toolchain list | awk '{print $1}')"
  if grep -qF "$sample_tc-" <<<"$tcs"; then
    need_component "$sample_tc" clippy
    need_component "$sample_tc" rustfmt
  else
    echo "missing toolchain $sample_tc for the desktop sample; add it with: rustup toolchain install $sample_tc --component clippy --component rustfmt" >&2
    missing=1
  fi
fi
if want capi && ! command -v cbindgen >/dev/null 2>&1; then
  echo "missing cbindgen; add it with: cargo install cbindgen --version 0.29.4 --locked" >&2
  missing=1
fi
[ "$missing" = 0 ] || { echo "preflight failed: install the items above and re-run" >&2; exit 2; }

# --- workspace: ci.yml `test` job, macOS leg ---------------------------------
if want workspace; then
  step workspace/fmt cargo fmt --all --check
  step workspace/build cargo build --workspace --all-targets
  step workspace/test cargo test --workspace
  if [ "$quick" = 0 ]; then
    step workspace/native-release cargo test -p bugsee-native --release --test crash_coexist --test crash_sink_unix
  else
    skip workspace/native-release quick
  fi
  step workspace/clippy cargo clippy --workspace --all-targets -- -D warnings
  # ci.yml `features` job: non-default feature combinations of the facade.
  if [ "$quick" = 0 ]; then
    step workspace/features scripts/check-features.sh
  else
    step workspace/features scripts/check-features.sh --lint
  fi
fi

# --- capi: the gate of the C interface, on macOS (no hosted job runs it) -----------
# The same two scripts CI runs on Linux and Windows. The files are built into their own
# directory under the target dir, so nothing else's build output is looked at.
if want capi; then
  step capi/source scripts/capi-check.sh source
  step capi/build scripts/capi-build.sh --out "$CARGO_TARGET_DIR/capi/macos"
  step capi/artifacts scripts/capi-check.sh artifacts --out "$CARGO_TARGET_DIR/capi/macos"
fi

# --- private-api: ci.yml `macos-no-private-api` job --------------------------
check_imports() {
  local lib="$CARGO_TARGET_DIR/release/libbugsee_ffi.dylib"
  local imports="$CARGO_TARGET_DIR/imports.txt" want bad
  [ -f "$lib" ] || { echo "error: $lib not found"; return 1; }
  nm -u -j "$lib" > "$imports" || { echo "error: nm failed"; return 1; }
  cat "$imports"
  for want in _proc_pidinfo _proc_pidpath; do
    grep -qx "$want" "$imports" || { echo "error: expected import $want not found; symbol listing unparsable"; return 1; }
  done
  if grep -qx '_dlsym' "$imports"; then echo "error: $lib imports _dlsym"; return 1; fi
  bad=$(grep -E '^_proc_' "$imports" | grep -vxE '_proc_(listallpids|pid_rusage|pidinfo|pidpath)' || true)
  if [ -n "$bad" ]; then echo "error: non-allowlisted libproc imports:"; echo "$bad"; return 1; fi
  # Via a file: `strings | grep -q` under pipefail is killed by SIGPIPE and would
  # silently report "not found".
  strings "$lib" > "$CARGO_TARGET_DIR/strings.txt" || { echo "error: strings failed"; return 1; }
  if grep -q 'proc_get_wakemon_params' "$CARGO_TARGET_DIR/strings.txt"; then
    echo "error: $lib references proc_get_wakemon_params"; return 1
  fi
}
if want private-api; then
  if [ "$quick" = 0 ]; then
    step private-api/build cargo build --release --locked -p bugsee-ffi
    step private-api/imports check_imports
  else
    skip private-api/build quick
    skip private-api/imports quick
  fi
fi

# --- ios: ci.yml `ios` job, both matrix targets ------------------------------
if want ios; then
  for t in "${ios_targets[@]}"; do
    step "ios/clippy[$t]" cargo clippy --target "$t" -p bugsee-evidence -p bugsee-core -p bugsee-native -p bugsee-ffi -p bugsee-capi --all-targets -- -D warnings
    if [ "$quick" = 0 ]; then
      step "ios/staticlib[$t]" cargo build --release --target "$t" -p bugsee-ffi
    else
      skip "ios/staticlib[$t]" quick
    fi
  done
fi

# --- sample: desktop-sample.yml, macOS leg (own manifest and toolchain) ------
# Its own target dir: a different toolchain and dependency graph than the SDK's.
if want sample; then
  if [ "$quick" = 0 ]; then
    sample_run() { (cd "$sample_dir" && CARGO_TARGET_DIR="$CARGO_TARGET_DIR/sample" "$@"); }
    step sample/build sample_run cargo build --locked
    step sample/test sample_run cargo test --locked
    step sample/clippy sample_run cargo clippy --locked --all-targets -- -D warnings
  else
    skip sample/build quick; skip sample/test quick; skip sample/clippy quick
  fi
fi

# --- summary ----------------------------------------------------------------
echo
echo "=== summary"
for r in "${results[@]}"; do
  printf '%-5s %s\n' "${r%%	*}" "${r#*	}"
done
passed=0
for r in "${results[@]}"; do [ "${r%%	*}" = PASS ] && passed=$((passed + 1)); done
if [ "$failed" != 0 ]; then echo "RESULT: FAIL"; exit 1; fi
if [ "$passed" = 0 ]; then echo "RESULT: NOTHING RUN (every selected step was skipped)"; exit 1; fi
echo "RESULT: PASS"
