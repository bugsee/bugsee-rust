#!/usr/bin/env bash
# Builds, lints and tests the facade (`bugsee`) with feature combinations other
# than the default one, plus the crates that depend on it without its defaults.
# The default set is covered by the workspace jobs; without this, feature-gated
# code can rot unnoticed (a lint or a test that only compiles with a feature on).
#
#   scripts/check-features.sh          lint every combination, test the main ones
#   scripts/check-features.sh --lint   lint only
#
# Each combination starts from --no-default-features. Used by the `features` job in
# ci.yml and by scripts/ci-macos.sh.
set -euo pipefail
cd "$(dirname "$0")/.."

lint_only=0
if [ $# -gt 1 ]; then echo "usage: $0 [--lint]" >&2; exit 2; fi
case "${1:-}" in
  "") ;;
  --lint) lint_only=1 ;;
  *) echo "usage: $0 [--lint]" >&2; exit 2 ;;
esac

# "" is --no-default-features alone. (`out-of-process` is also linted with the
# defaults by its own CI step.) `out-of-process` implies `native`; "out-of-process,panic"
# is the monitor with the panic observer, the combination the monitor's own tests use.
lint_sets=("" net panic native telemetry out-of-process "native,panic" "out-of-process,panic")
# Tests: no features at all, the two that gate the most code, and the monitor.
test_sets=("" native panic out-of-process)

for f in "${lint_sets[@]}"; do
  echo "=== clippy: --no-default-features --features '$f'"
  cargo clippy -p bugsee --no-default-features --features "$f" --all-targets -- -D warnings
done

# `bugsee` itself as shipped (default features, no monitor): the workspace job
# builds it with the monitor on, through the monitor crate's dev-dependencies.
echo "=== clippy: bugsee (default features)"
cargo clippy -p bugsee --all-targets -- -D warnings

# The C API as shipped (no monitor) and with it compiled in. The workspace job turns
# the feature on for both crates through the monitor's own dev-dependencies, so
# neither default build is linted there.
echo "=== clippy: bugsee-ffi (default) and with out-of-process"
cargo clippy -p bugsee-ffi --all-targets -- -D warnings
cargo clippy -p bugsee-ffi --features out-of-process --all-targets -- -D warnings
# The C interface library has no features yet; it is linted and tested on its own so that
# a feature it gains later is covered from the start.
echo "=== clippy: bugsee-capi"
cargo clippy -p bugsee-capi --all-targets -- -D warnings

# Their dev-dependency on `bugsee` has the defaults on and cargo merges it into the
# normal one under --all-targets, so only the library can be linted without them,
# and one crate at a time so none leaks its features into another.
for p in bugsee-log bugsee-tracing bugsee-reqwest; do
  echo "=== clippy: $p library (bugsee without its defaults)"
  cargo clippy -p "$p" --lib -- -D warnings
done

[ "$lint_only" = 1 ] && exit 0

for f in "${test_sets[@]}"; do
  echo "=== test: --no-default-features --features '$f'"
  cargo test -p bugsee --no-default-features --features "$f"
done

# The monitor's own tests, and the facade tests that launch the SDK with it, die for
# real and recover, run in the workspace test job (`bugsee-monitor` carries them: it
# owns the executable they run). The C API's setters are checked with it compiled in.
# The default library (what is shipped) has no monitor: its setters say UNSUPPORTED.
# Workspace runs unify the monitor tests' features into every crate, so it is run
# on its own here.
echo "=== test: bugsee (default features, which the workspace job no longer covers alone)"
cargo test -p bugsee
echo "=== test: bugsee-ffi (default features) and with out-of-process"
cargo test -p bugsee-ffi --lib
cargo test -p bugsee-ffi --features out-of-process --lib
echo "=== test: bugsee-capi"
cargo test -p bugsee-capi
