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
# defaults by its own CI step.)
lint_sets=("" net panic native telemetry out-of-process "native,panic")
# Tests: no features at all, and the two that gate the most code.
test_sets=("" native panic)

for f in "${lint_sets[@]}"; do
  echo "=== clippy: --no-default-features --features '$f'"
  cargo clippy -p bugsee --no-default-features --features "$f" --all-targets -- -D warnings
done

# Their dev-dependency on `bugsee` has the defaults on and cargo merges it into the
# normal one under --all-targets, so only the library can be linted without them,
# and one crate at a time so none leaks its features into another.
for p in bugsee-log bugsee-tracing bugsee-reqwest; do
  echo "=== clippy: $p library (bugsee without its defaults)"
  cargo clippy -p "$p" --lib -- -D warnings
done

# A host that does the HTTP requests itself can leave ureq and rustls out.
echo "=== clippy: bugsee-ffi without the built-in HTTP client"
cargo clippy -p bugsee-ffi --no-default-features --all-targets -- -D warnings

[ "$lint_only" = 1 ] && exit 0

for f in "${test_sets[@]}"; do
  echo "=== test: --no-default-features --features '$f'"
  cargo test -p bugsee --no-default-features --features "$f"
done
