# Shared by capi-build.sh and capi-check.sh (sourced, not run).

# Names are compared as sorted text; make the order the same everywhere.
export LC_ALL=C

# capi_target_dir ROOT: cargo's target directory as a path this shell can use.
capi_target_dir() {
  local dir
  if [ -n "${CARGO_TARGET_DIR:-}" ]; then
    dir="$CARGO_TARGET_DIR"
  else
    dir="$(cd "$1" && cargo metadata --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p' | sed 's|\\\\|/|g')"
  fi
  case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) dir="$(cygpath -u "$dir")" ;; esac
  printf '%s\n' "$dir"
}
