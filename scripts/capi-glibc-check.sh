#!/usr/bin/env bash
# Fails when a built ELF file needs a newer glibc than the baseline.
#
#   scripts/capi-glibc-check.sh [--max VERSION] FILE...
#
# Reads every GLIBC_ version FILE records: on its dynamic symbols (objdump -T) and
# in its version references (objdump -p), where the loader can be told to require a
# version no symbol carries (GLIBC_ABI_DT_RELR). A version that is not a number
# (that one, GLIBC_PRIVATE) is above any baseline.
#
# Exit status: 0 every file is within the baseline, 1 a file needs more,
# 2 the check could not be made (not a dynamic object, no version found).
# FILE is a shared library or a dynamic executable. A relocatable object (the
# static artifact) records no versions: they are chosen where it is linked.
# Environment: OBJDUMP (default objdump).
set -euo pipefail
export LC_ALL=C

# The baseline of the shipped Linux library: the manylinux2014 images, and the
# oldest glibc the Rust toolchain supports on x86_64 and aarch64.
max=2.17
while [ $# -gt 0 ]; do
  case "$1" in
    --max) [ $# -ge 2 ] || { echo "error: --max needs a version" >&2; exit 2; }; max="$2"; shift 2 ;;
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d;s/^# \{0,1\}//'; exit 0 ;;
    -*) echo "usage: $0 [--max VERSION] FILE..." >&2; exit 2 ;;
    *) break ;;
  esac
done
[ $# -gt 0 ] || { echo "usage: $0 [--max VERSION] FILE..." >&2; exit 2; }
[[ "$max" =~ ^[0-9]+(\.[0-9]+)+$ ]] || { echo "error: '$max' is not a version" >&2; exit 2; }
OBJDUMP="${OBJDUMP:-objdump}"

status=0
for file in "$@"; do
  if ! symbols="$("$OBJDUMP" -T "$file" 2>&1)" || ! headers="$("$OBJDUMP" -p "$file" 2>&1)"; then
    echo "ERROR $file: $OBJDUMP cannot read its dynamic symbols" >&2; exit 2
  fi
  # objdump names the file it reads; a GLIBC_ in that path is not a finding.
  found="$(printf '%s\n%s\n' "$symbols" "$headers" | grep -v 'file format' | grep -oE 'GLIBC_[A-Za-z0-9_.]+' | sort -u || true)"
  # Every dynamic file built against glibc records at least one; none means the
  # output was not understood, which must not pass.
  [ -n "$found" ] || { echo "ERROR $file: no GLIBC_ version found" >&2; exit 2; }
  above=""
  for tag in $found; do
    v="${tag#GLIBC_}"
    if ! [[ "$v" =~ ^[0-9]+(\.[0-9]+)*$ ]] || [ "$(printf '%s\n%s\n' "$v" "$max" | sort -V | tail -1)" != "$max" ]; then
      above="$above $tag"
    fi
  done
  highest="$(printf '%s\n' "$found" | sed 's/^GLIBC_//' | grep -E '^[0-9]' | sort -V | tail -1 || true)"
  if [ -z "$above" ]; then
    echo "PASS  $file needs GLIBC_$highest at most (baseline $max)"
  else
    status=1
    echo "FAIL  $file needs more than GLIBC_$max:$above"
    for tag in $above; do
      printf '%s\n' "$symbols" | grep -E "[( ]${tag//./\\.}([) ]|\$)" | awk -v t="$tag" '{print "      " t " " $NF}' | head -5 || true
    done
  fi
done
exit "$status"
