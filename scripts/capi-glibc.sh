#!/usr/bin/env bash
# The Linux files of the C interface, built against an old glibc so that they load
# on old distributions. A library binds the symbol versions of the glibc it is
# linked against and does not load on an older one, so files that ship are built
# here, not on a current system. The musl build has no such requirement.
#
#   scripts/capi-glibc.sh build [--arch x86_64|aarch64]
#       In a manylinux2014 container (CentOS 7, glibc 2.17): build with
#       scripts/capi-build.sh, check the versions the shared library needs with
#       scripts/capi-glibc-check.sh and run scripts/capi-check.sh artifacts. Then
#       load and call the library on a stock old and a stock current distribution.
#       The files are left in target/capi-glibc/<target>. Needs Docker.
#   scripts/capi-glibc.sh must-fail
#       On a Linux system with a newer glibc than the baseline: build there and
#       require the version check to reject the result, which shows that it can.
#
# Environment: RUST_TOOLCHAIN (default stable; the toolchain used in the container),
# CAPI_DOCKER_ARGS (more arguments for `docker run`, e.g. "--cpus 2").
set -euo pipefail
unset CDPATH
root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/capi-common.sh
. "$root/scripts/capi-common.sh"

# Images are pinned by digest; the manylinux ones are the per-architecture images.
manylinux_x86_64=quay.io/pypa/manylinux2014_x86_64@sha256:ab9c652ac464f106a6cb0bbba8c5047666583ef58c10645a5a43806f8ee46c09
manylinux_aarch64=quay.io/pypa/manylinux2014_aarch64@sha256:cf206ce19f57ee3d17c974818eb5a95e230374f8d67ecce1b06085cd237c4576
old_distro=centos:7@sha256:be65f488b7764ad3638f236b7b515b3678369a5124c47b8d32916d6487418ea4 # glibc 2.17
current_distro=debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 # glibc 2.41
# The installer of the Rust toolchain in the container, pinned like the images.
# shellcheck disable=SC2034 # the sums are read through ${!sum}
rustup_version=1.29.4
# shellcheck disable=SC2034
rustup_sha256_x86_64=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13
# shellcheck disable=SC2034
rustup_sha256_aarch64=62688ed6e38d7331725d3d7d6029811188350be85d74f07f6edf22929a8a9125

usage() { echo "usage: $0 build [--arch x86_64|aarch64] | must-fail" >&2; exit 2; }
mode="${1:-}"; [ $# -gt 0 ] && shift
arch=""
while [ $# -gt 0 ]; do
  case "$1" in
    --arch) arch="${2:-}"; shift 2 || usage ;;
    *) usage ;;
  esac
done
[ -n "$arch" ] || arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) arch=x86_64; image="$manylinux_x86_64"; platform=linux/amd64 ;;
  aarch64|arm64) arch=aarch64; image="$manylinux_aarch64"; platform=linux/arm64 ;;
  *) echo "error: no old-glibc image for $arch" >&2; exit 2 ;;
esac
target="$arch-unknown-linux-gnu"

# Inside the manylinux container: the source is read-only at /w, the files go to /out.
in_container() {
  local toolchain="${RUST_TOOLCHAIN:-stable}"
  # Hand the files back to the caller, whatever happens.
  trap 'chown -R "$HOST_OWNER" /out' EXIT
  export CARGO_TARGET_DIR=/tmp/target
  local sum="rustup_sha256_$arch"
  curl --proto '=https' --tlsv1.2 -sSfL --retry 3 -o /tmp/rustup-init \
    "https://static.rust-lang.org/rustup/archive/$rustup_version/$target/rustup-init"
  echo "${!sum}  /tmp/rustup-init" | sha256sum -c --quiet -
  chmod +x /tmp/rustup-init
  /tmp/rustup-init -y -q --no-modify-path --profile minimal --default-toolchain "$toolchain" >/dev/null
  export PATH="$HOME/.cargo/bin:$PATH"
  rustc -V
  getconf GNU_LIBC_VERSION
  /w/scripts/capi-build.sh --target "$target" --out /out
  /w/scripts/capi-glibc-check.sh /out/libbugseesdk.so.1
  /w/scripts/capi-check.sh artifacts --target "$target" --out /out
  # The programs for the two stock distributions, built here against the old glibc.
  mkdir -p /out/glibc-tests
  gcc -std=c99 -Wall -Wextra -pedantic -Werror -DSMOKE_RESOLVE -I/w/crates/bugsee-capi/include \
    -o /out/glibc-tests/smoke /w/crates/bugsee-capi/tests/c/smoke.c -L/out -lbugseesdk -ldl
  gcc -std=c99 -Wall -Wextra -pedantic -Werror -I/w/crates/bugsee-capi/include \
    -o /out/glibc-tests/load /w/crates/bugsee-capi/tests/c/load.c -ldl -pthread
  cp /w/crates/bugsee-capi/bugsee.exports /out/glibc-tests/
}

# On a stock distribution, with nothing installed: the program linked against the
# library loads it, calls it and resolves every export; the other loads it by path,
# uses it from threads and unloads it. $3 says what the unload must do: "unloaded",
# or "kept" where the library has to keep itself (src/old_glibc.rs).
on_distro() {
  local image="$1" out="$2" unload="$3"
  echo "--- load and call on ${image%@*}"
  # shellcheck disable=SC2086
  docker run --rm --platform "$platform" ${CAPI_DOCKER_ARGS:-} -v "$out":/out:ro -e LD_LIBRARY_PATH=/out "$image" sh -ec '
    getconf GNU_LIBC_VERSION
    /out/glibc-tests/smoke /out/glibc-tests/bugsee.exports /out/libbugseesdk.so.1
    if [ "$1" = unloaded ]; then
      /out/glibc-tests/load /out/libbugseesdk.so.1 expect-unload
    else
      log="$(/out/glibc-tests/load /out/libbugseesdk.so.1)" || { echo "$log"; exit 1; }
      echo "$log"
      echo "$log" | grep -q "unloaded after the thread ended: no"
    fi' sh "$unload"
}

case "$mode" in
  build)
    # Not asked of cargo, which the machine that runs Docker does not need.
    out="${CARGO_TARGET_DIR:-$root/target}/capi-glibc/$target"
    rm -rf "$out"; mkdir -p "$out"
    # Docker takes only an absolute path for a directory.
    out="$(cd "$out" && pwd)"
    # shellcheck disable=SC2086
    docker run --rm --platform "$platform" ${CAPI_DOCKER_ARGS:-} \
      -v "$root":/w:ro -v "$out":/out -w /w \
      -e RUST_TOOLCHAIN -e HOST_OWNER="$(id -u):$(id -g)" \
      "$image" bash scripts/capi-glibc.sh in-container --arch "$arch"
    on_distro "$old_distro" "$out" kept
    on_distro "$current_distro" "$out" unloaded
    echo "$out"
    ;;
  in-container) in_container ;;
  must-fail)
    out="$(capi_target_dir "$root")/capi-glibc/must-fail"
    "$root/scripts/capi-build.sh" --target "$target" --out "$out" >/dev/null
    st=0; report="$("$root/scripts/capi-glibc-check.sh" "$out/libbugseesdk.so.1")" || st=$?
    printf '%s\n' "$report"
    # The rejection and nothing else: a check that could not be made proves nothing.
    if [ "$st" = 1 ] && grep -q '^FAIL .* needs more than GLIBC_' <<<"$report"; then
      echo "RESULT: PASS (the check rejects a library built on this system)"
    else
      echo "RESULT: FAIL (exit status $st: the check must reject a library built on this system)"; exit 1
    fi
    ;;
  *) usage ;;
esac
