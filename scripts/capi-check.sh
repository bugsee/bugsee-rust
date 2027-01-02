#!/usr/bin/env bash
# The gate of the C interface: the header, the declaration file and the export
# list agree with each other and with the Rust functions; the files built by
# scripts/capi-build.sh export what the list says and nothing else, and a C
# program can use them.
#
#   scripts/capi-check.sh source                 header, declaration file, export list, Rust signatures
#   scripts/capi-check.sh artifacts [--target T] [--out DIR]
#                                                the built files (run capi-build.sh first)
#   scripts/capi-check.sh all [--target T]       build, then both
#
# Needs a C compiler (CC, default cc; CXX for C++), cbindgen for `source`, and
# nm/readelf (ELF), otool/nm (Mach-O). Python (with cffi) and PHP (with FFI) load
# the library where installed; CAPI_REQUIRE_HOSTS=1 makes their absence a failure. Prints
# PASS/FAIL per check and a RESULT line.
set -euo pipefail
unset CDPATH
root="$(cd "$(dirname "$0")/.." && pwd)"
crate="$root/crates/bugsee-capi"
inc="$crate/include"
# shellcheck source=scripts/capi-common.sh
. "$root/scripts/capi-common.sh"
CC="${CC:-cc}"
CXX="${CXX:-c++}"
NM="${NM:-nm}"
READELF="${READELF:-readelf}"

mode="${1:-}"; [ $# -gt 0 ] && shift
target=""; out=""
while [ $# -gt 0 ]; do
  case "$1" in
    --target) target="$2"; shift ;;
    --out) out="$2"; shift ;;
    *) echo "usage: $0 source|artifacts|all [--target T] [--out DIR]" >&2; exit 2 ;;
  esac
  shift
done
[ -n "$target" ] || target="$(rustc -vV | sed -n 's/^host: //p')"
case "$mode" in source|artifacts|all) ;; *) echo "usage: $0 source|artifacts|all [--target T] [--out DIR]" >&2; exit 2 ;; esac

# Apple: the architecture of the target, which is not always the machine's.
archflag=""
case "$target" in aarch64-apple-*) archflag="-arch arm64" ;; x86_64-apple-*) archflag="-arch x86_64" ;; esac

scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
fails=0
pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; fails=$((fails + 1)); }
skip() { printf 'SKIP  %s\n' "$1"; }
# A check that needs a tool this machine may lack (a compiler for another target, python3):
# skipped, unless the environment says that it must run (CI sets CAPI_REQUIRE_CROSS=1: a
# gcc-only machine would otherwise skip the 32-bit checks, which are the ones that tell
# int64_t from intptr_t).
skip_cross() { if [ -n "${CAPI_REQUIRE_CROSS:-}" ]; then fail "$1 (required)"; else skip "$1"; fi; }
# run_prog NAME PATTERN COMMAND...: the program must exit with 0 and print PATTERN.
run_prog() {
  local name="$1" pattern="$2" st=0; shift 2
  "$@" >"$scratch/prog.log" 2>&1 || st=$?
  if [ "$st" = 0 ] && grep -q "$pattern" "$scratch/prog.log"; then pass "$name"; else fail "$name (exit status $st)"; sed 's/^/      /' "$scratch/prog.log"; fi
}
run() { local name="$1"; shift; if "$@" >"$scratch/step.log" 2>&1; then pass "$name"; else fail "$name"; sed 's/^/      /' "$scratch/step.log"; fi; }

functions_of() { tr '\n' ' ' <"$1" | grep -o 'bugsee_[a-z0-9_]*[[:space:]]*(' | tr -d ' (' | sort -u; }

# ---------------------------------------------------------------------------------
check_source() {
  run "header: C99 pedantic" $CC -std=c99 -Wall -Wextra -pedantic -Werror -fsyntax-only -x c "$inc/bugsee.h"
  run "header: C11 pedantic" $CC -std=c11 -Wall -Wextra -pedantic -Werror -fsyntax-only -x c "$inc/bugsee.h"
  run "header: C++98 pedantic" $CXX -std=c++98 -Wall -Wextra -pedantic -Wold-style-cast -Werror -fsyntax-only -x c++ "$inc/bugsee.h"
  run "header: C++17 pedantic" $CXX -std=c++17 -Wall -Wextra -pedantic -Werror -fsyntax-only -x c++ "$inc/bugsee.h"
  run "header: BUGSEE_STATIC" $CC -std=c99 -DBUGSEE_STATIC -Werror -fsyntax-only -x c "$inc/bugsee.h"
  cat >"$scratch/use.c" <<'USE'
#include "bugsee.h"
#if BUGSEE_ABI_MAJOR != 1 || BUGSEE_ABI_MINOR < 0 || BUGSEE_ABI_VERSION < 0x00010000
#error "the ABI numbers must be usable in #if"
#endif
typedef char abi_version_is_packed[BUGSEE_ABI_VERSION == ((BUGSEE_ABI_MAJOR << 16) | BUGSEE_ABI_MINOR) ? 1 : -1];
int use_status(BugseeStatus s) { return BUGSEE_SUCCEEDED(s) && !BUGSEE_FAILED(s); }
USE
  run "header: the ABI numbers and macros work in #if and in C" $CC -std=c99 -Wall -Wextra -pedantic -Werror -I"$inc" -fsyntax-only "$scratch/use.c"

  # Other targets, where a compiler can aim at them without a sysroot: clang when there is
  # one (gcc cannot), for the header and for the types of the Rust definitions, which have
  # to agree with it on 32-bit and on LLP64 targets too (int64_t and intptr_t are the same
  # type on some targets and not on others).
  local XCC="${CAPI_CROSS_CC:-}"
  [ -n "$XCC" ] || { if command -v clang >/dev/null 2>&1; then XCC=clang; else XCC="$CC"; fi; }
  for t in i686-pc-windows-msvc x86_64-pc-windows-msvc aarch64-pc-windows-msvc armv7-linux-androideabi i686-linux-android aarch64-linux-android; do
    if $XCC -target "$t" -ffreestanding -fsyntax-only -x c /dev/null >/dev/null 2>&1; then
      run "header: $t" $XCC -target "$t" -ffreestanding -std=c99 -Wall -Wextra -pedantic -Werror -fsyntax-only -x c "$inc/bugsee.h"
    else
      skip_cross "header: $t (this compiler cannot target it)"
    fi
  done

  # The declaration file is the header without macros, includes and comments.
  # (The file's first line is a comment naming how it was made; the declarations are compared.)
  $CC -E -P -DBUGSEE_CDEF -x c "$inc/bugsee.h" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e '/^$/d' >"$scratch/bugsee.cdef.h"
  run "declaration file: bugsee.cdef.h is the header without macros" \
    cmp "$scratch/bugsee.cdef.h" <(tail -n +2 "$inc/bugsee.cdef.h")

  # The export list is exactly the header's functions.
  functions_of "$inc/bugsee.cdef.h" >"$scratch/functions.txt"
  run "export list: bugsee.exports names exactly the functions of the header" cmp "$scratch/functions.txt" "$crate/bugsee.exports"
  # The older C library (bugsee-ffi) exports names of its own, many of them the same names
  # with other signatures. The two are never meant to be in one program, so no workspace
  # crate may depend on both; the shared names are printed so that a change shows up.
  # (To be deleted together with bugsee-ffi when that crate is removed.)
  if [ -d "$root/crates/bugsee-ffi/src" ]; then
    shared="$( { grep -rhoE 'extern "C" fn bugsee_[a-z0-9_]+' "$root/crates/bugsee-ffi/src" || true; } | sed 's/.*fn //' | sort -u | comm -12 - "$crate/bugsee.exports")"
    echo "info: $(printf '%s\n' "$shared" | grep -c . || true) names are also exported by bugsee-ffi: $(printf '%s' "$shared" | tr '\n' ' ')"
  fi
  if command -v python3 >/dev/null 2>&1; then
    meta="$(cd "$root" && cargo metadata --no-deps --format-version 1)" || meta=""
    both="$(printf '%s' "$meta" | python3 -c '
import json, sys
for p in json.load(sys.stdin)["packages"]:
    names = {d["name"] for d in p["dependencies"]}
    if {"bugsee-ffi", "bugsee-capi"} <= names:
        print(p["name"])' 2>&1)" || both="cargo metadata or its parsing failed"
    if [ -z "$both" ]; then pass "no workspace crate depends on both bugsee-ffi and bugsee-capi"; else fail "no workspace crate depends on both bugsee-ffi and bugsee-capi (found: $both)"; fi
  else
    skip_cross "dependency check on bugsee-ffi and bugsee-capi (needs python3)"
  fi
  if [ "$(sort -u "$crate/bugsee.exports" | wc -l)" = "$(wc -l <"$crate/bugsee.exports")" ]; then pass "export list: no name twice"; else fail "export list: no name twice"; fi

  # The Rust definitions have the header's names and types. cbindgen writes the
  # declarations of what the crate defines; a C compiler then reads them next to
  # the header, and rejects a function declared with two different types.
  if command -v cbindgen >/dev/null 2>&1; then
    (cd "$crate" && cbindgen --config cbindgen.toml --crate bugsee-capi --output "$scratch/rust.h" >/dev/null 2>"$scratch/step.log") \
      || { fail "rust: cbindgen reads the crate"; sed 's/^/      /' "$scratch/step.log"; }
    if [ -s "$scratch/rust.h" ]; then
      # Every function the crate defines for C, whatever its name: one that is not in the
      # list would be exported by a platform that does not use a version script or a list.
      awk '/^typedef .*\(\*/ {skip = 1} !skip {print} skip && /;[[:space:]]*$/ {skip = 0}' "$scratch/rust.h" |
        tr '\n' ' ' | grep -oE '[A-Za-z_][A-Za-z0-9_]*[[:space:]]*\(' | tr -d ' (' | sort -u >"$scratch/rust_functions.txt"
      run "rust: the crate defines for C exactly the exported functions, and no other" cmp "$scratch/rust_functions.txt" "$crate/bugsee.exports"
      printf '#include "bugsee.h"\n#include "rust.h"\n' >"$scratch/types.c"
      run "rust: every definition has the type the header declares" \
        $CC -std=c11 -Wall -Werror -fsyntax-only -I"$inc" -I"$scratch" "$scratch/types.c"
      # The check must be able to fail: a deliberately wrong declaration is rejected.
      sed 's/uint32_t bugsee_abi_version(void)/int64_t bugsee_abi_version(void)/' "$scratch/rust.h" >"$scratch/rust_bad.h"
      printf '#include "bugsee.h"\n#include "rust_bad.h"\n' >"$scratch/types_bad.c"
      if $CC -std=c11 -fsyntax-only -I"$inc" -I"$scratch" "$scratch/types_bad.c" >/dev/null 2>&1; then
        fail "rust: the type check rejects a wrong return type"
      else
        pass "rust: the type check rejects a wrong return type"
      fi
      # On 32-bit x86 the header's callback typedefs carry the calling convention attribute
      # (BUGSEE_CALL) that cbindgen's copies lack; it is put in so they are compared there too.
      sed 's/(\*Bugsee/(BUGSEE_CALL *Bugsee/' "$scratch/rust.h" >"$scratch/rust_x86.h"
      printf '#include "bugsee.h"\n#include "rust_x86.h"\n' >"$scratch/types_x86.c"
      for t in i686-pc-windows-msvc x86_64-pc-windows-msvc i686-linux-android aarch64-linux-android; do
        tc=types.c; case "$t" in i686-*) tc=types_x86.c ;; esac
        if $XCC -target "$t" -ffreestanding -fsyntax-only -x c /dev/null >/dev/null 2>&1; then
          run "rust: every definition has the type the header declares ($t)" \
            $XCC -target "$t" -DBUGSEE_STATIC -ffreestanding -std=c11 -Wall -Werror -fsyntax-only -I"$inc" -I"$scratch" "$scratch/$tc"
        else
          skip_cross "rust: types against the header ($t: this compiler cannot target it)"
        fi
      done
    fi
  else
    fail "rust: cbindgen is not installed (cargo install cbindgen)"
  fi
}

# ---------------------------------------------------------------------------------
check_artifacts() {
  [ -n "$out" ] || out="$(capi_target_dir "$root")/capi/$target"
  [ -d "$out" ] || { echo "error: $out does not exist; run scripts/capi-build.sh first" >&2; exit 2; }
  out="$(cd "$out" && pwd)"
  local names="$crate/bugsee.exports" work="$scratch/a" lib exported
  mkdir -p "$work"
  case "$target" in
    *-apple-*) kind=macho; lib="$out/libbugseesdk.1.dylib" ;;
    *-android*) kind=elf; lib="$out/libbugseesdk.so" ;;
    *-windows-*) kind=pe; lib="$out/bugseesdk1.dll" ;;
    *) kind=elf; lib="$out/libbugseesdk.so.1" ;;
  esac
  can_run=1; case "$target" in *-android*) can_run=0 ;; esac
  [ -f "$lib" ] || { fail "the shared library exists: $lib"; return; }
  pass "the shared library exists: $(basename "$lib") ($(wc -c <"$lib" | tr -d ' ') bytes)"
  if [ "$kind" = pe ]; then check_pe; return; fi

  # What the shared library exports is the list, and nothing else.
  case "$kind" in
    elf) $NM -D --defined-only "$lib" | awk '$2 != "A" {print $3}' | sed 's/@.*//' | sort -u >"$work/exported.txt" ;;
    macho) $NM -gU "$lib" | awk '{print $3}' | sed 's/^_//' | sort -u >"$work/exported.txt" ;;
  esac
  run "shared library: exports exactly bugsee.exports ($(wc -l <"$work/exported.txt" | tr -d ' ') symbols)" cmp "$work/exported.txt" "$names"

  # Symbol versions (ELF).
  if [ "$kind" = elf ]; then
    soname="$($READELF -d "$lib" | sed -n 's/.*Library soname: \[\(.*\)\]/\1/p')"
    case "$target" in *-android*) want=libbugseesdk.so ;; *) want=libbugseesdk.so.1 ;; esac
    if [ "$soname" = "$want" ]; then pass "shared library: soname $soname"; else fail "shared library: soname is '$soname', want $want"; fi
    $READELF -W --dyn-syms "$lib" | awk '$5 == "GLOBAL" && $7 != "UND" && $8 ~ /^bugsee_/' >"$work/dynsyms.txt"
    want_n="$(wc -l <"$names" | tr -d ' ')"
    if [ "$(wc -l <"$work/dynsyms.txt" | tr -d ' ')" = "$want_n" ] && [ "$(grep -c 'BUGSEE_1.0' "$work/dynsyms.txt")" = "$want_n" ]; then
      pass "shared library: every export is in the version node BUGSEE_1.0"
    else
      fail "shared library: every export is in the version node BUGSEE_1.0"; head -3 "$work/dynsyms.txt" | sed 's/^/      /'
    fi
    if [ "$($READELF -V "$lib" | grep -c 'Name: BUGSEE_')" = 1 ]; then pass "shared library: one version node"; else fail "shared library: one version node"; fi
    case "$target" in
      *-android*)
        ok=0
        for a in $($READELF -lW "$lib" | awk '$1 == "LOAD" {print $NF}'); do
          if [ $((a)) -ge 16384 ]; then ok=1; else ok=0; break; fi
        done
        if [ "$ok" = 1 ]; then pass "shared library: segments aligned for 16 KB pages"; else fail "shared library: segments aligned for 16 KB pages"; fi ;;
    esac
  fi
  if [ "$kind" = macho ]; then
    run "shared library: install name" sh -c "otool -D '$lib' | tail -1 | grep -qx '@rpath/libbugseesdk.1.dylib'"
    run "shared library: compatibility version 1.0.0" sh -c "otool -L '$lib' | sed -n 2p | grep -q 'compatibility version 1.0.0'"
  fi

  # A C program against the real shared library.
  case "$kind" in
    elf) lflags=(-L"$out" -lbugseesdk -Wl,-rpath,"$out"); runenv=(env LD_LIBRARY_PATH="$out") ;;
    macho) lflags=(-L"$out" -lbugseesdk -Wl,-rpath,"$out"); runenv=(env DYLD_LIBRARY_PATH="$out") ;;
  esac
  cflags=(-std=c99 -Wall -Wextra -pedantic -Werror -I"$inc" ${CAPI_CFLAGS:-} $archflag)
  cdl=""; [ "$kind" = elf ] && cdl="-ldl"
  run "smoke: builds against the shared library" $CC "${cflags[@]}" -DSMOKE_RESOLVE -o "$work/smoke" "$crate/tests/c/smoke.c" "${lflags[@]}" $cdl
  if [ -x "$work/smoke" ] && [ "$can_run" = 0 ]; then skip "smoke: runs (the target cannot run on this host)"; fi
  if [ -x "$work/smoke" ] && [ "$can_run" = 1 ]; then
    run_prog "smoke: runs, and resolves every export by name" 'smoke: ok' "${runenv[@]}" "$work/smoke" "$names" "$lib"
    # A host that loads the library at run time, uses it from threads and unloads it.
    run "load: builds (a program that is not linked against the library)" $CC "${cflags[@]}" -o "$work/load" "$crate/tests/c/load.c" $cdl -pthread
    expect=""; case "$target" in *-linux-gnu*) expect=expect-unload ;; esac
    [ -x "$work/load" ] && run_prog "load: used from threads, unloaded while a thread is still running" 'load: ok' "${runenv[@]}" "$work/load" "$lib" $expect
    # A host that unloads the library right after it started something in it.
    run "pinned: builds" $CC "${cflags[@]}" -o "$work/pinned" "$crate/tests/c/pinned.c" $cdl
    local mode
    for mode in early launched; do
      mkdir -p "$work/pinned-$mode"
      [ -x "$work/pinned" ] && run_prog "pinned: unloaded after $mode, still there, and the program exits" "pinned $mode: ok" "${runenv[@]}" "$work/pinned" "$lib" "$work/pinned-$mode" "$mode"
    done
    # Every call from every state, a stop from a second thread during a launch included.
    run "lifecycle: builds" $CC "${cflags[@]}" -o "$work/lifecycle" "$crate/tests/c/lifecycle.c" "${lflags[@]}" -pthread
    mkdir -p "$work/lifecycle-data"
    [ -x "$work/lifecycle" ] && run_prog "lifecycle: every call from every state, from C" 'lifecycle: ok' "${runenv[@]}" "$work/lifecycle" "$work/lifecycle-data"
    if [ "$kind" = elf ] && [ "${target#*-android}" = "$target" ]; then
      if $READELF -V "$work/smoke" | grep -q 'Name: BUGSEE_1.0'; then pass "smoke: the program records the need of BUGSEE_1.0"; else fail "smoke: the program records the need of BUGSEE_1.0"; fi
    fi
  fi

  # 32-bit x86: a host built with -mregparm=3 still passes the arguments on the stack.
  case "$target" in
    i686-*linux*)
      run "regparm: the probe builds (-mregparm=3)" $CC -std=gnu99 -mregparm=3 -c -I"$inc" -o "$work/probe.o" "$crate/tests/c/regparm_probe.c"
      run "regparm: the probe is linked with the shared library" $CC -o "$work/probe" "$crate/tests/c/regparm_main.c" "$work/probe.o" "${lflags[@]}"
      [ -x "$work/probe" ] && run_prog "regparm: the library reads its arguments from the stack" 'probe: ok' "${runenv[@]}" "$work/probe"
      # The probe must be able to fail.
      if $CC -std=gnu99 -mregparm=3 -DREGPARM_BROKEN -c -I"$inc" -o "$work/probe_bad.o" "$crate/tests/c/regparm_probe.c" &&
         $CC -o "$work/probe_bad" "$crate/tests/c/regparm_main.c" "$work/probe_bad.o" "${lflags[@]}"; then
        if "${runenv[0]}" "${runenv[1]}" "$work/probe_bad" 2>/dev/null | grep -q 'probe: ok'; then fail "regparm: the probe fails for a host that passes arguments in registers"
        else pass "regparm: the probe fails for a host that passes arguments in registers"; fi
      else fail "regparm: the broken probe builds"; fi
      ;;
  esac

  # A program that needs a version node the library does not have is refused at load (glibc).
  case "$target" in
    *-linux-gnu*)
      printf 'BUGSEE_1.0 { global: bugsee_abi_version; local: *; };\nBUGSEE_1.1 { global: bugsee_added_later; } BUGSEE_1.0;\n' >"$work/future.map"
      printf 'unsigned bugsee_abi_version(void){return 0;}\n' >"$work/stub0.c"
      mkdir -p "$work/future"
      if $CC -shared -fPIC ${CAPI_CFLAGS:-} $archflag -o "$work/future/libbugseesdk.so.1" "$crate/tests/c/future_lib.c" "$work/stub0.c" -Wl,--version-script="$work/future.map" -Wl,-soname,libbugseesdk.so.1 &&
         $CC ${CAPI_CFLAGS:-} $archflag -o "$work/future_prog" "$crate/tests/c/future.c" -L"$work/future" -l:libbugseesdk.so.1; then
        if LD_LIBRARY_PATH="$work/future" "$work/future_prog" >/dev/null 2>&1; then :; else fail "version: the stand-in program does not run against its own library"; fi
        LD_LIBRARY_PATH="$out" "$work/future_prog" >"$work/future.log" 2>&1 && st=0 || st=$?
        if [ "$st" != 0 ] && grep -q "BUGSEE_1.1" "$work/future.log"; then pass "version: a program that needs BUGSEE_1.1 is refused at load by the version's name"
        else fail "version: a program that needs BUGSEE_1.1 is refused at load by the version's name"; sed 's/^/      /' "$work/future.log"; fi
      else
        fail "version: the stand-in library and program build"
      fi
      ;;
  esac

  [ "$can_run" = 1 ] && check_hosts

  # The static object.
  if [ -f "$out/libbugseesdk.o" ]; then
    check_static
  else
    fail "static: libbugseesdk.o was built"
  fi
}

skip_host() { if [ "${CAPI_REQUIRE_HOSTS:-}" = 1 ]; then fail "$1 (CAPI_REQUIRE_HOSTS is set)"; else skip "$1"; fi; }

# Hosts that load the library at run time, through their own FFI. A host that is not
# installed is skipped. A 32-bit or foreign-architecture library cannot be loaded by
# this machine's interpreters, so only the native target runs them.
check_hosts() {
  local hosts="$crate/tests/hosts"
  if [ "${CAPI_REQUIRE_HOSTS:-}" = 1 ]; then export BUGSEE_REQUIRE_CFFI=1; fi
  if [ "$target" != "$(rustc -vV | sed -n 's/^host: //p')" ]; then skip "hosts: Python and PHP (not the native target)"; return; fi
  if command -v python3 >/dev/null 2>&1; then
    run_prog "python: sets options through the library (ctypes, and cffi where installed)" 'python ctypes: ok' python3 "$hosts/options.py" "$lib" "$inc/bugsee.cdef.h"
    grep -q 'python cffi: ok' "$scratch/prog.log" 2>/dev/null || skip "python cffi (not installed)"
    mkdir -p "$scratch/py-data"
    run_prog "lifecycle: every call from every state, from Python" 'python lifecycle: ok' python3 "$hosts/lifecycle.py" "$lib" "$scratch/py-data"
  else
    skip_host "python: sets options through the library (no python3)"
  fi
  if [ "$kind" = elf ] && command -v php >/dev/null 2>&1 && php -r 'exit(extension_loaded("FFI") ? 0 : 1);' 2>/dev/null; then
    # (musl never unloads a library, so there the first mode has nothing to show.)
    case "$target" in *-linux-gnu*)
      run_prog "php: FFI unloads a library that kept nothing" 'php unload (quiet): ok' php -d ffi.enable=1 "$hosts/unload.php" "$lib" "$inc/bugsee.cdef.h" quiet ;;
    esac
    run_prog "php: the library stays after FFI lets it go" 'php unload (status): ok' php -d ffi.enable=1 "$hosts/unload.php" "$lib" "$inc/bugsee.cdef.h" status
  else
    if [ "$kind" = elf ]; then skip_host "php: unload through FFI (needs PHP and its FFI extension)"
    else skip "php: unload through FFI (Linux only)"; fi
  fi
}

check_pe() {
  local names="$crate/bugsee.exports" work="$scratch/p" py=python3
  mkdir -p "$work"
  python3 -c 'import sys' >/dev/null 2>&1 || py=python
  $py "$root/scripts/capi-pe.py" dll "$out/bugseesdk1.dll" >"$work/dll.txt"
  $py "$root/scripts/capi-pe.py" implib "$out/bugseesdk1.lib" >"$work/lib.txt"
  local first
  first="$(head -1 "$work/dll.txt" | tr -d '\r')"
  [ "$first" = "dll: bugseesdk1.dll" ] && pass "dll: its own name is bugseesdk1.dll" || fail "dll: its own name is bugseesdk1.dll ($first)"
  first="$(head -1 "$work/lib.txt" | tr -d '\r')"
  [ "$first" = "dll: bugseesdk1.dll" ] && pass "import library: points at bugseesdk1.dll" || fail "import library: points at bugseesdk1.dll ($first)"
  tail -n +2 "$work/dll.txt" | tr -d '\r' | sort >"$work/dll_names.txt"
  tail -n +2 "$work/lib.txt" | tr -d '\r' | sort >"$work/lib_names.txt"
  tr -d '\r' <"$names" | sort >"$work/want.txt"
  # On 32-bit x86 the DLL exports the bare names while the import library offers the
  # __cdecl symbols, with their leading underscore.
  local libwant="$work/want.txt"
  case "$target" in i686-*) libwant="$work/want_lib.txt"; sed 's/^/_/' "$work/want.txt" >"$libwant" ;; esac
  run "dll: exports exactly bugsee.exports ($(wc -l <"$work/dll_names.txt" | tr -d ' ') names, undecorated)" cmp "$work/dll_names.txt" "$work/want.txt"
  run "import library: provides exactly bugsee.exports" cmp "$work/lib_names.txt" "$libwant"
  # A C program built against the header and the import library, run against the DLL.
  local vswhere="/c/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe" vs vcvars arch=x64
  case "$target" in i686-*) arch=x86 ;; aarch64-*) arch=arm64 ;; esac
  if [ -x "$vswhere" ]; then
    vs="$("$vswhere" -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | tr -d '\r')"
    vcvars="$(cygpath -w "$(cygpath -u "$vs")/VC/Auxiliary/Build/vcvarsall.bat")"
  fi
  if [ -z "${vcvars:-}" ]; then skip "smoke: the C program (Visual Studio not found)"; return; fi
  cat >"$work/smoke.bat" <<BAT
@echo off
call "$vcvars" $arch >nul || exit /b 1
cd /d "$(cygpath -w "$work")" || exit /b 1
cl /nologo /W3 /WX /D_CRT_SECURE_NO_WARNINGS /DSMOKE_RESOLVE /I "$(cygpath -w "$inc")" "$(cygpath -w "$crate/tests/c/smoke.c")" "$(cygpath -w "$out/bugseesdk1.lib")" /Fe:smoke.exe || exit /b 1
copy /y "$(cygpath -w "$out/bugseesdk1.dll")" . >nul
smoke.exe "$(cygpath -w "$names")" bugseesdk1.dll || exit /b 1
cl /nologo /W3 /WX /D_CRT_SECURE_NO_WARNINGS /I "$(cygpath -w "$inc")" "$(cygpath -w "$crate/tests/c/load.c")" /Fe:load.exe || exit /b 1
load.exe bugseesdk1.dll expect-unload || exit /b 1
cl /nologo /W3 /WX /D_CRT_SECURE_NO_WARNINGS /I "$(cygpath -w "$inc")" "$(cygpath -w "$crate/tests/c/pinned.c")" /Fe:pinned.exe || exit /b 1
for %%m in (early launched locked) do (
  if not exist pinned-%%m mkdir pinned-%%m
  pinned.exe bugseesdk1.dll pinned-%%m %%m || exit /b 1
)
cl /nologo /W3 /WX /D_CRT_SECURE_NO_WARNINGS /I "$(cygpath -w "$inc")" "$(cygpath -w "$crate/tests/c/lifecycle.c")" "$(cygpath -w "$out/bugseesdk1.lib")" /Fe:lifecycle.exe || exit /b 1
if not exist lifecycle-data mkdir lifecycle-data
lifecycle.exe lifecycle-data || exit /b 1
BAT
  run_prog "smoke, load and lifecycle: built against the import library, resolve every export by name, load, use from threads, unload, unload after a start, stop under the loader lock, every call from every state" 'lifecycle: ok' cmd //c "$(cygpath -w "$work/smoke.bat")"
  # An interpreter loads the DLL at run time, launches and stops.
  if [ "$target" = "$(rustc -vV | sed -n 's/^host: //p')" ] && $py -c 'import sys' >/dev/null 2>&1; then
    mkdir -p "$work/py-data"
    run_prog "lifecycle: every call from every state, from Python, over the DLL" 'python lifecycle: ok' $py "$(cygpath -w "$crate/tests/hosts/lifecycle.py")" "$(cygpath -w "$out/bugseesdk1.dll")" "$(cygpath -w "$work/py-data")"
  else
    skip_host "lifecycle: from Python over the DLL (no native Python)"
  fi
}

check_static() {
  local obj="$out/libbugseesdk.o" names="$crate/bugsee.exports" work="$scratch/s"
  mkdir -p "$work/other/src"
  # Another Rust static library, which carries its own copy of std, in the same link.
  cat >"$work/other/Cargo.toml" <<'T'
[package]
name = "other"
version = "0.1.0"
edition = "2021"
[lib]
crate-type = ["staticlib"]
[workspace]
T
  cat >"$work/other/src/lib.rs" <<'T'
#[no_mangle]
pub extern "C" fn other_answer() -> i32 {
    let v: Vec<i32> = (0..4).collect();
    std::panic::catch_unwind(|| v.iter().sum::<i32>() + 36).unwrap_or(0)
}
T
  local other_flags=""
  case "$target" in *-musl*) other_flags="-C target-feature=-crt-static" ;; esac
  if ! (cd "$work/other" && RUSTFLAGS="$other_flags" CARGO_TARGET_DIR="$work/other/target" cargo build --release --target "$target" --offline -q 2>"$work/other.log"); then
    fail "static: another Rust static library builds"; sed 's/^/      /' "$work/other.log"; return
  fi
  local other="$work/other/target/$target/release/libother.a"
  cat >"$work/main.c" <<'T'
#include <stdio.h>
#include "bugsee.h"
int other_answer(void);
int main(void) {
  printf("static: %u %s %d\n", (unsigned)bugsee_abi_version(), bugsee_status_name(BUGSEE_STATUS_UNSUPPORTED), other_answer());
  return (bugsee_abi_version() == BUGSEE_ABI_VERSION && other_answer() == 42 && bugsee_stop() == BUGSEE_STATUS_NOOP) ? 0 : 1;
}
T
  local libs
  libs="$(cat "$out/native-libs.txt" 2>/dev/null || true)"
  [ -n "$libs" ] || libs="$(static_libs_default)"
  # shellcheck disable=SC2086
  run "static: links into a C program next to another Rust static library" $CC -std=c99 -Wall -Wextra -Werror -DBUGSEE_STATIC -I"$inc" ${CAPI_CFLAGS:-} $archflag -o "$work/main" "$work/main.c" "$obj" "$other" $libs
  [ -x "$work/main" ] && [ "$can_run" = 1 ] && run_prog "static: the program runs" 'static: 65536 UNSUPPORTED 42' "$work/main"
  # The smoke program, linked with the object only.
  # shellcheck disable=SC2086
  run "static: the smoke test links against the object" $CC -std=c99 -Wall -Wextra -Werror -DBUGSEE_STATIC -I"$inc" ${CAPI_CFLAGS:-} $archflag -o "$work/smoke_static" "$crate/tests/c/smoke.c" "$obj" $libs
  [ -x "$work/smoke_static" ] && [ "$can_run" = 1 ] && run_prog "static: the smoke test runs" 'smoke: ok' "$work/smoke_static"
  # A library that embeds the object does not export its symbols, not even the ones it never calls.
  case "$target" in
    *-apple-*) shflags=(-dynamiclib) ;;
    *) shflags=(-shared -fPIC) ;;
  esac
  # shellcheck disable=SC2086
  if $CC "${shflags[@]}" -std=c99 -DBUGSEE_STATIC -I"$inc" ${CAPI_CFLAGS:-} $archflag -o "$work/embed.lib" "$crate/tests/c/embed.c" "$obj" $libs 2>"$work/embed.log"; then
    case "$target" in
      *-apple-*) $NM -gU "$work/embed.lib" | awk '{print $3}' | sed 's/^_//' >"$work/embed_exports.txt" ;;
      *) $NM -D --defined-only "$work/embed.lib" | awk '{print $3}' | sed 's/@.*//' >"$work/embed_exports.txt" ;;
    esac
    if grep -q '^bugsee_' "$work/embed_exports.txt"; then
      fail "static: a library that embeds the object exports no bugsee_ symbol"; grep '^bugsee_' "$work/embed_exports.txt" | sed 's/^/      /'
    elif grep -qx 'embedder_abi' "$work/embed_exports.txt"; then
      pass "static: a library that embeds the object exports no bugsee_ symbol (only its own)"
    else
      fail "static: the embedding library exports its own function"
    fi
  else
    fail "static: a library can embed the object"; sed 's/^/      /' "$work/embed.log"
  fi
  # Only the export list is global in the object, and those are hidden.
  case "$target" in
    *-apple-*)
      # (nm tags a symbol "[no dead strip]" when an assembly object of a dependency lacks
      # subsections, which is no part of what is checked here.)
      $NM -m "$obj" | sed 's/ \[no dead strip\]//' >"$work/symbols.txt" || true
      grep -v '(undefined)' "$work/symbols.txt" | grep -E ' external ' | grep -v 'private external' >"$work/global.txt" || true
      grep -c 'private external _bugsee_' "$work/symbols.txt" >"$work/hidden_count.txt" || true
      grep ') private external ' "$work/symbols.txt" | grep -v ') private external _bugsee_' >>"$work/global.txt" || true
      # The object may be linked for as old a macOS as the library may.
      min_obj="$(otool -l "$obj" | awk '/LC_BUILD_VERSION/ {f=1} f && /minos/ {print $2; exit} /LC_VERSION_MIN_MACOSX/ {g=1} g && /version/ {print $2; exit}')"
      min_lib="$(otool -l "$lib" | awk '/LC_BUILD_VERSION/ {f=1} f && /minos/ {print $2; exit} /LC_VERSION_MIN_MACOSX/ {g=1} g && /version/ {print $2; exit}')"
      if [ -n "$min_obj" ] && [ "$min_obj" = "$min_lib" ]; then pass "static: the object records the same minimum macOS as the library ($min_obj)"; else fail "static: the object records the same minimum macOS as the library ($min_obj against $min_lib)"; fi ;;
    *)
      $NM --defined-only "$obj" | awk '$2 ~ /^[A-Z]$/ {print $3}' | sort >"$work/global.txt" || true
      $READELF -W -s "$obj" | awk '$5 == "GLOBAL" && $6 == "HIDDEN" && $7 != "UND" {print $8}' | sort >"$work/hidden.txt" || true ;;
  esac
  case "$target" in
    *-apple-*) if [ ! -s "$work/global.txt" ] && [ "$(cat "$work/hidden_count.txt")" = "$(wc -l <"$names" | tr -d ' ')" ]; then pass "static: the object has no global symbol but the hidden bugsee_ ones"; else fail "static: the object has no global symbol but the hidden bugsee_ ones"; head "$work/global.txt" || true; fi ;;
    *) if cmp -s "$work/global.txt" "$names" && cmp -s "$work/hidden.txt" "$names"; then pass "static: the object defines no global symbol but the bugsee_ ones, all hidden"; else fail "static: the object defines no global symbol but the bugsee_ ones, all hidden"; { diff "$work/global.txt" "$names" || true; } | head -5; fi ;;
  esac
}

static_libs_default() { case "$target" in *-apple-*) echo "-lSystem -lc -lm" ;; *-android*) echo "-ldl -lm -lc" ;; *-musl*) echo "-lc" ;; *) echo "-lgcc_s -lutil -lrt -lpthread -lm -ldl -lc" ;; esac; }

case "$mode" in
  source) check_source ;;
  artifacts) check_artifacts ;;
  all) "$root/scripts/capi-build.sh" --target "$target" ${out:+--out "$out"} >/dev/null; check_source; check_artifacts ;;
esac
if [ "$fails" -eq 0 ]; then echo "RESULT: PASS"; else echo "RESULT: FAIL ($fails)"; exit 1; fi
