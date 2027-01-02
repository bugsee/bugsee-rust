#!/usr/bin/env bash
# Builds the files of the C interface that are shipped: the shared library and,
# on Linux, Android and macOS, the static object. CI, scripts/ci-macos.sh and
# local runs all build them here, so what is tested is what is shipped.
#
#   scripts/capi-build.sh [--target TRIPLE] [--out DIR] [--debug]
#
# Writes into DIR (default target/capi/TRIPLE):
#   Linux     libbugseesdk.so.1 (soname libbugseesdk.so.1, libbugseesdk.so links to it)
#   Android   libbugseesdk.so (soname libbugseesdk.so: an app bundles one copy)
#   macOS     libbugseesdk.1.dylib (install name @rpath/libbugseesdk.1.dylib)
#   Windows   bugseesdk1.dll and its import library bugseesdk1.lib
#   Linux, Android, macOS also: libbugseesdk.o, the static artifact
#   (one pre-linked object, every symbol but the bugsee_* ones local, those hidden)
# and prints the paths.
#
# How the exports are limited, per format:
#   ELF     a version script with the node BUGSEE_1.0. rustc passes a version script
#           of its own when it links a cdylib, and a named node cannot be combined with
#           it, so the shared library is not linked by rustc: cargo builds a static
#           archive, and this script links the used objects into one object and then
#           links that into the library with the version script.
#   Mach-O  rustc's own exported-symbols list already names exactly the bugsee_*
#           functions, so the shared library is rustc's cdylib, given its install name.
#   PE      rustc's cdylib, linked against the .def of the crate.
# Environment: CC (default cc), NM/OBJCOPY (default the ones on PATH; the
# Android build uses the NDK's llvm tools next to CC), CARGO_TARGET_DIR.
set -euo pipefail
unset CDPATH
root="$(cd "$(dirname "$0")/.." && pwd)"
crate="$root/crates/bugsee-capi"
# shellcheck source=scripts/capi-common.sh
. "$root/scripts/capi-common.sh"

target=""
out=""
profile=release
while [ $# -gt 0 ]; do
  case "$1" in
    --target) target="$2"; shift ;;
    --out) out="$2"; shift ;;
    --debug) profile=debug ;;
    -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d;s/^# \{0,1\}//'; exit 0 ;;
    *) echo "usage: $0 [--target TRIPLE] [--out DIR] [--debug]" >&2; exit 2 ;;
  esac
  shift
done
[ -n "$target" ] || target="$(rustc -vV | sed -n 's/^host: //p')"
tdir="$(capi_target_dir "$root")"
[ -n "$out" ] || out="$tdir/capi/$target"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
tmp="$out/work"
rm -rf "$tmp"; mkdir -p "$tmp"

case "$target" in
  *-windows-msvc) kind=pe ;;
  *-apple-darwin) kind=macho ;;
  *-android*) kind=android ;;
  *-linux-gnu*|*-linux-musl*) kind=elf ;;
  *) echo "error: $target is not a target this script builds for (Linux, Android, macOS, Windows MSVC)" >&2; exit 2 ;;
esac
cargo_profile="--release"; [ "$profile" = debug ] && cargo_profile=""
pdir=release; [ "$profile" = debug ] && pdir=debug

names="$crate/bugsee.exports"
[ "$(wc -l <"$names")" -gt 0 ] || { echo "error: $names is empty" >&2; exit 1; }
CC="${CC:-cc}"
# Apple: the architecture of the target, which is not always the machine's.
archflag=""
# and the oldest macOS the object may be linked for (rustc's own default for the target),
# which the object records and a host that targets an older one would otherwise be warned of.
macos_min="${MACOSX_DEPLOYMENT_TARGET:-}"
case "$target" in
  aarch64-apple-*) archflag="-arch arm64"; macos_min="${macos_min:-11.0}" ;;
  x86_64-apple-*) archflag="-arch x86_64"; macos_min="${macos_min:-10.12}" ;;
esac
# The C and assembly of dependencies are built for the same minimum as the Rust code: the C
# compiler would otherwise build them for the macOS of the machine.
[ -z "$macos_min" ] || export MACOSX_DEPLOYMENT_TARGET="$macos_min"

# --- PE -------------------------------------------------------------------------
# rustc's cdylib already exports exactly the #[no_mangle] functions, so the shared
# library is that cdylib. The .def gives the DLL its name, which the import library
# records, and lists the exports a second time as the source the check compares.
# There is no static library on Windows.
if [ "$kind" = pe ]; then
  cd "$root"
  {
    echo "LIBRARY bugseesdk1"
    echo "EXPORTS"
    sed 's/^/    /' "$names"
  } >"$out/bugseesdk1.def"
  def_arg="$out/bugseesdk1.def"
  case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) def_arg="$(cygpath -w "$out/bugseesdk1.def")" ;; esac
  MSYS2_ARG_CONV_EXCL='*' cargo rustc -p bugsee-capi --lib --crate-type cdylib $cargo_profile --target "$target" --locked \
    -- -C "link-arg=/DEF:$def_arg" -C link-arg=/IGNORE:4070
  cp "$tdir/$target/$pdir/bugsee_capi.dll" "$out/bugseesdk1.dll"
  cp "$tdir/$target/$pdir/bugsee_capi.dll.lib" "$out/bugseesdk1.lib"
  rm -rf "$tmp"
  echo "$out"
  exit 0
fi

# The static archive of the crate and everything it uses, and the system libraries
# rustc says it needs.
cd "$root"
build_log="$tmp/rustc.log"
# musl: the library is loaded by a dynamic C runtime, so the code is built for one (rustc
# defaults to a static runtime on musl, and its unwinder with it).
rustc_args=(--print native-static-libs)
case "$target" in *-musl*) rustc_args=(-C target-feature=-crt-static "${rustc_args[@]}") ;; esac
cargo rustc --color never -p bugsee-capi --lib --crate-type staticlib $cargo_profile --target "$target" --locked \
  -- "${rustc_args[@]}" 2>"$build_log" || { cat "$build_log" >&2; exit 1; }
cat "$build_log" >&2
archive="$tdir/$target/$pdir/libbugsee_capi.a"
[ -f "$archive" ] || archive="$tdir/$pdir/libbugsee_capi.a"
[ -f "$archive" ] || { echo "error: no static archive built" >&2; exit 1; }
# (CARGO_TERM_COLOR=always, as CI sets it, puts escape sequences into the log; --color never below
# avoids them, and the sed is for a cargo that colours anyway)
native_libs="$(sed -n 's/.*native-static-libs: //p' "$build_log" | sed $'s/\x1b\\[[0-9;]*m//g' | tail -1)"
undef=()
if [ "$kind" = macho ]; then prefix=_; else prefix=""; fi
while read -r n; do undef+=("-Wl,-u,$prefix$n"); done <"$names"

nm_tool="${NM:-nm}"
defined_globals() { # object -> names of the defined global symbols, one per line, no prefix
  "$nm_tool" -g --defined-only "$1" 2>/dev/null | awk 'NF >= 3 && $2 !~ /^[Uw]$/ {print $3}' | sed "s/^$prefix//"
}

case "$kind" in
  elf|android)
    ldflags="${LDFLAGS:-}"
    # 1. The objects the exports need, in one object.
    $CC -r -nostdlib -o "$tmp/pre.o" $ldflags "${undef[@]}" "$archive"
    # 2. The shared library, with the version script.
    {
      echo "BUGSEE_1.0 {"; echo "  global:"; sed 's/$/;/;s/^/    /' "$names"; echo "  local:"; echo "    *;"; echo "};"
    } >"$tmp/bugsee.map"
    # Android 15 and later need native libraries aligned for 16 KB pages.
    page_size=""; [ "$kind" = android ] && page_size="-Wl,-z,max-page-size=16384"
    if [ "$kind" = android ]; then soname=libbugseesdk.so; file=libbugseesdk.so; else soname=libbugseesdk.so.1; file=libbugseesdk.so.1; fi
    # shellcheck disable=SC2086
    $CC -shared -o "$out/$file" "$tmp/pre.o" $ldflags $native_libs \
      -Wl,--version-script="$tmp/bugsee.map" -Wl,-soname,"$soname" \
      -Wl,--gc-sections -Wl,-z,defs $page_size -Wl,-z,relro,-z,now -Wl,-z,noexecstack -Wl,--strip-debug
    [ "$file" = libbugseesdk.so ] || ln -sf "$file" "$out/libbugseesdk.so"
    # 3. The static object: every symbol but bugsee_* local, those hidden.
    objcopy_tool="${OBJCOPY:-objcopy}"
    sed 's/^/.hidden /' "$names" >"$tmp/hide.s"
    $CC -c -x assembler -o "$tmp/hide.o" "$tmp/hide.s"
    $CC -r -nostdlib -o "$tmp/merged.o" $ldflags "$tmp/pre.o" "$tmp/hide.o"
    defined_globals "$tmp/merged.o" | grep -vxFf "$names" >"$tmp/localise.txt" || true
    # The symbols are renamed as well as made local: an ELF linker merges COMDAT groups
    # of different objects by the name of the group's symbol, local or not, and the other
    # Rust library's references to its own copy would then find a copy they cannot see.
    sed 's/.*/& bugseesdk.local.&/' "$tmp/localise.txt" >"$tmp/rename.txt"
    sed 's/.*/bugseesdk.local.&/' "$tmp/localise.txt" >"$tmp/localise_new.txt"
    "$objcopy_tool" --strip-debug --redefine-syms="$tmp/rename.txt" "$tmp/merged.o" "$tmp/renamed.o"
    "$objcopy_tool" --localize-symbols="$tmp/localise_new.txt" "$tmp/renamed.o" "$out/libbugseesdk.o"
    ;;
  macho)
    # Shared: rustc's cdylib. Its exported-symbols list is the list of #[no_mangle]
    # functions, which is the export list; the script only gives it its name.
    cargo rustc -p bugsee-capi --lib --crate-type cdylib $cargo_profile --target "$target" --locked \
      -- -C link-arg=-Wl,-install_name,@rpath/libbugseesdk.1.dylib \
         -C link-arg=-Wl,-compatibility_version,1.0.0 -C link-arg=-Wl,-current_version,1.0.0
    dylib="$tdir/$target/$pdir/libbugsee_capi.dylib"
    [ -f "$dylib" ] || dylib="$tdir/$pdir/libbugsee_capi.dylib"
    cp "$dylib" "$out/libbugseesdk.1.dylib"
    ln -sf libbugseesdk.1.dylib "$out/libbugseesdk.dylib"
    # Static: one object. Pass 1 makes every symbol but bugsee_* local; pass 2
    # marks the bugsee_* ones private extern and keeps them so, which is what the
    # linker of the embedding image turns into local symbols.
    macos_sdk="$(xcrun --show-sdk-version 2>/dev/null || echo "$macos_min")"
    pv="-platform_version macos $macos_min $macos_sdk"
    $CC $archflag -mmacosx-version-min="$macos_min" -r -nostdlib -o "$tmp/pre.o" "${undef[@]}" "$archive"
    defined_globals "$tmp/pre.o" | grep -vxFf "$names" | sed 's/^/_/' >"$tmp/localise.txt" || true
    ld -arch "${archflag#-arch }" $pv -r -S -o "$tmp/local.o" "$tmp/pre.o" -unexported_symbols_list "$tmp/localise.txt"
    sed 's/^/_/' "$names" >"$tmp/hide.txt"
    ld -arch "${archflag#-arch }" $pv -r -o "$out/libbugseesdk.o" "$tmp/local.o" -unexported_symbols_list "$tmp/hide.txt" -keep_private_externs
    ;;
esac
printf '%s\n' "$native_libs" >"$out/native-libs.txt"
rm -rf "$tmp"
echo "$out"
