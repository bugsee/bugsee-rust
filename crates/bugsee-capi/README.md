# bugsee-capi

The C interface of the Bugsee SDK, built as the library `libbugseesdk`.

| File | What it is |
|---|---|
| `include/bugsee.h` | The interface: every function, constant and rule a host relies on. Written by hand. |
| `include/bugsee.cdef.h` | The same declarations without macros, comments or includes, for loaders that parse C (PHP `FFI::cdef`, cffi). |
| `bugsee.exports` | The names the library exports, one per line, and nothing else. |

Every function of the header is defined here with the type the header declares.
Those that are not built yet answer `BUGSEE_STATUS_UNSUPPORTED`, and
`bugsee_has_capability` says so. No panic crosses the boundary.

Built so far: the options functions (`bugsee_options_new`, `_free`, the keyed
setters, `_set_json` and `_get`), `bugsee_last_error`, `bugsee_now_ms` and the
version and status calls. The options cannot be launched with yet. No capability is
claimed yet: `BUGSEE_CAP_OPTIONS_READBACK` waits until the options in effect can be
read back through `bugsee_get_info` as well.

Making or setting options keeps the library loaded for the rest of the process
(`RTLD_NODELETE`, or a pinned module on Windows): some hosts unload a library
behind the program's back, PHP's FFI among them.

## Relation to `bugsee-ffi`

`libbugseesdk` is the library that will replace `bugsee-ffi`, which is removed once this
one is complete. Many names are the same (`bugsee_launch`, `bugsee_options_new`,
`bugsee_flush` and others), but not all signatures are, so a program must never link or
load both. Until this library is complete, use `bugsee-ffi`: here most functions answer
`BUGSEE_STATUS_UNSUPPORTED`. `scripts/capi-check.sh` lists the shared names and fails if a
workspace crate depends on both.

## Building the library

Cargo builds an rlib for the Rust tests. The files that ship are made by one script,
which asks cargo for a static archive where it needs one; CI and local runs all use it:

```sh
scripts/capi-build.sh [--target TRIPLE] [--out DIR]
```

| Platform | Files | How the exports are limited |
|---|---|---|
| Linux | `libbugseesdk.so.1` (soname `libbugseesdk.so.1`), `libbugseesdk.o` | a version script: every function is in the node `BUGSEE_1.0` |
| Android | `libbugseesdk.so` (soname `libbugseesdk.so`), `libbugseesdk.o` | the same |
| macOS | `libbugseesdk.1.dylib` (install name `@rpath/libbugseesdk.1.dylib`), `libbugseesdk.o` | the cdylib exports what is defined with `#[no_mangle]`, which is the list |
| Windows | `bugseesdk1.dll`, `bugseesdk1.lib` | the same, with a `.def` that names the DLL |

`libbugseesdk.o` is the static artifact: one pre-linked object in which every
symbol except the `bugsee_*` functions is local (and those are hidden), so it can be
linked next to another Rust static library. Define `BUGSEE_STATIC` when using it.
There is no static library on Windows.

A program that links the static object also links the system libraries it needs,
which `capi-build.sh` writes to `native-libs.txt` beside the built files.

On ELF the shared library is not linked by rustc: rustc gives the linker a version
script of its own, which cannot be combined with one that names a version node, so
cargo builds the archive and the script links the objects it needs.

## Checking it

```sh
scripts/capi-check.sh source      # header, declaration file, export list, Rust signatures
scripts/capi-check.sh artifacts   # what the built files export, a C smoke test, the static object
```

On Linux and macOS `artifacts` also loads the library from Python (ctypes, and cffi
where installed) and, on Linux, from PHP's FFI, which checks that the library stays
loaded after PHP lets it go. The C program of `tests/c/load.c` checks the same on glibc and Windows; macOS and
musl keep a library with per-thread state whether or not it pins itself, so there the
check cannot fail. A host that is not installed is skipped, unless
`CAPI_REQUIRE_HOSTS=1`.

`source` needs a C compiler and `cbindgen`; the Rust definitions are compared with
the header by a C compiler, which rejects a function declared with two types.
