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

On ELF the shared library is not linked by rustc: rustc gives the linker a version
script of its own, which cannot be combined with one that names a version node, so
cargo builds the archive and the script links the objects it needs.

## Old distributions (glibc)

A Linux library needs the glibc symbol versions it was linked against, and does not
load on an older glibc. The glibc build that ships therefore comes from an old system,
with glibc 2.17 as the baseline (x86_64 and aarch64):

```sh
scripts/capi-glibc.sh build [--arch x86_64|aarch64]   # needs Docker
```

It builds in a manylinux2014 image pinned by digest, fails if the library needs a
version above `GLIBC_2.17` (`scripts/capi-glibc-check.sh`), and loads and calls it on
an old and a current distribution. The files are in `target/capi-glibc/<target>`.
`capi-build.sh` on a current system makes files for that system and newer ones only.
A program that links `libbugseesdk.o` gets its versions from where it is linked. The
musl build has no such requirement.

Before glibc 2.18 a thread that has used the library would crash when it ends after
the library was unloaded, so on such a system the library keeps itself loaded from
the first call that leaves per-thread state. The header asks a host not to unload it
after a call that returns a status in any case.

## Checking it

```sh
scripts/capi-check.sh source      # header, declaration file, export list, Rust signatures
scripts/capi-check.sh artifacts   # what the built files export, a C smoke test, the static object
```

`source` needs a C compiler and `cbindgen`; the Rust definitions are compared with
the header by a C compiler, which rejects a function declared with two types.
