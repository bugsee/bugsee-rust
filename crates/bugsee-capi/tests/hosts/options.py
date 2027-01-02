"""Python hosts set options through the built library: ctypes, and cffi where it
is installed (with BUGSEE_REQUIRE_CFFI set, its absence is a failure).

Usage: python3 options.py LIBRARY CDEF_FILE
"""
import ctypes
import json
import os
import sys

library, cdef_file = sys.argv[1], sys.argv[2]

ABI = 0x00010000
NTS = ctypes.c_size_t(-1).value
OK, DEGRADED, TRUNCATED = 0, 5, 7
INVALID_ARGUMENT, ABI_MISMATCH, UNSUPPORTED, UNKNOWN_KEY, TYPE_MISMATCH = -1, -4, -5, -6, -7
P = b"com.bugsee.option."


def check(what, got, want):
    if got != want:
        sys.exit(f"FAIL {what}: got {got!r}, want {want!r}")


def with_ctypes():
    lib = ctypes.CDLL(library)
    i32, i64, u32, sz = ctypes.c_int32, ctypes.c_int64, ctypes.c_uint32, ctypes.c_size_t
    cp, vp = ctypes.c_char_p, ctypes.c_void_p

    def bind(name, restype, *argtypes):
        fn = getattr(lib, name)
        fn.restype, fn.argtypes = restype, argtypes
        return fn

    new = bind("bugsee_options_new", i32, u32, ctypes.POINTER(vp))
    free = bind("bugsee_options_free", None, vp)
    set_string = bind("bugsee_options_set_string", i32, vp, cp, sz, cp, sz)
    set_bool = bind("bugsee_options_set_bool", i32, vp, cp, sz, i32)
    set_int = bind("bugsee_options_set_int", i32, vp, cp, sz, i64)
    set_double = bind("bugsee_options_set_double", i32, vp, cp, sz, ctypes.c_double)
    set_json = bind("bugsee_options_set_json", i32, vp, cp, sz, ctypes.POINTER(u32))
    get = bind("bugsee_options_get", i32, vp, cp, sz, vp, sz, ctypes.POINTER(sz))
    last_error = bind("bugsee_last_error", sz, vp, sz)

    def error():
        buf = ctypes.create_string_buffer(512)
        last_error(buf, len(buf))
        return buf.value.decode()

    options = vp()
    check("another major", new(0x00020000, ctypes.byref(options)), ABI_MISMATCH)
    check("no handle", options.value, None)
    check("a newer minor", new(ABI + 7, ctypes.byref(options)), OK)
    free(options)
    check("new", new(ABI, ctypes.byref(options)), OK)

    def read(key):
        need = sz()
        status = get(options, key, len(key), None, 0, ctypes.byref(need))
        if status < 0:
            return status
        buf = ctypes.create_string_buffer(need.value + 1)
        check("get", get(options, key, len(key), buf, len(buf), ctypes.byref(need)), OK)
        return json.loads(buf.value)

    # Lengths, not terminators: the bytes after them are not read.
    token = b"com.bugsee.option.config.app-tokenXXXX"
    check("string", set_string(options, token, len(token) - 4, b"abc\xffd\0eXXXX", 7), OK)
    check("read string", read(P + b"config.app-token"), "abc\ufffdd\ufffde")
    check("nts", set_string(options, P + b"config.app-version", NTS, b"1.0", NTS), OK)
    check("read nts", read(P + b"config.app-version"), "1.0")
    check("reset", set_string(options, P + b"config.app-version", NTS, None, NTS), OK)
    check("read reset", read(P + b"config.app-version"), None)
    check("bool", set_bool(options, P + b"config.scrubbing", NTS, 0), OK)
    check("read bool", read(P + b"config.scrubbing"), False)
    big = 2**40
    check("int", set_int(options, P + b"config.max-capture-bytes", NTS, big), OK)
    check("read int", read(P + b"config.max-capture-bytes"), big)
    check("double", set_double(options, P + b"config.sample-rate", NTS, 0.25), OK)
    check("read double", read(P + b"config.sample-rate"), 0.25)
    check("nan", set_double(options, P + b"config.sample-rate", NTS, float("nan")), INVALID_ARGUMENT)
    check("unknown", set_bool(options, P + b"nope", NTS, 1), UNKNOWN_KEY)
    check("names the key", "com.bugsee.option.nope" in error(), True)
    check("type", set_int(options, P + b"config.app-token", NTS, 1), TYPE_MISMATCH)
    check("planned", set_int(options, P + b"config.max-data-size", NTS, 1), UNSUPPORTED)
    check("null handle", set_bool(None, P + b"config.scrubbing", NTS, 1), INVALID_ARGUMENT)

    # What json.dumps writes for a file name that is not UTF-8.
    document = json.dumps({
        "com.bugsee.option.config.app-build": b"a\xff".decode("utf-8", "surrogateescape"),
        "com.bugsee.option.config.duration": 30.0,
        "com.bugsee.option.later": {"x": [1]},
    }).encode()
    skipped = u32(99)
    check("json", set_json(options, document, len(document), ctypes.byref(skipped)), DEGRADED)
    check("skipped", skipped.value, 1)
    check("json names", "com.bugsee.option.later" in error(), True)
    check("json string", read(P + b"config.app-build"), "a\ufffd")
    check("json int", read(P + b"config.duration"), 30)
    check("not an object", set_json(options, b"[1]", 3, ctypes.byref(skipped)), INVALID_ARGUMENT)
    check("nothing skipped", skipped.value, 0)

    small = ctypes.create_string_buffer(4)
    need = sz()
    key = P + b"config.app-token"
    check("truncated", get(options, key, len(key), small, 4, ctypes.byref(need)), TRUNCATED)
    check("cut", small.value, b'"ab')
    free(options)
    free(None)
    print("python ctypes: ok")


def with_cffi():
    try:
        import cffi
    except ImportError:
        if os.environ.get("BUGSEE_REQUIRE_CFFI"):
            sys.exit("FAIL cffi is required and not installed")
        print("python cffi: not installed, skipped")
        return
    ffi = cffi.FFI()
    with open(cdef_file, encoding="ascii") as f:
        ffi.cdef(f.read())
    lib = ffi.dlopen(library)
    out = ffi.new("BugseeOptions **")
    check("cffi new", lib.bugsee_options_new(lib.BUGSEE_ABI_VERSION, out), OK)
    options = out[0]
    key = b"com.bugsee.option.config.data-dir"
    check("cffi set", lib.bugsee_options_set_string(options, key, len(key), b"/tmp/x", 6), OK)
    document = b'{"com.bugsee.option.capture.crash-signals": 63}'
    skipped = ffi.new("uint32_t *")
    check("cffi json", lib.bugsee_options_set_json(options, document, len(document), skipped), OK)
    buf, need = ffi.new("char[64]"), ffi.new("size_t *")
    check("cffi get", lib.bugsee_options_get(options, key, len(key), buf, 64, need), OK)
    check("cffi value", json.loads(ffi.string(buf)), "/tmp/x")
    lib.bugsee_options_free(options)
    print("python cffi: ok")


with_ctypes()
with_cffi()
