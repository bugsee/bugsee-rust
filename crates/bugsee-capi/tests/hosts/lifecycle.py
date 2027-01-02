"""A Python host drives the lifecycle table of the header through ctypes: every
call from every state, LAUNCHING and STOPPING reached from a second thread.

The library is loaded at run time, as an interpreter loads it (on Windows, a DLL
under a process that was not built against it).

Usage: python3 lifecycle.py LIBRARY DATA_DIR
"""
import ctypes
import json
import os
import sys
import threading
import time

library, data_dir = sys.argv[1], sys.argv[2]

ABI = 0x00010000
NTS = ctypes.c_size_t(-1).value
OK, NOT_LAUNCHED, NOOP, ALREADY_LAUNCHED, DEGRADED, TRUNCATED = 0, 1, 2, 3, 5, 7
INVALID_ARGUMENT, INVALID_STATE, UNSUPPORTED, LIMIT_EXCEEDED = -1, -3, -5, -8
STOPPED, LAUNCHING, LAUNCHED, STOPPING, EARLY, ENDED = range(6)
TEXT, JSON = 1, 2
VERSION, BUILD, DATA_DIR, USER, STATS, HOST = 1, 2, 3, 6, 10, 11
DISK, CRASH_RECOVERY = 1, 4
P = b"com.bugsee.option."

lib = ctypes.CDLL(library)
i32, u32, sz = ctypes.c_int32, ctypes.c_uint32, ctypes.c_size_t
cp, vp = ctypes.c_char_p, ctypes.c_void_p


def bind(name, restype, *argtypes):
    fn = getattr(lib, "bugsee_" + name)
    fn.restype, fn.argtypes = restype, argtypes
    return fn


new = bind("options_new", i32, u32, ctypes.POINTER(vp))
free = bind("options_free", None, vp)
set_string = bind("options_set_string", i32, vp, cp, sz, cp, sz)
launch_ = bind("launch", i32, vp)
early_ = bind("start_early", i32, vp)
stop = bind("stop", i32)
flush = bind("flush", i32, u32)
shutdown = bind("shutdown", i32, u32)
state = bind("state", i32)
pause = bind("pause", i32)
resume = bind("resume", i32)
storage_ = bind("storage_status", i32, ctypes.POINTER(u32))
set_user = bind("set_user_identifier", i32, cp, sz)
set_attribute_ = bind("set_attribute", i32, cp, sz, cp, sz, i32)
clear_attribute_ = bind("clear_attribute", i32, cp, sz)
clear_attributes = bind("clear_attributes", i32)
get_info = bind("get_info", i32, i32, vp, sz, ctypes.POINTER(sz))
has_capability = bind("has_capability", i32, i32)
last_error = bind("last_error", sz, vp, sz)


def check(what, got, *want):
    if got not in want:
        buf = ctypes.create_string_buffer(512)
        last_error(buf, len(buf))
        sys.exit(
            f"FAIL {what}: got {got!r}, want one of {want!r} "
            f"(state {state()}; last error: {buf.value.decode(errors='replace')})"
        )


options = vp()
check("options", new(ABI, ctypes.byref(options)), OK)


def option(key, value):
    check(key, set_string(options, P + key.encode(), NTS, value, NTS), OK)


def launch():
    return launch_(options)


def early():
    return early_(options)


def set_attribute(key, value, kind=TEXT):
    return set_attribute_(key, len(key), value, len(value), kind)


def clear_attribute(key):
    return clear_attribute_(key, len(key))


def info(what):
    need = sz()
    status = get_info(what, None, 0, ctypes.byref(need))
    if status not in (OK, TRUNCATED):
        return status, ""
    buf = ctypes.create_string_buffer(need.value + 1)
    status = get_info(what, buf, len(buf), ctypes.byref(need))
    return status, buf.value.decode()


def storage(status, bits):
    flags = u32(77)
    check("storage status", storage_(ctypes.byref(flags)), status)
    check("storage bits", flags.value, bits)


def always():
    check("version", info(VERSION)[0], OK)
    check("build", info(BUILD)[0], OK)
    status, stats = info(STATS)
    check("stats", status, OK)
    check("stats members", sorted(json.loads(stats)), ["queue_size", "reports_suppressed"])
    for unknown in (0, 4, 5, 7, 8, 9, 99):
        check(f"information {unknown}", info(unknown)[0], UNSUPPORTED)
    check("launch(NULL)", launch_(None), INVALID_ARGUMENT)
    check("start_early(NULL)", early_(None), INVALID_ARGUMENT)
    check("set", set_attribute(b"always", b"1"), OK)
    check("user", set_user(b"someone", NTS), OK)
    check("user read back", info(USER), (OK, "someone"))


def stopped():
    check("state", state(), STOPPED)
    always()
    check("flush", flush(10), NOT_LAUNCHED)
    check("shutdown", shutdown(10), NOT_LAUNCHED)
    check("stop", stop(), NOOP)
    check("pause", pause(), NOT_LAUNCHED)
    check("resume", resume(), NOT_LAUNCHED)
    storage(NOT_LAUNCHED, 0)
    check("data dir", info(DATA_DIR)[0], NOT_LAUNCHED)
    check("host", info(HOST)[0], NOT_LAUNCHED)
    check("clear while nothing is armed", clear_attribute(b"never set"), OK)


def armed():
    storage(OK, DISK | CRASH_RECOVERY)
    check("data dir", info(DATA_DIR)[0], OK)
    status, host = info(HOST)
    check("host", status, OK)
    check("host members", json.loads(host), {"language": "python"})
    check("set", set_attribute(b"armed", b"[1,2]", JSON), OK)
    check("clear", clear_attribute(b"armed"), OK)
    check("clear again", clear_attribute(b"armed"), NOOP)


def in_early():
    check("state", state(), EARLY)
    always()
    armed()
    check("start_early", early(), NOOP)
    check("flush", flush(10), NOT_LAUNCHED)
    check("pause", pause(), NOT_LAUNCHED)
    check("resume", resume(), NOT_LAUNCHED)


def in_launched():
    check("state", state(), LAUNCHED)
    always()
    armed()
    check("launch again", launch(), ALREADY_LAUNCHED)
    check("start_early", early(), NOOP)
    check("pause", pause(), OK)
    check("pause again", pause(), NOOP)
    check("set while paused", set_attribute(b"paused", b"x"), OK)
    check("resume", resume(), OK)
    check("resume again", resume(), NOOP)
    check("flush", flush(10000), OK)


def in_ended():
    check("state", state(), ENDED)
    always()
    armed()
    check("start_early", early(), NOOP)
    check("flush", flush(10), NOT_LAUNCHED)
    check("shutdown", shutdown(10), NOT_LAUNCHED)
    check("pause", pause(), NOT_LAUNCHED)
    check("resume", resume(), NOT_LAUNCHED)


def limits():
    check("clear all", clear_attributes(), OK)
    check("a value too long", set_attribute(b"big", b"x" * 1025), LIMIT_EXCEEDED)
    check("a value that fits", set_attribute(b"big", b"x" * 1024), OK)
    check("clear all", clear_attributes(), OK)
    statuses = [set_attribute(b"k%04d" % i, b"x" * 1024) for i in range(26)]
    check("the total", statuses, [OK] * 24 + [LIMIT_EXCEEDED] * 2)
    check("clear all", clear_attributes(), OK)
    check("no key", set_attribute(b"", b"x"), INVALID_ARGUMENT)
    check("no type", set_attribute(b"k", b"x", 0), INVALID_ARGUMENT)
    check("not JSON", set_attribute(b"k", b"{", JSON), DEGRADED)
    check("no user", set_user(None, 0), OK)


def settled_states():
    stopped()
    check("early", early(), OK)
    in_early()
    check("stop an early start", stop(), OK)
    stopped()
    check("early", early(), OK)
    check("shut an early start down", shutdown(5000), OK)
    in_ended()
    check("disarm", stop(), OK)
    check("early", early(), OK)
    check("launch from early", launch(), OK)
    in_launched()
    limits()
    check("stop", stop(), OK)
    stopped()
    check("launch", launch(), OK)
    check("shutdown", shutdown(5000), OK)
    in_ended()
    check("launch from ended", launch(), OK)
    in_launched()
    check("shutdown", shutdown(5000), OK)
    check("disarm", stop(), OK)
    stopped()


def race(transition, before, during, call):
    """Starts `transition` on another thread and makes `call` once `during` is
    seen. Returns (seen, the call's result, the transition's)."""
    result = []
    thread = threading.Thread(target=lambda: result.append(transition()), daemon=True)
    # The transition is short: the watching thread has to get its turns.
    sys.setswitchinterval(0.00001)
    thread.start()
    deadline = time.monotonic() + 30
    now = state()
    while now == before and thread.is_alive() and time.monotonic() < deadline:
        now = state()
    got = call() if now == during else None
    thread.join(60)
    if thread.is_alive() or not result:
        sys.exit("FAIL the transition did not end")
    return now == during, got, result[0]


raced = []


def scope():
    storage_(ctypes.byref(u32()))
    info(HOST)
    raced.append(f"raced{len(raced)}")
    return set_attribute(raced[-1].encode(), b"x")


def kept():
    """A change made during a transition is not lost: a launch has it."""
    check("launch", launch(), OK)
    with open(os.path.join(data_dir, "host_scope.bgsfile"), "rb") as file:
        keys = [key for key, _ in json.load(file)["attributes"]]
    check("the raced change is kept", raced[-1] in keys, True)
    check("clear all", clear_attributes(), OK)
    check("stop", stop(), OK)


CALLS = {
    "stop": stop,
    "launch": launch,
    "start_early": early,
    "shutdown": lambda: shutdown(5000),
    "flush": lambda: flush(5000),
    "pause": pause,
    "scope": scope,
}


def during_launching():
    for name, call in CALLS.items():
        seen = noted = 0
        for _ in range(3000):
            if seen >= 3 and (name != "stop" or noted >= 3):
                break
            hit, got, launched = race(launch, STOPPED, LAUNCHING, call)
            if not hit:
                check("launch", launched, OK)
                stop()
                continue
            seen += 1
            after = state()
            if name == "stop":
                check("stop during a launch", got, OK)
                check("the launch", launched, OK, INVALID_STATE)
                noted += launched == INVALID_STATE
                check("after", after, STOPPED)
            elif name == "shutdown":
                check("shutdown during a launch", got, OK)
                check("the launch", launched, OK, INVALID_STATE)
                check("after", after, ENDED)
            else:
                want = {
                    "launch": (ALREADY_LAUNCHED,),
                    "start_early": (NOOP,),
                    "flush": (NOT_LAUNCHED, OK),
                    "pause": (NOT_LAUNCHED, OK),
                    "scope": (OK,),
                }[name]
                check(f"{name} during a launch", got, *want)
                check("the launch", launched, OK)
                check("after", after, LAUNCHED)
            stop()
            check("stopped", state(), STOPPED)
            if name == "scope":
                kept()
        print(f"python lifecycle: {name} during LAUNCHING: seen {seen}, noted {noted}")
        check(f"{name}: LAUNCHING was seen", seen > 0, True)
        if name == "stop":
            check("a stop was noted by a launch", noted > 0, True)


def during_stopping():
    for name, call in CALLS.items():
        seen = 0
        for _ in range(3000):
            if seen >= 3:
                break
            check("launch", launch(), OK)
            hit, got, stopped_status = race(stop, LAUNCHED, STOPPING, call)
            check("the stop", stopped_status, OK)
            if not hit:
                continue
            seen += 1
            after = state()
            if name in ("launch", "start_early"):
                check(f"{name} during a stop", got, INVALID_STATE, OK)
                taken = LAUNCHED if name == "launch" else EARLY
                check("after", after, taken if got == OK else STOPPED)
            else:
                want = {"stop": NOOP, "scope": OK}.get(name, NOT_LAUNCHED)
                check(f"{name} during a stop", got, want)
                check("after", after, STOPPED)
            stop()
            check("stopped", state(), STOPPED)
            if name == "scope":
                kept()
        print(f"python lifecycle: {name} during STOPPING: seen {seen}")
        check(f"{name}: STOPPING was seen", seen > 0, True)


check("capabilities", [c for c in range(-1, 40) if has_capability(c)], [1, 3, 31])
check("no token", launch(), INVALID_ARGUMENT)
option("config.app-token", b"test-token")
# Nothing listens there: no test talks to a server.
option("config.endpoint", b"http://127.0.0.1:9")
option("config.data-dir", data_dir.encode("utf-8", "surrogatepass"))
option("host.language", b"python")
settled_states()
during_launching()
during_stopping()
free(options)
print("python lifecycle: ok")
