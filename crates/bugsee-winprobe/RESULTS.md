# Windows probes: results

What the C interface expects of Windows, tried in this tree before the code that
relies on it is written. The probes are the tests of this crate; they print what
they saw (`cargo test -p bugsee-winprobe -- --nocapture`). Run on Windows 11
x86_64 with MSVC (Rust 1.97.1 and 1.101.0), and in CI also as a 32-bit (x86)
build, where every row but the interpreter's held too (no 32-bit Python there).
Nothing here changes the SDK.

| Question | Result | What was seen |
|---|---|---|
| Can the crash-time write be done relative to a directory handle, with no heap allocation and no lock? | Yes | The writing thread enters `NtQueryInformationFile`, `NtQueryVolumeInformationFile` (the check that the handle still names the same directory), `NtCreateFile`, `NtWriteFile`, `NtSetInformationFile` and `NtClose`, and none of the watched heap or lock functions. It finishes while another thread holds the process heap lock and the loader lock (`LdrLockLoaderLock`). |
| Do the Win32 calls do the same? | No | A `CreateFileW`, write, `MoveFileExW` sequence allocates and frees on the process heap and was seen to try its critical sections; with the heap lock held it never returns. |
| Does a DLL that pins itself survive `FreeLibrary`? | Yes | With `GET_MODULE_HANDLE_EX_FLAG_PIN` it stays loaded and keeps its state across three load and free rounds of a C host; without it, it is unloaded each time. Crash capture armed by an early start still works after `FreeLibrary`. |
| What do the abort, invalid-parameter and pure-call hooks cover? | Hosts that share the DLL's C runtime | A `/MD` host: `abort`, `raise(SIGABRT)`, an invalid parameter and a pure-call (`_purecall` called directly) are all captured. A `/MT` host: none of the four is; an access violation is. |
| Do the exception filter and the vectored handler of an early start work under a C host, and its watchdog thread start? | Yes | Captured: an access violation on the main thread and on a thread that was running before the DLL was loaded, a stack overflow on the main thread, a heap corruption (double free). An access violation is not captured once the host replaces the unhandled-exception filter. The early start adds one thread running the DLL's code; a second early start adds none; the thread stays after a stop. |
| Does the library load and unload under an interpreter host? | Yes | Python 3.12: 100 load and free rounds before any SDK call leave nothing loaded; pinned and armed, the interpreter exits with status 0; `os.abort()` is captured; a fault `ctypes` turns into `OSError` is not recorded. |
| What waits for the loader lock, which `DllMain` runs under? | New threads | An early start and a pin do not wait for a loader lock another thread holds, but no new thread starts until it is released, so nothing that waits for an SDK thread may run under it. No call was made from a real `DllMain`. |
| Does the 32-bit DLL export the C interface under undecorated names? | Yes | In CI, the export table and the import library of the 32-bit build list exactly the names of `bugsee.exports`, and a C program built against the import library resolves them all. |

## Limits seen on the way

- A DLL that is unloaded while armed and not pinned takes the crash capture with
  it: the next fault was seen to end the process unrecorded. An early start on its own does
  not pin the module today.
- A stop does not end the SDK's thread: it stays parked inside the DLL. Once it
  is parked, a stop followed by `FreeLibrary` was harmless: the host, which had
  installed no handler over the SDK's, then exited or faulted as it would
  without the SDK. Unloading at once is not safe: in 32-bit runs the host now
  and then died of an access violation, and the one such run that was traced
  was another thread executing an address where the DLL had been (1 run of
  100). That it is the SDK's thread, which had not yet run its way to the wait,
  fits but is not proven. A host that had chained to the SDK's handlers would
  be left calling code that is gone; that was not tried.

## Not tried

A 32-bit interpreter host, an early start inside a `DllMain` or while another
thread is inside one, the crash-time write refusing a handle that no longer names
its directory, a PHP host (the C host stands in for its load
and free rounds), a host on `msvcrt.dll` or built with MinGW, ARM64, the crash-time write on anything but a
local NTFS directory or over a file another process holds open, the clock and thread-id reads of the
crash-time write, the watchdog actually ending a handler that hangs.
