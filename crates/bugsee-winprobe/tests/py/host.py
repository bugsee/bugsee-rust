"""An interpreter host of the probe DLL. Usage: host.py DLL DATA_DIR CASE"""

import ctypes
import os
import sys
from ctypes import wintypes

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.GetModuleHandleW.restype = wintypes.HMODULE
kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
kernel32.FreeLibrary.argtypes = [wintypes.HMODULE]
kernel32.SetErrorMode(0x0001 | 0x0002)


def load(path):
    dll = ctypes.CDLL(path)
    dll.wp_start_early.argtypes = [ctypes.c_wchar_p]
    return dll


def main():
    path, data, case = sys.argv[1:4]
    if case == "cycles":
        for _ in range(100):
            dll = load(path)
            assert dll.wp_count() == 1, "the module was not unloaded before"
            kernel32.FreeLibrary(dll._handle)
            assert not kernel32.GetModuleHandleW(path), "still loaded"
        print("cycles done")
        return
    dll = load(path)
    assert dll.wp_pin() != 0
    assert dll.wp_start_early(data) == 1
    if case == "free_and_exit":
        kernel32.FreeLibrary(dll._handle)
        assert kernel32.GetModuleHandleW(path), "unloaded"
        print("exiting")
    elif case == "handled_fault":
        try:
            ctypes.string_at(0)
        except OSError as error:
            print("caught", error)
    elif case == "abort":
        os.abort()


main()
