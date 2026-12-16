"""Native Windows host adapter for the unmodified of135i v0.2.11 CLI.
No changes to register, calibration, motion, or transport sequences.
"""
import ctypes
import os
from pathlib import Path
import sys
import types

ROOT = Path(__file__).resolve().parent
DRIVER = ROOT / 'driver'

class WinMutex:
    def __init__(self, name):
        self.name = name
        self.handle = None
        self.owned = False

    def acquire(self):
        if self.owned:
            return
        if os.name != 'nt':
            raise RuntimeError('Windows mutex requires Windows')
        from ctypes import wintypes
        k = ctypes.WinDLL('kernel32', use_last_error=True)
        k.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
        k.CreateMutexW.restype = wintypes.HANDLE
        k.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        k.WaitForSingleObject.restype = wintypes.DWORD
        k.ReleaseMutex.argtypes = [wintypes.HANDLE]; k.ReleaseMutex.restype = wintypes.BOOL
        k.CloseHandle.argtypes = [wintypes.HANDLE]; k.CloseHandle.restype = wintypes.BOOL
        h = k.CreateMutexW(None, False, self.name)
        if not h:
            raise ctypes.WinError(ctypes.get_last_error())
        result = k.WaitForSingleObject(h, 0)
        if result == 0:
            self.handle, self.owned, self.k = h, True, k
            return
        if result == 0x80:  # abandoned: do not proceed to hardware
            k.ReleaseMutex(h); k.CloseHandle(h)
            raise RuntimeError('Previous owner abandoned scanner lock. Power-cycle scanner before retrying.')
        err = ctypes.get_last_error()
        k.CloseHandle(h)
        if result == 0x102:
            raise BlockingIOError('Another OpenFilm process holds the scanner lock.')
        raise ctypes.WinError(err)

    def release(self):
        if self.owned:
            try:
                if not self.k.ReleaseMutex(self.handle):
                    raise ctypes.WinError(ctypes.get_last_error())
            finally:
                self.k.CloseHandle(self.handle)
                self.handle = None; self.owned = False

    def __enter__(self):
        self.acquire(); return self

    def __exit__(self, *exc):
        self.release()


class Tee:
    def __init__(self, console, log): self.console, self.log = console, log
    def write(self, value):
        n = self.console.write(value)
        self.console.flush()
        try: self.log.write(value); self.log.flush()
        except OSError: pass  # diagnostic logging must never interrupt a scan
        return n
    def flush(self):
        self.console.flush()
        try: self.log.flush()
        except OSError: pass
    def __getattr__(self, name): return getattr(self.console, name)
