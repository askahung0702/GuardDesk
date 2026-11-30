"""Shared Win32 structures used to enumerate sessions and launch helpers.

ctypes caches pointer types by their target type. Define each ABI layout once
so polling and repeated launches reuse the same pointer types.
"""
import ctypes
from ctypes import wintypes as w


class WtsSessionInfo(ctypes.Structure):
    _fields_ = [('id', w.DWORD), ('station', w.LPWSTR), ('state', ctypes.c_int)]


class StartupInfo(ctypes.Structure):
    _fields_ = [
        ('cb', w.DWORD), ('reserved', w.LPWSTR), ('desktop', w.LPWSTR), ('title', w.LPWSTR),
        ('x', w.DWORD), ('y', w.DWORD), ('xs', w.DWORD), ('ys', w.DWORD),
        ('xc', w.DWORD), ('yc', w.DWORD), ('fill', w.DWORD), ('flags', w.DWORD),
        ('show', w.WORD), ('reserved2', w.WORD), ('reserved_ptr', w.LPVOID),
        ('stdin', w.HANDLE), ('stdout', w.HANDLE), ('stderr', w.HANDLE),
    ]


class ProcessInformation(ctypes.Structure):
    _fields_ = [('process', w.HANDLE), ('thread', w.HANDLE), ('pid', w.DWORD), ('tid', w.DWORD)]
