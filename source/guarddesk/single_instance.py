"""Machine-wide exclusion for privileged scheduled workers."""
import ctypes
import hashlib
import os
import time
from contextlib import contextmanager


class RecoveryInProgress(OSError):
    """The native service is still draining its own stalled coordinator."""


@contextmanager
def machine_instance(kind,device_id):
    if os.name!='nt':yield;return
    from ctypes import wintypes as w
    api=ctypes.WinDLL('kernel32',use_last_error=True)
    api.CreateMutexW.argtypes=[w.LPVOID,w.BOOL,w.LPCWSTR];api.CreateMutexW.restype=w.HANDLE
    api.CloseHandle.argtypes=[w.HANDLE];api.CloseHandle.restype=w.BOOL
    name='Global\\GuardDesk-'+kind+'-'+hashlib.sha256(device_id.encode()).hexdigest()[:24]
    api.WaitForSingleObject.argtypes=[w.HANDLE,w.DWORD];api.WaitForSingleObject.restype=w.DWORD
    api.ReleaseMutex.argtypes=[w.HANDLE];api.ReleaseMutex.restype=w.BOOL
    deadline=time.monotonic()+65
    retry_released=False
    while True:
        ctypes.set_last_error(0)
        handle=api.CreateMutexW(None,False,name);error=ctypes.get_last_error()
        if not handle:raise ctypes.WinError(error)
        if error!=183:break
        # Existing installation transactions keep the name alive without
        # owning the mutex. Only the watchdog owns it across its bounded drain.
        try:
            if kind!='native-installer-machine':raise OSError('同一端點已有 USB 背景工作，拒絕重複啟動')
            result=api.WaitForSingleObject(handle,0)
            if result in (0,0x80):
                api.ReleaseMutex(handle)
                # ReleaseMutex precedes the host's CloseHandle. Reopen once
                # after that narrow interval before classifying an installer.
                if retry_released:raise OSError('已有安裝交易，拒絕重複啟動')
                retry_released=True
            elif result==0x102:retry_released=False
            else:raise ctypes.WinError(ctypes.get_last_error())
        finally:api.CloseHandle(handle)
        if time.monotonic()>=deadline:raise RecoveryInProgress('Agent 工作程序正在復原，安裝交易等待重試')
        time.sleep(.2)
    try:
        yield
    finally:api.CloseHandle(handle)
