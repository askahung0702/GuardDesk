"""Activate the installed Agent in the Windows Installer client's user session."""
import ctypes as c
from ctypes import wintypes as w

from . import __version__
from .download_enrollment import GrantUnavailable
from .endpoint_setup import confirm_center_online, install
from .windows_privilege import is_admin


TITLE = 'GuardDesk Agent 安裝'


def interactive_session():
    kernel = c.WinDLL('kernel32', use_last_error=True)
    session = w.DWORD()
    if not kernel.ProcessIdToSessionId(kernel.GetCurrentProcessId(), c.byref(session)):
        raise c.WinError(c.get_last_error())
    return session.value != 0


def complete(connection, token_provider, *, domain_enrollment=False, downloaded_msi=None):
    if downloaded_msi is not None:
        result = install(connection, downloaded_msi=downloaded_msi)
    elif domain_enrollment:
        result = install(connection, domain_enrollment=True)
    else:
        result = install(connection, token_provider=token_provider)
    if result.get('version') != __version__ or result.get('scope') != 'machine':
        raise ValueError('目前有其他版本或類型的 Agent。若是既有端點，請由管理中心更新。')
    return confirm_center_online(result)['center_connection'] == 'confirmed'


def activate(connection, *, domain_enrollment=False, downloaded_msi=None):
    if not interactive_session():
        raise PermissionError('需要實際登入使用者的 Windows 工作階段。')
    from tkinter import Tk, messagebox, simpledialog

    if is_admin():
        messagebox.showerror(TITLE, '請以平常登入的 Windows 帳號直接雙擊 MSI。系統元件會另要求 Windows UAC。')
        return 1

    root = Tk()
    root.withdraw()

    def token():
        value = simpledialog.askstring(TITLE, '請輸入 MIS 提供的一次性註冊碼。', show='*', parent=root)
        if not value or not value.strip():
            raise InterruptedError('尚未輸入註冊碼。可重新執行同一份 MSI 繼續安裝。')
        return value.strip()

    try:
        if downloaded_msi is not None:
            confirmed = complete(connection, None, downloaded_msi=downloaded_msi)
        elif domain_enrollment:
            confirmed = complete(connection, None, domain_enrollment=True)
        else:
            confirmed = complete(connection, token)
        if confirmed:
            messagebox.showinfo(TITLE, 'Agent 已安裝，管理中心已確認收到 Agent 心跳。', parent=root)
            return 0
        messagebox.showwarning(TITLE, '本機已安裝，尚未取得中心心跳確認。可重新執行同一份 MSI 查詢進度。', parent=root)
        return 3
    except (ValueError, OSError, ConnectionError) as exc:
        # Keep diagnostic details in the existing local report; never echo a registration secret.
        if isinstance(exc, (InterruptedError, GrantUnavailable)):
            detail = str(exc)
        else:
            detail = '註冊或啟用未完成。請保留安裝診斷並請 MIS 檢查。'
            print(str(exc), flush=True)
        messagebox.showerror(TITLE, detail, parent=root)
        return 1
    finally:
        root.destroy()
