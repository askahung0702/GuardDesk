"""Deliver an exact, site-bound manual installer from the management release."""
from contextlib import contextmanager
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import threading
import zipfile
from urllib.parse import urlsplit

from .endpoint_package import public_connection
from .download_enrollment import SHA256
from .mis_support import server_url


PACKAGE_NAME = 'GuardDesk-Endpoint.msi'
DOWNLOAD_CATALOG = 'GuardDesk-Endpoint-Downloads.json'
MAX_DOWNLOADS = 100
MAX_MSI_BYTES = 512 * 1024 * 1024
GENERIC_READ = 0x80000000
READ_CONTROL = 0x00020000
WRITE_DAC = 0x00040000
FILE_SHARE_READ = 0x00000001
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
# Source-controlled release records for full Agent MSIs. The hash binds the
# final timestamped file and the public enrollment settings reviewed inside it.
# Fields: version, bytes, sha256, server, ca_sha256, update_key, publisher_sha256.
APPROVED_RELEASES = ()


class ManualInstallerError(ValueError):
    pass


class GrantReadAccess(ManualInstallerError):
    pass


def https_authority(address):
    parsed = urlsplit(server_url(address))
    return parsed.hostname, parsed.port or 443


def releases_for_site(candidates, server, ca_sha256, update_key):
    origin = https_authority(server)
    matching = [item for item in candidates if https_authority(item['server']) == origin
                and item['ca_sha256'] == ca_sha256 and item['update_key'] == update_key]
    if not matching:
        raise ManualInstallerError('此版未提供與本中心網址、CA 及更新公鑰相符的正式 Agent MSI。')
    grants = [item.get('grant_sha256') for item in matching]
    if any(grants):
        if (not all(isinstance(grant, str) and SHA256.fullmatch(grant) for grant in grants)
                or len(set(grants)) != len(grants)):
            raise ManualInstallerError('此版 Agent MSI 的下載授權紀錄不正確，請 MIS 核對。')
    elif len(matching) != 1:
        raise ManualInstallerError('此版 Agent MSI 有重複的中心發行紀錄，請 MIS 核對安裝包。')
    return matching


def release_for_site(candidates, server, ca_sha256, update_key):
    matching = releases_for_site(candidates, server, ca_sha256, update_key)
    if len(matching) != 1:
        raise ManualInstallerError('需要指定此站台的核准 MSI。')
    return matching[0]


def package_name(record):
    grant = record.get('grant_sha256')
    return f'GuardDesk-Endpoint-{grant}.msi' if grant else PACKAGE_NAME


def _grant_readers(entries, allowed):
    return [index for index, (kind, flags, mask, trustee) in enumerate(entries)
            if kind in (0, 5, 9, 11) and not flags & 8 and mask & 0x80000001 and trustee not in allowed]


def check_grant_file(path, *, handle=None):
    from .source_permissions import ADMINISTRATORS, SYSTEM, TRUSTED_INSTALLER, WindowsSecurity, validate_descriptor

    security = WindowsSecurity()
    allowed = {SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER, security.current_user()}
    owner, entries = security.descriptor(path, handle=handle)
    validate_descriptor(path, owner, entries, allowed)
    if _grant_readers(entries, allowed):
        raise GrantReadAccess('Agent MSI 的下載授權檔案未限制讀取權限。')


@contextmanager
def open_grant_file(path):
    import msvcrt
    from ctypes import wintypes as w

    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
    kernel.CreateFileW.restype = w.HANDLE
    kernel.CloseHandle.argtypes = [w.HANDLE]
    # Deny data writes and replacement throughout hashing and permission repair.
    handle = kernel.CreateFileW(str(path), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, None, 3, FILE_FLAG_OPEN_REPARSE_POINT, None)
    if handle == w.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except OSError:
        kernel.CloseHandle(handle)
        raise
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
            raise OSError('Installer must be an ordinary file')
        yield stream


def restrict_grant_readers(path, handle):
    from .source_permissions import ADMINISTRATORS, SYSTEM, TRUSTED_INSTALLER, WindowsSecurity, validate_descriptor

    security = WindowsSecurity()
    allowed = {SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER, security.current_user()}
    w, adv, kernel = security.w, security.adv, security.kernel
    kernel.ReOpenFile.argtypes = [w.HANDLE, w.DWORD, w.DWORD, w.DWORD]
    kernel.ReOpenFile.restype = w.HANDLE
    # Reopen the verified file object itself, including when its name changes.
    writable_acl = kernel.ReOpenFile(handle, READ_CONTROL | WRITE_DAC, FILE_SHARE_READ, FILE_FLAG_OPEN_REPARSE_POINT)
    if writable_acl == w.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    adv.DeleteAce.argtypes = [w.LPVOID, w.DWORD]
    adv.DeleteAce.restype = w.BOOL
    adv.SetSecurityInfo.argtypes = [w.HANDLE, ctypes.c_int, w.DWORD, w.LPVOID, w.LPVOID, w.LPVOID, w.LPVOID]
    adv.SetSecurityInfo.restype = w.DWORD
    try:
        with security.acl(path, handle=writable_acl) as (owner, acl):
            entries = security.entries(path, acl)
            validate_descriptor(path, owner, entries, allowed)
            remove = _grant_readers(entries, allowed)
            if remove:
                for index in reversed(remove):
                    if not adv.DeleteAce(acl, index):
                        raise ctypes.WinError(ctypes.get_last_error())
                result = adv.SetSecurityInfo(writable_acl, 1, 0x80000004, None, None, acl, None)
                if result:
                    raise ctypes.WinError(result)
        check_grant_file(path, handle=writable_acl)
    finally:
        kernel.CloseHandle(writable_acl)


def download_catalog(package_directory, version):
    from .source_permissions import check_source
    from .update_packages import plain

    catalog = Path(package_directory) / DOWNLOAD_CATALOG
    if not catalog.exists():
        return []
    try:
        check_source(catalog, threading.Event())
        with plain(catalog).open('rb') as stream:
            raw = stream.read(131073)
        records = json.loads(raw)
        keys = {'version', 'bytes', 'sha256', 'server', 'ca_sha256', 'update_key', 'publisher_sha256', 'grant_sha256'}
        if (len(raw) > 131072 or not isinstance(records, list) or not 0 < len(records) <= MAX_DOWNLOADS
                or any(not isinstance(row, dict) or row.keys() not in (keys, keys | {'shared_enrollment'}) or row['version'] != version
                       or ('shared_enrollment' in row and row['shared_enrollment'] is not True)
                       or any(not isinstance(row[field], str) or not SHA256.fullmatch(row[field])
                              for field in ('sha256', 'ca_sha256', 'publisher_sha256', 'grant_sha256'))
                       or type(row['bytes']) is not int or not 0 < row['bytes'] <= MAX_MSI_BYTES for row in records)):
            raise ValueError('catalog format')
        return records
    except (OSError, ValueError, TypeError) as exc:
        raise ManualInstallerError('已簽署 Agent MSI 的下載清單無法驗證，請 MIS 核對 Server 安裝包及目錄權限。') from exc


def site_releases(data_directory, version, *, package_directory=None):
    from .update_packages import plain, trust_file
    candidates = download_catalog(package_directory, version) if package_directory is not None else []
    if not candidates:
        candidates = [item for item in APPROVED_RELEASES if item['version'] == version]
    if not candidates:
        raise ManualInstallerError('此版管理中心尚無可下載的正式 Agent MSI。')
    root = Path(data_directory)
    try:
        connection, _ = public_connection(plain(root / 'Endpoint-Connection.zip'))
        settings = json.loads(connection)
        server_url(settings['server'])
        update_key = trust_file(root / 'update-signing' / 'public.json')
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, zipfile.BadZipFile) as exc:
        raise ManualInstallerError('下載 Agent MSI 時無法核對本中心的連線資料、CA 或更新公鑰，請 MIS 檢查中心設定。') from exc
    return releases_for_site(candidates, settings['server'], settings['ca_sha256'], update_key)


@contextmanager
def verified_installer(package_directory, data_directory, version, *, issued=(), revoked=(), repair_permissions=False):
    from .update_packages import plain
    candidates = site_releases(data_directory, version, package_directory=package_directory)
    record = next((item for item in candidates if item.get('grant_sha256') not in revoked
                   and (item.get('shared_enrollment') or item.get('grant_sha256') not in issued)), None)
    if record is None:
        if any(item.get('shared_enrollment') and item['grant_sha256'] in revoked for item in candidates):
            raise ManualInstallerError('新版 MSI 安裝授權已停用。請由 MIS 提供新的簽署 MSI。')
        raise ManualInstallerError('此版已簽署的 Agent 安裝檔已發完，請 MIS 補充。')
    size = record['bytes']
    if type(size) is not int or not 0 < size <= MAX_MSI_BYTES or not re.fullmatch('[0-9a-f]{64}', record['sha256']):
        raise ManualInstallerError('此版 Agent MSI 發行紀錄不完整。')
    # Send only the bytes actually hashed, even if the release directory is
    # replaced during a download. TemporaryFile bounds memory and cleans up on disconnect.
    with tempfile.TemporaryFile() as snapshot:
        try:
            package = plain(Path(package_directory) / package_name(record))
            grant = record.get('grant_sha256')
            with (open_grant_file(package) if grant else package.open('rb')) as stream:
                pending_acl = False
                if grant:
                    import msvcrt

                    handle = msvcrt.get_osfhandle(stream.fileno())
                    try:
                        check_grant_file(package, handle=handle)
                    except GrantReadAccess:
                        if not repair_permissions:
                            raise
                        pending_acl = True
                if os.fstat(stream.fileno()).st_size != size:
                    raise ValueError('size')
                digest = hashlib.sha256()
                remaining = size
                while remaining:
                    chunk = stream.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise ValueError('truncated')
                    snapshot.write(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)
                if stream.read(1) or digest.hexdigest() != record['sha256']:
                    raise ValueError('hash')
                if pending_acl:
                    try:
                        restrict_grant_readers(package, handle)
                    except OSError as exc:
                        raise ManualInstallerError('管理中心無法自動保護 Agent MSI，請確認執行帳號有修改該檔案權限。') from exc
            snapshot.seek(0)
        except FileNotFoundError as exc:
            raise ManualInstallerError('缺少此版正式 Agent MSI，請 MIS 核對管理中心安裝包。') from exc
        except ManualInstallerError:
            raise
        except (ValueError, OSError) as exc:
            raise ManualInstallerError('無法讀取或驗證此版 Agent MSI，請 MIS 核對安裝包的完整性及暫存空間。') from exc
        yield record, snapshot
