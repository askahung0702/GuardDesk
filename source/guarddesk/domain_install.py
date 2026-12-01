"""Use the computer's Kerberos credential during a signed MSI installation."""
import base64
import ctypes as c
from ctypes import wintypes as w
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import sys
from urllib.parse import urlsplit

from .domain_kerberos import AuthenticationError, Kerberos, MAX_PROOF, MAX_STEPS, tls_binding
from .endpoint_files import read_connection, save
from .installer_trust import release_directory, require_enrollment_authority, require_staged_runtime
from .source_permissions import ADMINISTRATORS, SYSTEM, WindowsSecurity, validate_descriptor
from .update_packages import plain, trust_file


ROUTE = '/api/agent/domain-enrollment'
SCHEME = 'GuardDesk-Kerberos '
USER_SID = re.compile(r'S-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}')
IDENTITY = re.compile(r'[0-9a-f]{24}')
TOKEN = re.compile(r'[A-Za-z0-9_-]{43}')
AUTH_HOST = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+')
READ_CONTENT = 0x80000001  # GENERIC_READ or FILE_READ_DATA / FILE_LIST_DIRECTORY.


def public_host(media):
    from .native_browser_identity import protected_browser_image
    path = plain(media / 'domain-enrollment.json')
    protected_browser_image(path)
    with path.open('rb') as stream:
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise ValueError('網域註冊設定過大')
    data = json.loads(raw)
    if not isinstance(data, dict) or data.keys() != {'hostname'}:
        raise ValueError('網域註冊設定不完整')
    hostname = data['hostname']
    if not isinstance(hostname, str) or len(hostname) > 253 or not AUTH_HOST.fullmatch(hostname):
        raise ValueError('網域註冊需要完整的 Server 主機名稱')
    return hostname


def validate_private(path, security, *, user=None):
    owners = {SYSTEM, ADMINISTRATORS}
    owner, entries = security.descriptor(path)
    validate_descriptor(path, owner, entries, owners)
    readers = owners | ({user} if user else set())
    for kind, flags, mask, trustee in entries:
        if not flags & 8 and kind in (0, 5, 9, 11) and mask & READ_CONTENT and trustee not in readers:
            raise AuthenticationError('免碼註冊身分目錄含非信任帳戶的讀取權限')


def directory(path, *, user=None):
    """SYSTEM owns the local handoff. The installing user can read only their own result."""
    path = plain(path)
    security = WindowsSecurity()
    if not path.exists():
        sddl = 'O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
        sddl += f'(A;OICI;GRGX;;;{user})' if user else '(A;;GX;;;AU)'
        sd = w.LPVOID()
        adv = security.adv
        convert = adv.ConvertStringSecurityDescriptorToSecurityDescriptorW
        convert.argtypes = [w.LPCWSTR, w.DWORD, c.POINTER(w.LPVOID), c.c_void_p]
        convert.restype = w.BOOL
        if not convert(sddl, 1, c.byref(sd), None):
            raise c.WinError(c.get_last_error())
        class Attributes(c.Structure):
            _fields_ = [('length', w.DWORD), ('descriptor', w.LPVOID), ('inherit', w.BOOL)]
        try:
            attrs = Attributes(c.sizeof(Attributes), sd, False)
            create = security.kernel.CreateDirectoryW
            create.argtypes = [w.LPCWSTR, c.POINTER(Attributes)]
            create.restype = w.BOOL
            if not create(str(path), c.byref(attrs)) and c.get_last_error() != 183:
                raise c.WinError(c.get_last_error())
        finally:
            security.kernel.LocalFree(sd)
    validate_private(path, security, user=user)
    return path


def identity_paths(sid, *, create=False):
    if not USER_SID.fullmatch(sid):
        raise AuthenticationError('無法辨識實際登入的 Windows 安裝者')
    from .update_native import folder
    root = plain(folder(35).parent / 'GuardDesk Enrollment')
    account = root / sid
    if create:
        directory(root)
        directory(account, user=sid)
    else:
        security = WindowsSecurity()
        validate_private(root, security)
        validate_private(plain(account), security, user=sid)
    return root / 'computer-tokens.json', account / 'identity.json'


def request_identity(host, port, ca, token):
    context = ssl.create_default_context(cafile=str(ca))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    connection = http.client.HTTPSConnection(host, port, context=context, timeout=15)
    try:
        connection.connect()
        original_socket = connection.sock
        binding = tls_binding(original_socket.getpeercert(binary_form=True))
        with Kerberos(binding, target='HOST/' + host) as authentication:
            proof = authentication.step()
            payload = json.dumps({'token_sha256': hashlib.sha256(token.encode('ascii')).hexdigest()})
            for _ in range(MAX_STEPS):
                if not proof or connection.sock is not original_socket:
                    raise AuthenticationError('無法在同一 HTTPS 連線上完成公司電腦驗證')
                connection.request('POST', ROUTE, body=payload, headers={
                    'Authorization': SCHEME + base64.b64encode(proof).decode('ascii'),
                    'Content-Type': 'application/json', 'Host': f'{host}:{port}',
                })
                with connection.getresponse() as response:
                    status = response.status
                    if status not in (200, 401):
                        raise AuthenticationError(f'中心無法驗證公司電腦身分 (HTTP {status})')
                    answers = response.headers.get_all('WWW-Authenticate', [])
                    if len(answers) > 1:
                        raise AuthenticationError('中心回傳重複的 Kerberos 驗證資料')
                    peer = b''
                    if answers:
                        answer = answers[0]
                        if not answer.startswith(SCHEME) or len(answer) > (MAX_PROOF + 2) // 3 * 4 + len(SCHEME):
                            raise AuthenticationError('中心 Kerberos 驗證資料格式不正確')
                        peer = base64.b64decode(answer[len(SCHEME):], validate=True)
                    raw = response.read(4097)
                    if len(raw) > 4096:
                        raise ValueError('中心身分資料過大')
                    data = json.loads(raw)
                proof = b''
                if peer:
                    proof = authentication.step(peer)
                if status == 200:
                    if not authentication.complete or proof:
                        raise AuthenticationError('中心 Kerberos 相互驗證尚未完成')
                    break
                if data != {'state': 'continue'} or not peer:
                    raise AuthenticationError('中心未提供下一步 Kerberos 驗證資料')
            else:
                raise AuthenticationError('Kerberos 交換超過限制')
    finally:
        connection.close()
    if not isinstance(data, dict) or data.keys() != {'device_id'} or not isinstance(data['device_id'], str) or not IDENTITY.fullmatch(data['device_id']):
        raise ValueError('中心端點身分格式不正確')
    return data['device_id']


def safe_read(path, *, user=None):
    path = plain(path)
    security = WindowsSecurity()
    validate_private(path, security, user=user)
    with path.open('rb') as stream:
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError('免碼註冊身分資料過大')
    return json.loads(raw)


def record_failure(stage, error):
    # Installation failures may occur before either private state directory exists.
    status = getattr(error, 'winerror', None) or getattr(error, 'errno', None)
    message = f'GuardDesk domain installation phase={stage}, error={type(error).__name__}'
    if isinstance(status, int):
        message += f', system_code={status}'
    if isinstance(error, AuthenticationError):
        # AuthenticationError text comes from fixed messages and numeric statuses.
        message += f', detail={error}'
    try:
        events = c.WinDLL('advapi32', use_last_error=True)
        events.RegisterEventSourceW.argtypes = [w.LPCWSTR, w.LPCWSTR]
        events.RegisterEventSourceW.restype = w.HANDLE
        events.ReportEventW.argtypes = [w.HANDLE, w.WORD, w.WORD, w.DWORD, c.c_void_p,
                                        w.WORD, w.DWORD, c.POINTER(w.LPCWSTR), c.c_void_p]
        events.ReportEventW.restype = w.BOOL
        events.DeregisterEventSource.argtypes = [w.HANDLE]
        event_source = events.RegisterEventSourceW(None, 'GuardDesk Setup')
        if event_source:
            try:
                events.ReportEventW(event_source, 1, 0, 6201, None, 1, 0, (w.LPCWSTR * 1)(message), None)
            finally:
                events.DeregisterEventSource(event_source)
    except (AttributeError, OSError):
        pass  # Diagnostics must not replace the original installation error.


def prepare_identity(sid):
    stage = 'verify_install_entry'
    try:
        if WindowsSecurity().current_user() != SYSTEM:
            raise AuthenticationError('免碼註冊需要 Windows Installer 的電腦身分')
        require_staged_runtime(Path(sys.executable).parent)
        stage = 'verify_company_settings'
        media = release_directory() / 'media'
        from .native_browser_identity import protected_browser_image
        for name in ('endpoint-connection.json', 'GuardDesk-CA.pem', 'update-trust.json'):
            protected_browser_image(media / name)
        server, ca = read_connection(media / 'endpoint-connection.json')
        host = public_host(media)
        update_key = trust_file(media / 'update-trust.json')
        require_enrollment_authority({'server': server, 'update_key': update_key}, Path(ca).read_bytes())
        stage = 'prepare_local_identity'
        token_path, user_path = identity_paths(sid, create=True)
        from .single_instance import machine_instance
        with machine_instance('domain-enrollment', 'guarddesk'):
            tokens = safe_read(token_path) if token_path.is_file() else {}
            if not isinstance(tokens, dict):
                raise ValueError('免碼註冊身分資料不正確')
            if server not in tokens:
                tokens[server] = secrets.token_urlsafe(32)
                save(token_path, tokens)
            value = tokens[server]
            if not isinstance(value, str) or not TOKEN.fullmatch(value):
                raise ValueError('免碼註冊身分資料不正確')
            stage = 'verify_with_center'
            device = request_identity(host, urlsplit(server).port or 443, ca, value)
            stage = 'save_user_handoff'
            save(user_path, {'server': server, 'device_id': device, 'token': value})
    except (OSError, ValueError, http.client.HTTPException) as error:
        record_failure(stage, error)
        raise


def read_identity(server):
    sid = WindowsSecurity().current_user()
    _, path = identity_paths(sid)
    data = safe_read(path, user=sid)
    if (not isinstance(data, dict) or data.keys() != {'server', 'device_id', 'token'} or data['server'] != server
            or not isinstance(data['device_id'], str) or not IDENTITY.fullmatch(data['device_id'])
            or not isinstance(data['token'], str) or not TOKEN.fullmatch(data['token'])):
        raise ValueError('缺少此中心的已驗證 Windows 電腦身分')
    return data
