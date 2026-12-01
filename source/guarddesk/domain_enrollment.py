"""Authorize a Kerberos-authenticated computer before creating its GuardDesk identity."""
import base64
from contextlib import ExitStack
from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from .domain_kerberos import AuthenticationError, Kerberos, MAX_PROOF, MAX_STEPS, tls_binding
from .store import Store


PATH = '/api/agent/domain-enrollment'
SCHEME = 'GuardDesk-Kerberos'
MIME = 'application/json; charset=utf-8'
MACHINE_SID = re.compile(r'S-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}')
COMPUTER_NAME = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9-]{0,14}')
TOKEN_HASH = re.compile(r'[a-f0-9]{64}')
EXCHANGE_SECONDS = 20


@dataclass(frozen=True)
class Policy:
    hostname: str
    approved_ou: str
    binding: bytes


def prepare_policy(value, cert):
    from .server_setup import server_name
    if not isinstance(value, dict) or value.keys() != {'hostname', 'approved_computer_ou'}:
        raise ValueError('網域註冊設定須包含 hostname 及 approved_computer_ou')
    host, ou = value['hostname'], value['approved_computer_ou']
    if not isinstance(host, str) or not isinstance(ou, str) or not 4 < len(ou) <= 1024:
        raise ValueError('網域註冊設定格式不正確')
    host, alias = server_name(host)
    if not isinstance(alias, x509.DNSName) or '.' not in host:
        raise ValueError('網域註冊須使用完整的 Server DNS 名稱')
    if not ou.casefold().startswith('ou=') or re.search(r'[/\x00-\x1f]', ou):
        raise ValueError('網域註冊須指定已核准的電腦組織單位')
    if any(',dc=' + label not in ou.casefold() for label in host.split('.')[1:]):
        raise ValueError('核准的組織單位必須位於同一個公司網域')
    from .server_tls_alias import read_pem
    leaf = x509.load_pem_x509_certificate(read_pem(Path(cert)))
    try:
        names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as exc:
        raise ValueError('HTTPS 憑證缺少網域名稱') from exc
    if host not in {entry.lower() for entry in names.get_values_for_type(x509.DNSName)}:
        raise ValueError('HTTPS 憑證未涵蓋免碼註冊的 Server DNS 名稱')
    return Policy(host, ou, tls_binding(leaf.public_bytes(Encoding.DER)))


LOOKUP_COMPUTER = r"""
$ErrorActionPreference = 'Stop'
$root = [ADSI]'LDAP://RootDSE'
$base = [DirectoryServices.DirectoryEntry]::new('LDAP://' + $env:GD_AD_OU)
$base.AuthenticationType = [DirectoryServices.AuthenticationTypes]'Secure, Signing, Sealing'
$query = [DirectoryServices.DirectorySearcher]::new($base)
try {
  $base.RefreshCache(@('distinguishedName','objectClass'))
  $dn = [string]$base.Properties['distinguishedName'].Value
  if (-not $dn.EndsWith(',' + $root.defaultNamingContext[0], [StringComparison]::OrdinalIgnoreCase) -or
      $base.Properties['objectClass'] -notcontains 'organizationalUnit') {
    throw 'Approved computer scope must be an OU in this AD domain.'
  }
  $sid = [Security.Principal.SecurityIdentifier]::new($env:GD_AD_PEER)
  $raw = [byte[]]::new($sid.BinaryLength)
  $sid.GetBinaryForm($raw, 0)
  $identity = -join @($raw | ForEach-Object { '\' + $_.ToString('X2') })
  $query.Filter = '(&(objectCategory=computer)(sAMAccountType=805306369)' +
     '(userAccountControl:1.2.840.113556.1.4.803:=4096)' +
     '(!(userAccountControl:1.2.840.113556.1.4.803:=2))(objectSid=' + $identity + '))'
  $query.SizeLimit = 2
  $query.ServerTimeLimit = [TimeSpan]::FromSeconds(5)
  $query.ReferralChasing = [DirectoryServices.ReferralChasingOption]::None
  [void]$query.PropertiesToLoad.Add('sAMAccountName')
  $rows = $query.FindAll()
  try {
    if ($rows.Count -eq 1) { [Console]::Write([string]$rows[0].Properties['samaccountname'][0]) }
  } finally { $rows.Dispose() }
} finally { $query.Dispose(); $base.Dispose(); $root.Dispose() }
"""


def approved_computer(policy, sid):
    if not MACHINE_SID.fullmatch(sid):
        raise AuthenticationError('需要公司 Windows 電腦帳號')
    from .usb_install import powershell_path
    env = {key: val for key, val in os.environ.items() if key.upper() != 'PSMODULEPATH'}
    env.update(GD_AD_OU=policy.approved_ou, GD_AD_PEER=sid)
    result = subprocess.run([str(powershell_path()), '-NoProfile', '-NonInteractive', '-Command', LOOKUP_COMPUTER],
                            capture_output=True, env=env, timeout=10, creationflags=subprocess.CREATE_NO_WINDOW)
    account = result.stdout.decode('ascii', errors='replace').strip()
    if result.returncode or not account.endswith('$') or not COMPUTER_NAME.fullmatch(account[:-1]):
        raise AuthenticationError('此 Windows 電腦未列在公司核准的 AD 範圍內')
    return account[:-1].upper()


def decode_proof(header):
    if not header.startswith(SCHEME + ' ') or len(header) > (MAX_PROOF + 2) // 3 * 4 + len(SCHEME) + 1:
        raise AuthenticationError('需要 Windows Kerberos 電腦驗證')
    try:
        proof = base64.b64decode(header.split(' ', 1)[1], validate=True)
    except ValueError as exc:
        raise AuthenticationError('Windows Kerberos 驗證資料不正確') from exc
    if not 0 < len(proof) <= MAX_PROOF:
        raise AuthenticationError('Windows Kerberos 驗證資料不正確')
    return proof


def enroll_verified(db, sid, computer, token_hash, address):
    """Use one identity per proved Windows computer, including network retries."""
    row = db.execute('SELECT d.id,d.token,d.revoked FROM domain_computers c JOIN devices d ON d.id=c.device_id '
                     'WHERE c.machine_sid=?', (sid,)).fetchone()
    if row:
        if row['revoked'] or not secrets.compare_digest(row['token'], token_hash):
            raise AuthenticationError('此電腦已有端點身分，請 MIS 核對退役或原機安裝資料')
        return {'device_id': row['id']}
    device = secrets.token_hex(12)
    db.execute('INSERT INTO devices(id,token,name,department,last_seen,enrolled_at,last_address) VALUES (?,?,?,?,0,?,?)',
               (device, token_hash, computer, '未分組', time.time(), str(ipaddress.ip_address(address))))
    db.execute('INSERT INTO domain_computers(machine_sid,device_id) VALUES (?,?)', (sid, device))
    Store.event(db, device, 'device.enrolled', 'info', {'name': computer, 'enrollment_source': 'windows_domain'})
    return {'device_id': device}


@dataclass
class Exchange:
    context: Kerberos
    resources: ExitStack
    token_hash: str
    expires: float
    steps: int = 0


def close_exchange(handler):
    exchange = getattr(handler, '_domain_exchange', None)
    if exchange is not None:
        handler._domain_exchange = None
        exchange.resources.close()


def start_exchange(handler, policy, token_hash):
    from .server import APIError
    resources = ExitStack()
    with resources:
        if not handler.server.domain_enrollment_slots.acquire(blocking=False):
            raise APIError(429, '中心正在驗證其他電腦，請稍後重試')
        resources.callback(handler.server.domain_enrollment_slots.release)
        context = resources.enter_context(Kerberos(policy.binding))
        exchange = Exchange(context, resources.pop_all(), token_hash, time.monotonic() + EXCHANGE_SECONDS)
    handler._domain_exchange = exchange
    return exchange


def register(handler, body, policy):
    from .server import APIError
    if (not isinstance(body, dict) or body.keys() != {'token_sha256'}
            or not isinstance(body['token_sha256'], str) or not TOKEN_HASH.fullmatch(body['token_sha256'])):
        raise APIError(400, '網域註冊欄位不正確')
    expected = f'{policy.hostname}:{handler.server.server_port}'
    if not handler.server.tls or handler.headers.get('Host', '').lower() != expected:
        raise APIError(403, '網域註冊須使用核准的中心 HTTPS 網址')
    values = handler.headers.get_all('Authorization', [])
    if len(values) != 1:
        raise APIError(401, '需要 Windows Kerberos 電腦驗證')
    continued = False
    try:
        token_hash = body['token_sha256']
        incoming = decode_proof(values[0])
        exchange = getattr(handler, '_domain_exchange', None)
        if exchange is None:
            exchange = start_exchange(handler, policy, token_hash)
        if (exchange.expires <= time.monotonic() or exchange.steps >= MAX_STEPS
                or not secrets.compare_digest(exchange.token_hash, token_hash)):
            raise AuthenticationError('Kerberos 交換逾時或端點請求已變更')
        exchange.steps += 1
        proof = exchange.context.step(incoming)
        headers = {}
        if proof:
            headers['WWW-Authenticate'] = SCHEME + ' ' + base64.b64encode(proof).decode('ascii')
        if not exchange.context.complete:
            if not proof or exchange.steps >= MAX_STEPS:
                raise AuthenticationError('Kerberos 無法繼續相互驗證')
            continued = True
            return 401, {'state': 'continue'}, headers, MIME
        sid = exchange.context.peer_sid()
        computer = approved_computer(policy, sid)
        with handler.server.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            result = enroll_verified(db, sid, computer, token_hash, handler.client_address[0])
        return 200, result, headers, MIME
    except AuthenticationError as exc:
        raise APIError(403, str(exc)) from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise APIError(503, '中心暫時無法驗證公司電腦身分') from exc
    finally:
        if not continued:
            close_exchange(handler)
