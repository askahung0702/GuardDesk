"""MSI enrollment grants and per-device retry protection."""
import re
import secrets
import time

from .serialization import digest


ROUTE = '/api/agent/download-enrollment'
LIFETIME = 30 * 60
TOKEN = re.compile(r'[A-Za-z0-9_-]{43}')
SHA256 = re.compile(r'[0-9a-f]{64}')
DEVICE_ID = re.compile(r'[0-9a-f]{24}')
MSI_GRANT = 'GuardDeskEnrollmentGrant'


class GrantUnavailable(ValueError):
    def __init__(self):
        super().__init__('這份 MSI 的註冊授權目前無法使用。請向 MIS 確認後，從管理中心重新下載。')


def issue(db, grant_hash, version, *, now=None, shared=False):
    if not SHA256.fullmatch(grant_hash):
        raise ValueError('Invalid MSI enrollment grant digest')
    if shared:
        db.execute('INSERT OR IGNORE INTO msi_shared_enrollments(grant_hash,version) VALUES (?,?)', (grant_hash, version))
        return not db.execute('SELECT revoked FROM msi_shared_enrollments WHERE grant_hash=?', (grant_hash,)).fetchone()[0]
    now = time.time() if now is None else now
    return db.execute('INSERT OR IGNORE INTO msi_enrollments(grant_hash,version,expires) VALUES (?,?,?)',
                      (grant_hash, version, now + LIFETIME)).rowcount == 1


def shared_status(db):
    issued, active = db.execute('SELECT count(*), count(CASE WHEN revoked=0 THEN 1 END) FROM msi_shared_enrollments').fetchone()
    return {'issued': issued, 'active': active}


def revoke_shared(db):
    return db.execute('UPDATE msi_shared_enrollments SET revoked=1 WHERE revoked=0').rowcount


def active_device(db, device_id, token_hash):
    existing = db.execute('SELECT id FROM devices WHERE id=? AND token=? AND revoked=0', (device_id, token_hash)).fetchone()
    return {'device_id': existing['id']} if existing else None


def register(db, body, version, address, *, now=None):
    from .store import Store

    if (not isinstance(body, dict) or set(body) != {'grant', 'token_sha256', 'name'}
            or not isinstance(body['grant'], str) or not TOKEN.fullmatch(body['grant'])
            or not isinstance(body['token_sha256'], str) or not SHA256.fullmatch(body['token_sha256'])
            or not isinstance(body['name'], str) or not 0 < len(body['name']) <= 63
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]*', body['name'])):
        raise ValueError('MSI 註冊欄位不正確')
    now = time.time() if now is None else now
    grant_hash, token_hash = digest(body['grant']), body['token_sha256']
    shared = db.execute('SELECT revoked FROM msi_shared_enrollments WHERE grant_hash=?', (grant_hash,)).fetchone()
    claim = db.execute('SELECT grant_hash,device_id FROM msi_shared_claims WHERE token_hash=?', (token_hash,)).fetchone()
    if shared is not None:
        if shared['revoked']:
            return None
        if claim is not None:
            return active_device(db, claim['device_id'], token_hash) if claim['grant_hash'] == grant_hash else None
    else:
        row = db.execute('SELECT device_id,expires FROM msi_enrollments WHERE grant_hash=? AND version=?', (grant_hash, version)).fetchone()
        if row is None:
            return None
        if row['device_id'] is not None:
            return active_device(db, row['device_id'], token_hash)
        if row['expires'] <= now or claim is not None:
            return None
    if db.execute('SELECT 1 FROM devices WHERE token=?', (token_hash,)).fetchone():
        return None
    device = secrets.token_hex(12)
    db.execute('INSERT INTO devices(id,token,name,department,last_seen,enrolled_at,last_address) VALUES (?,?,?,?,0,?,?)',
               (device, token_hash, body['name'], '', now, address))
    if shared is not None:
        db.execute('INSERT INTO msi_shared_claims(token_hash,grant_hash,device_id) VALUES (?,?,?)', (token_hash, grant_hash, device))
    else:
        db.execute('UPDATE msi_enrollments SET device_id=? WHERE grant_hash=?', (device, grant_hash))
    Store.event(db, device, 'device.enrolled', 'info', {'name': body['name'], 'enrollment_source': 'msi_shared' if shared is not None else 'msi_download'})
    return {'device_id': device}


def read_grant(path):
    from pathlib import Path
    from .endpoint_files import plain
    from .software_msi import read_binary

    path = Path(path)
    if not path.is_absolute() or str(path).startswith('\\\\') or path.suffix.casefold() != '.msi':
        raise GrantUnavailable()
    try:
        plain(path)
        value = read_binary(path, MSI_GRANT, 43).decode('ascii')
    except (OSError, ValueError) as exc:
        raise GrantUnavailable() from exc
    if not TOKEN.fullmatch(value):
        raise GrantUnavailable()
    return value


def enroll_from_msi(config, server, ca, watch, installer):
    import json
    import socket
    from urllib.parse import urlsplit
    from .endpoint_files import plain, save
    from .endpoint_transport import request
    from .transport_errors import CenterTransportError

    if not ca or urlsplit(server).scheme != 'https':
        raise ValueError('MSI 註冊必須使用已核對的 HTTPS 中心。')
    grant = read_grant(installer)
    pending = config.with_name('msi-enrollment-retry.json')
    plain(pending)
    if pending.is_file():
        with pending.open('rb') as stream:
            state = json.loads(stream.read(4097))
        if (not isinstance(state, dict) or state.keys() != {'server', 'token'} or state['server'] != server
                or not isinstance(state['token'], str) or not TOKEN.fullmatch(state['token'])):
            raise ValueError('MSI 註冊重試資料不符，請 MIS 核對。')
    else:
        state = {'server': server, 'token': secrets.token_urlsafe(32)}
        save(pending, state)
    token = state['token']
    try:
        reply = request(server, ROUTE, {'grant': grant, 'token_sha256': digest(token), 'name': socket.gethostname()}, ca=ca)
    except CenterTransportError as exc:
        if exc.http_status == 401:
            raise GrantUnavailable() from exc
        raise
    device = reply.get('device_id') if isinstance(reply, dict) else None
    if not isinstance(device, str) or not DEVICE_ID.fullmatch(device):
        raise ValueError('中心回覆的 MSI 註冊識別不正確。')
    save(config, {'server': server, 'token': token, 'device_id': device, 'watch': str(watch), 'ca': ca})
    pending.unlink(missing_ok=True)
