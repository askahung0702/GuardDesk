"""Server-only retention. The NAS receives verified historical event files."""
import datetime as dt
import json
import os
import re
import secrets
import shutil
import sqlite3
import time
from pathlib import Path, PureWindowsPath

from . import audit_archive, endpoint_purge, event_storage
from .audit_reports import AuditError, TAIPEI, day_bounds
from .store import Store, canonical, digest, event_hash_valid

THRESHOLD = 20 * 1024**3
NAS_ROOT_ENV = 'GUARDDESK_AUDIT_NAS_ROOT'


def install(db):
    db.executescript('''
    CREATE TABLE IF NOT EXISTS audit_retention_jobs(
      id TEXT PRIMARY KEY, actor TEXT NOT NULL, created REAL NOT NULL, updated REAL NOT NULL,
      state TEXT NOT NULL, destination TEXT NOT NULL, cutoff TEXT NOT NULL,
      snapshot_id INTEGER NOT NULL, snapshot_head TEXT NOT NULL,
      day TEXT NOT NULL DEFAULT '', folder TEXT NOT NULL DEFAULT '',
      manifest_sha256 TEXT NOT NULL DEFAULT '', day_rows INTEGER NOT NULL DEFAULT 0,
      day_modern INTEGER NOT NULL DEFAULT 0, day_removed INTEGER NOT NULL DEFAULT 0,
      archived INTEGER NOT NULL DEFAULT 0, removed INTEGER NOT NULL DEFAULT 0,
      released INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '');
    CREATE INDEX IF NOT EXISTS audit_retention_state ON audit_retention_jobs(state,created);
    CREATE TABLE IF NOT EXISTS event_archive_links(
      id INTEGER PRIMARY KEY, prev_hash TEXT NOT NULL, hash TEXT NOT NULL,
      job_id TEXT NOT NULL REFERENCES audit_retention_jobs(id),
      event_key TEXT NOT NULL UNIQUE, device_key TEXT NOT NULL);
    CREATE VIEW IF NOT EXISTS event_removed_links AS
      SELECT id,prev_hash,hash FROM event_deletions
      UNION ALL SELECT id,prev_hash,hash FROM event_archive_links;
    CREATE TABLE IF NOT EXISTS storage_alert(
      id INTEGER PRIMARY KEY CHECK(id=1), recipient TEXT NOT NULL DEFAULT '',
      free_bytes INTEGER, observed REAL NOT NULL DEFAULT 0,
      job_id TEXT NOT NULL DEFAULT '');
    INSERT OR IGNORE INTO storage_alert(id) VALUES(1);
    CREATE INDEX IF NOT EXISTS storage_alert_day ON mail_report_jobs(day,created) WHERE kind='storage';
    ''')


def active(db):
    return db.execute("SELECT 1 FROM audit_retention_jobs WHERE state IN ('queued','running') LIMIT 1").fetchone() is not None


def nas_path(value):
    if not isinstance(value, str) or len(value) > 180 or not value.startswith('\\\\'):
        raise AuditError(400, '請輸入 NAS UNC 路徑，例如 \\\\nas\\NAS\\GuardDesk')
    parts = value[2:].split('\\')
    if len(parts) < 2 or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', parts[0]) or parts[0].endswith('.'):
        raise AuditError(400, 'NAS 主機或共用名稱不正確')
    for part in parts[1:]:
        if (not part or part.endswith((' ', '.')) or part != part.lstrip()
                or re.search(r'[<>:"/|?*\x00-\x1f]', part)
                or re.fullmatch(r'(?:CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³])', part.split('.')[0].rstrip().upper())):
            raise AuditError(400, 'NAS 路徑含有無效名稱')
    if parts[1].endswith('$'):
        raise AuditError(400, '請使用專用備份共用目錄')
    return PureWindowsPath(value)


def configured_root():
    return os.environ.get(NAS_ROOT_ENV, '')


def destination(value):
    path = nas_path(value)
    if not configured_root():
        raise AuditError(409, 'Server 尚未設定 GuardDesk NAS 備份根目錄')
    root = nas_path(configured_root())
    if not path.is_relative_to(root):
        raise AuditError(400, '請選擇 Server 核准的 NAS 根目錄或其子資料夾')
    return str(path)


def nas_directory(value):
    return audit_archive.ordinary(Path(destination(value)))


def catalog(db, control):
    from .mail_reports import config, SECRET_ENV
    alert = dict(db.execute('SELECT recipient,free_bytes,observed,job_id FROM storage_alert WHERE id=1').fetchone())
    delivery = db.execute('SELECT day,state,result FROM mail_report_jobs WHERE id=?', (alert['job_id'],)).fetchone()
    if delivery:
        alert['delivery'] = {'day': delivery['day'], 'state': delivery['state'], **json.loads(delivery['result'])}
    mail, _, secret = config(db)
    alert['mail_ready'] = bool((secret or os.environ.get(SECRET_ENV)) and all(
        mail[k] for k in ('tenant_id', 'client_id', 'sender')))
    return {'root': configured_root(), 'volume': Path(control).anchor, 'threshold_bytes': THRESHOLD,
            'alert': alert, 'jobs': [dict(row) for row in db.execute(
                'SELECT * FROM audit_retention_jobs ORDER BY created DESC LIMIT 25')]}


def busy(db):
    return active(db) or endpoint_purge.active(db) or db.execute(
        "SELECT 1 FROM audit_exports WHERE state IN ('queued','running','cancelling') LIMIT 1").fetchone()


def create(db, actor, body, now=None):
    if set(body) != {'destination', 'keep_days', 'confirm'} or body['confirm'] is not True:
        raise AuditError(400, '請確認備份驗證後會清理歷史稽核日誌')
    keep = body['keep_days']
    if type(keep) is not int or not 1 <= keep <= 3650:
        raise AuditError(400, '保留天數須為 1 至 3650 天')
    nas = destination(body['destination'])
    now = time.time() if now is None else now
    cutoff = dt.datetime.fromtimestamp(now, TAIPEI).date() - dt.timedelta(days=keep)
    if not db.in_transaction:
        db.execute('BEGIN IMMEDIATE')
    if busy(db):
        raise AuditError(409, '其他日誌工作進行中，請等待完成')
    jid = secrets.token_hex(16)
    snapshot_id, snapshot_head = event_storage.head(db)
    db.execute('''INSERT INTO audit_retention_jobs
        (id,actor,created,updated,state,destination,cutoff,snapshot_id,snapshot_head)
        VALUES(?,?,?,?,'queued',?,?,?,?)''',
        (jid, actor, now, now, nas, cutoff.isoformat(), snapshot_id, snapshot_head))
    Store.event(db, 'console', 'audit.retention_requested', 'warning',
                {'actor': actor, 'job_id': jid, 'cutoff': cutoff.isoformat(), 'snapshot_id': snapshot_id})
    return {'id': jid, 'cutoff': cutoff.isoformat()}


def retry(db, actor, body):
    jid = body.get('id')
    if set(body) != {'id'} or not isinstance(jid, str) or not re.fullmatch(r'[0-9a-f]{32}', jid):
        raise AuditError(400, '封存工作識別碼不正確')
    if not db.in_transaction:
        db.execute('BEGIN IMMEDIATE')
    row = db.execute('SELECT * FROM audit_retention_jobs WHERE id=?', (jid,)).fetchone()
    if not row or row['state'] != 'failed':
        raise AuditError(409, '此工作目前無法重試')
    destination(row['destination'])
    if busy(db):
        raise AuditError(409, '其他日誌工作進行中，請等待完成')
    if row['day'] and not row['day_removed']:
        # A new copy can be made if no source rows relied on this receipt.
        db.execute("""UPDATE audit_retention_jobs SET archived=archived-day_rows,
                      day='',folder='',manifest_sha256='',day_rows=0 WHERE id=?""", (jid,))
    db.execute("UPDATE audit_retention_jobs SET state='queued',updated=?,error='' WHERE id=?", (time.time(), jid))
    Store.event(db, 'console', 'audit.retention_retried', 'info', {'actor': actor, 'job_id': jid})
    return {'id': jid}


def next_day(db, job):
    cutoff = day_bounds(dt.date.fromisoformat(job['cutoff']))[0]
    daily = event_storage.enabled(db)
    stores = ('events_legacy', 'event_catalog') if daily else ('events',)
    candidates = []
    for table in stores:
        row = db.execute(f'SELECT received FROM {table} WHERE received<? AND id<=? ORDER BY received LIMIT 1',
                         (cutoff, job['snapshot_id'])).fetchone()
        if row:
            candidates.append(row[0])
    if candidates:
        return dt.datetime.fromtimestamp(min(candidates), TAIPEI).date().isoformat()


def backup(worker, job, day):
    root = nas_directory(job['destination'])
    if not root.is_dir():
        raise AuditError(409, 'NAS 路徑無法存取，請核對 Server 帳號與共用資料夾')
    folder = f'GuardDesk-{day}-{job["id"]}-{secrets.token_hex(4)}'
    pending = audit_archive.ordinary(root / (folder + '.partial'))
    pending.mkdir()
    export = {**job, 'parameters': canonical({'start': day, 'end': day, 'basis': 'received', 'csv': False})}
    result = worker.write_directory(export, pending, worker.stop.is_set, nas=True)
    pending.rename(audit_archive.ordinary(root / folder))
    return folder, result['manifest_sha256'], result['rows']


def remove_batch(store, job):
    lo, hi = day_bounds(dt.date.fromisoformat(job['day']))
    with store.lifecycle_lock, store.connect(flush_events=False) as db:
        db.execute('PRAGMA secure_delete=ON')
        db.execute('BEGIN IMMEDIATE')
        daily = event_storage.enabled(db)
        stores = ('events_legacy', 'event_catalog') if daily else ('events',)
        rows = []
        size = 0
        for table in stores:
            ids = db.execute(f'SELECT id FROM {table} WHERE received>=? AND received<? AND id<=? ORDER BY received,id LIMIT ?',
                             (lo, hi, job['snapshot_id'], endpoint_purge.BATCH)).fetchall()
            if not ids:
                continue
            for identifier, in ids:
                row = db.execute('SELECT * FROM events WHERE id=?', (identifier,)).fetchone()
                if not event_hash_valid(row):
                    raise AuditError(409, '本機原始事件驗證失敗，停止清理')
                rows.append(row)
                size += len(row['details'])
                if size >= 512 * 1024:
                    break
            endpoint_purge.remove_indexes(db, None, rows)
            for row in rows:
                identifier = row['id']
                db.execute('INSERT INTO event_archive_links VALUES(?,?,?,?,?,?)',
                           (identifier, row['prev_hash'], row['hash'], job['id'],
                            digest(row['event_id']), digest(row['device_id'])))
                if table == 'event_catalog':
                    endpoint_purge.remove_catalog_event(db, identifier)
                else:
                    db.execute(f'DELETE FROM {table} WHERE id=?', (identifier,))
            db.execute('UPDATE audit_retention_jobs SET removed=removed+?,day_removed=day_removed+?,updated=? WHERE id=?',
                       (len(rows), len(rows), time.time(), job['id']))
            if table == 'event_catalog':
                db.execute('UPDATE audit_retention_jobs SET day_modern=1 WHERE id=?', (job['id'],))
            return True
    return False


def release_day(store, job):
    day = job['day'].replace('-', '')
    key = job['id'] + day
    with store._storage_lock, store.connect(flush_events=False) as db:
        db.execute('BEGIN IMMEDIATE')
        freed = 0
        modern = db.execute('SELECT day_modern FROM audit_retention_jobs WHERE id=?', (job['id'],)).fetchone()[0]
        if modern:
            if db.execute('SELECT 1 FROM event_catalog WHERE day=? LIMIT 1', (day,)).fetchone():
                raise AuditError(409, '該日檔仍含本次範圍之外的事件，日檔暫留')
            path = event_storage.day_file(store.path, day)
            # Pending data may never have produced a day file. The catalog
            # transaction and receipt already cover those source records.
            writer = getattr(store, 'storage_writer', None)
            if writer:
                writer.close_day(day)
            paths = [event_storage.ordinary(str(path) + suffix) for suffix in ('-wal', '-shm', '')]
            for item in paths:
                if item.is_file():
                    size = item.stat().st_size
                    item.unlink()
                    freed += size
            db.execute('DELETE FROM event_storage_daily WHERE day=?', (day,))
            db.execute('DELETE FROM event_storage_sources WHERE day=?', (day,))
        db.execute("""UPDATE audit_retention_jobs SET day='',folder='',manifest_sha256='',day_rows=0,day_modern=0,day_removed=0,
                      released=released+?,updated=? WHERE id=?""", (freed, time.time(), job['id']))
        Store.event(db, 'console', 'audit.retention_day_completed', 'info',
                    {'job_id': job['id'], 'day': job['day'], 'folder': job['folder'],
                     'manifest_sha256': job['manifest_sha256'], 'rows': job['day_rows'], 'released': freed})
    with store.readers.lock:
        store.readers.cutoffs.pop(key, None)


def process(worker):
    store = worker.store
    with store.connect(flush_events=False) as db:
        db.execute('BEGIN IMMEDIATE')
        found = db.execute("SELECT * FROM audit_retention_jobs WHERE state IN ('running','queued') ORDER BY created LIMIT 1").fetchone()
        if not found or endpoint_purge.active(db):
            return False
        job = dict(found)
        db.execute("UPDATE audit_retention_jobs SET state='running' WHERE id=?", (job['id'],))
    try:
        if not job['day']:
            with store.connect(flush_events=False) as db:
                day = next_day(db, job)
                if not day:
                    db.execute("UPDATE audit_retention_jobs SET state='completed',updated=? WHERE id=?", (time.time(), job['id']))
                    Store.event(db, 'console', 'audit.retention_completed', 'info',
                                {'job_id': job['id'], 'archived': job['archived'], 'removed': job['removed'],
                                 'released': job['released']})
                    return True
            folder, manifest_sha256, rows = backup(worker, job, day)
            with store.connect(flush_events=False) as db:
                db.execute('''UPDATE audit_retention_jobs SET day=?,folder=?,manifest_sha256=?,day_rows=?,
                              archived=archived+?,updated=? WHERE id=?''',
                           (day, folder, manifest_sha256, rows, rows, time.time(), job['id']))
            job.update(day=day, folder=folder, manifest_sha256=manifest_sha256, day_rows=rows)
        # Verify the published NAS path again, including on every restart or retry.
        folder = nas_directory(job['destination']) / job['folder']
        verified = audit_archive.verify_directory(folder, worker.stop.is_set, job['manifest_sha256'])
        if verified['rows'] != job['day_rows'] or verified['snapshot_id'] != job['snapshot_id']:
            raise AuditError(409, 'NAS 備份筆數或事件界線不符，停止清理')
        checked = time.monotonic()
        while not worker.stop.is_set():
            if store.ingest_active.is_set():
                worker.stop.wait(.1)
                continue
            if time.monotonic() - checked >= 2:
                if audit_archive.sha_file(folder / 'manifest.json') != job['manifest_sha256']:
                    raise AuditError(409, 'NAS 備份清單已變更，停止清理')
                checked = time.monotonic()
            if not remove_batch(store, job):
                break
            worker.stop.wait(.03)
        key = job['id'] + job['day'].replace('-', '')
        while not worker.stop.is_set() and store.readers.awaiting_old_readers(key):
            worker.stop.wait(.1)
        if not worker.stop.is_set():
            if audit_archive.sha_file(folder / 'manifest.json') != job['manifest_sha256']:
                raise AuditError(409, 'NAS 備份清單已變更，暫留本機日檔')
            release_day(store, job)
    except (AuditError, OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
        if not worker.stop.is_set():
            error = exc.message if isinstance(exc, AuditError) else '封存或清理中斷，請核對 NAS 存取、可用空間及備份檔後重試'
            with store.connect(flush_events=False) as db:
                db.execute("UPDATE audit_retention_jobs SET state='failed',updated=?,error=? WHERE id=?",
                           (time.time(), error, job['id']))
    return True


def save_alert(db, actor, body):
    from .mail_reports import email
    if set(body) != {'recipient'} or not isinstance(body['recipient'], str):
        raise AuditError(400, '請設定 MIS 的收件信箱')
    recipient = email(body['recipient'].strip()) if body['recipient'].strip() else ''
    db.execute("""UPDATE storage_alert SET job_id='',recipient=?
                  WHERE id=1 AND recipient<>?""", (recipient, recipient))
    Store.event(db, 'console', 'audit.storage_alert_configured', 'info',
                {'actor': actor, 'enabled': bool(recipient)})
    return {'ok': True}


def sample_volume(control):
    try:
        return shutil.disk_usage(control.parent).free
    except OSError:
        return None


def schedule_alert(db, mail, revision, credential_ready, now, free_bytes):
    db.execute('UPDATE storage_alert SET free_bytes=?,observed=? WHERE id=1', (free_bytes, now))
    if free_bytes is None or free_bytes >= THRESHOLD:
        return
    recipient = db.execute('SELECT recipient FROM storage_alert WHERE id=1').fetchone()[0]
    if not recipient or not credential_ready or not all(mail[k] for k in ('tenant_id', 'client_id', 'sender')):
        return
    day = dt.datetime.fromtimestamp(now, TAIPEI).date().isoformat()
    # Honor alerts already dispatched by older builds, even if they were keyed
    # by threshold crossings and the current alert pointer was cleared.
    last = db.execute("""SELECT id,state,updated,revision FROM mail_report_jobs WHERE kind='storage' AND day=?
                         ORDER BY (state IN ('sending','accepted','unknown')) DESC,
                                  (state='preparing') DESC,created DESC LIMIT 1""", (day,)).fetchone()
    if last:
        jid = last['id']
        if (last['state'] == 'cancelled'
                or (last['state'] == 'failed' and now - last['updated'] >= 3600)
                or (last['state'] == 'queued' and last['revision'] != revision)):
            db.execute("UPDATE mail_report_jobs SET state='queued',revision=?,updated=?,result='{}' WHERE id=?",
                       (revision, now, jid))
    else:
        jid = secrets.token_hex(16)
        db.execute("""INSERT INTO mail_report_jobs(id,dedupe,day,kind,state,revision,created,updated,actor)
                      VALUES(?,?,?,'storage','queued',?,?,?,'storage-monitor')""",
                   (jid, 'storage:' + day, day, revision, now, now))
    db.execute('UPDATE storage_alert SET job_id=? WHERE id=1 AND job_id<>?', (jid, jid))


def alert_message(db, job, control, now):
    now = time.time() if now is None else now
    if job['day'] != dt.datetime.fromtimestamp(now, TAIPEI).date().isoformat():
        return None
    alert = db.execute('SELECT recipient,free_bytes FROM storage_alert WHERE id=1 AND job_id=?', (job['id'],)).fetchone()
    if not alert or alert['free_bytes'] is None or alert['free_bytes'] >= THRESHOLD:
        return None
    volume = control.drive or control.anchor
    free = alert['free_bytes'] / 1024**3
    return {'subject': f'GuardDesk｜Server {volume} 可用空間低於 20 GiB',
            'body': {'contentType': 'Text', 'content':
                     f'GuardDesk 資料磁碟 {volume} 目前剩餘 {free:.2f} GiB。\n'
                     '請開啟管理中心「日誌備份匯出」，選擇 NAS 位置與歷史稽核日誌保留天數。'},
            'toRecipients': [{'emailAddress': {'address': alert['recipient']}}]}
