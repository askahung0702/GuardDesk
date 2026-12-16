"""Local audit upload scheduling and receipts. The center protocol stays unchanged."""
import hashlib
import json
import logging
import math
import random
import sqlite3
import time
from contextlib import closing, contextmanager

from .document_writes import excluded_unconfirmed_write
from .file_access import ACCESS_BURST, ACCESS_SECOND, access_identity, security_shortcut_access, shell_shortcut_access
from .file_exclusions import TMP_FILE_RULE, excluded_activity, tmp_file
from . import audit_collection
from .serialization import canonical
from .transport_errors import Backoff, link_retry_floor, link_state


LOG = logging.getLogger('guarddesk.agent')
NORMAL_MIN = 60
NORMAL_MAX = 120
# Remember completed deliveries through a delayed collector replay. The count
# limit still bounds disk usage on busy devices; in-flight IDs never expire.
RECEIPT_SECONDS = 24 * 60 * 60
MAX_RECEIPTS = 8192
URGENT = "json_extract(payload,'$.severity') IN ('warning','critical')"
SCHEMA = f"""
    CREATE INDEX IF NOT EXISTS outbox_urgent_created ON outbox(created,event_id) WHERE {URGENT};
    CREATE TABLE IF NOT EXISTS upload_receipts(
        observation TEXT PRIMARY KEY, wire_id TEXT NOT NULL, acknowledged REAL);
    CREATE INDEX IF NOT EXISTS upload_receipts_time ON upload_receipts(acknowledged);
    CREATE INDEX IF NOT EXISTS upload_reserved_ids ON upload_receipts(wire_id) WHERE acknowledged IS NULL;
    CREATE TRIGGER IF NOT EXISTS upload_release_reservation AFTER DELETE ON outbox BEGIN
        DELETE FROM upload_receipts WHERE wire_id=OLD.event_id AND acknowledged IS NULL;
    END;
"""


@contextmanager
def sender(state, wait):
    """Use an OS-released SQLite writer lock without blocking writes to the real outbox."""
    with closing(sqlite3.connect(str(state) + '.upload-lock', timeout=15 if wait else 0)) as lock:
        try:
            lock.execute('BEGIN IMMEDIATE')
        except sqlite3.OperationalError as exc:
            if getattr(exc, 'sqlite_errorcode', None) not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise
            if wait:
                raise ConnectionError('另一個程序正在上傳；事件保留於端點') from exc
            yield False
        else:
            yield True


class UploadSchedule:
    def __init__(self):
        self.retry = Backoff(5, 60)
        self.next_batch = time.monotonic() + random.uniform(NORMAL_MIN, NORMAL_MAX)
        self.next_probe = 0
        self.expedited = False

    def poll(self, agent, stop=None):
        now = time.monotonic()
        if now < self.next_probe or not self.retry.ready():
            return
        self.next_probe = now + 2
        try:
            if now < self.next_batch:
                with agent.db() as db:
                    urgent = db.execute(f'SELECT 1 FROM outbox WHERE {URGENT} LIMIT 1').fetchone()
                    if not urgent:
                        if not self.expedited and db.execute('SELECT 1 FROM outbox LIMIT 1 OFFSET 99').fetchone():
                            self.next_batch = min(self.next_batch, now + random.uniform(5, 25))
                            self.expedited = True
                        return
            result = agent.flush(max_batches=1, require_empty=False, stop=stop)
        except (OSError, ValueError, sqlite3.Error) as exc:
            state = {'state':'local_queue_error'} if isinstance(exc, sqlite3.Error) else link_state(exc)
            if not self.retry.failures:
                LOG.warning('事件補送未完成（%s）；紀錄保留本機待補送', state['state'])
            self.retry.failure(link_retry_floor(state))
            self.next_batch = now
            return
        self.retry.success()
        self.expedited = result['pending']
        delay = random.uniform(2, 8) if result['pending'] else random.uniform(NORMAL_MIN, NORMAL_MAX)
        self.next_batch = time.monotonic() + delay


def native_document_observation(kind, details):
    if details.get('source') != 'windows_etw_file_io' or not details.get('path'):
        return False
    if kind == 'file.opened' and details.get('deduplication') in (ACCESS_SECOND, ACCESS_BURST):
        return access_identity(details) is not None
    if not all(type(details.get(k)) is int and details[k] > 0 for k in ('native_open_id', 'process_id')):
        return False
    if kind == 'file.opened':
        return details.get('evidence') in ('completed_native_open', 'completed_native_read')
    if kind == 'file.written':
        return (details.get('aggregation') == 'completed_write_burst'
                and all(details.get(k) is not None for k in ('first_write_observed', 'last_write_observed')))
    return (kind == 'file.copy_candidate' and details.get('evidence') == 'completed_io_range_candidate'
            and type(details.get('source_open_id')) is int and details['source_open_id'] > 0
            and bool(details.get('destination_path')))


def access_second_key(occurred, details):
    identity = access_identity(details)
    last = details.get('last_access_observed', occurred)
    if (identity is None or type(occurred) not in (int, float) or type(last) not in (int, float)
            or not math.isfinite(occurred) or not math.isfinite(last) or math.floor(last) != math.floor(occurred)):
        return None
    return 'obs:' + hashlib.sha256(canonical([ACCESS_SECOND, math.floor(occurred), identity]).encode()).hexdigest()


def evidence_key(kind,severity,occurred,details):
    if kind == 'file.opened' and severity == 'info' and details.get('deduplication') == ACCESS_SECOND:
        key = access_second_key(occurred, details)
        if key is not None:
            return key
    if kind == 'file.opened' and severity=='info' and details.get('deduplication')==ACCESS_BURST:
        identity = access_identity(details)
        last = details.get('last_access_observed')
        if (identity is not None and type(last) in (int,float) and 0 < last-occurred < 1
                and math.floor(last) == math.floor(occurred)+1):
            return 'obs:' + hashlib.sha256(canonical([ACCESS_BURST,math.floor(occurred),identity]).encode()).hexdigest()
    return 'obs:' + hashlib.sha256(canonical([kind,severity,occurred,details]).encode()).hexdigest()


def document_event_keys(device_id, kind, occurred, details):
    if device_id and native_document_observation(kind, details):
        key=canonical([device_id,evidence_key(kind,'info',occurred,details)])
        return hashlib.sha256(key.encode()).hexdigest()[:32],key
    return None,None


def visit_identity(event_id, domain_id):
    """Only domain-mode visits use the collector's shared per-second identity."""
    return 'obs:' + domain_id if domain_id is not None else 'id:' + event_id


def confirmed_visits(db, device_id, visits):
    """One indexed lookup per bounded history page. Pending or stale IDs must retry."""
    if not device_id or not visits:
        return set()
    keys = {canonical([device_id, visit_identity(eid, domain_id)]): eid
            for eid, domain_id in visits.items()}
    now = time.time()
    placeholders = ','.join('?' for _ in keys)
    rows = db.execute(f'SELECT observation FROM upload_receipts WHERE observation IN ({placeholders}) '
                      'AND acknowledged BETWEEN ? AND ?', (*keys, now - RECEIPT_SECONDS, now))
    return {keys[row[0]] for row in rows}


def observation(event, device_id):
    """Only correlate independent envelopes when the collector identifies the operation."""
    details = event['details']
    kind = event['kind']
    source = details.get('source')
    if kind == 'web.navigation' and event['severity'] == 'info':
        domain_id = audit_collection.domain_visit_id(device_id, event['occurred'], details)
        if domain_id is not None:
            # Also group older queued visits after the current policy redacts their URL.
            return visit_identity(event['event_id'], domain_id)
    windows_record = (source in ('windows_security', 'windows_applocker')
                      and type(details.get('record_id')) is int
                      and type(details.get('windows_event_id')) is int)
    upload = (source == 'browser_webrequest' and details.get('upload_id')
              and kind in ('web.upload_response', 'web.upload_failed', 'web.upload_interrupted'))
    if windows_record or native_document_observation(kind, details) or upload:
        return evidence_key(kind,event['severity'],event['occurred'],details)
    return 'id:' + event['event_id']


def queued_policy(db):
    from .policy import decode_agent_policy
    row = db.execute("SELECT value FROM state WHERE key='policy'").fetchone()
    if row:
        return decode_agent_policy(json.loads(row[0]))
    # The protected worker keeps its own machine policy in the same transaction.
    options = db.execute("SELECT value FROM state WHERE key='extended_collection_options'").fetchone()
    legacy = db.execute("SELECT value FROM state WHERE key='extended_policy'").fetchone()
    packet = {'body': json.loads(legacy[0]) if legacy else {}}
    if options:
        packet['collection_options'] = json.loads(options[0])
    return decode_agent_policy(packet)


def prepare(db, rows, device_id):
    """Resolve existing receipts across the selected batch before reserving new wire IDs."""
    now = time.time()
    outgoing = {}
    keys = {}
    local_keys = {}
    excluded_ids = []
    policy_packet = None
    eligible = []
    db.execute('BEGIN IMMEDIATE')
    for local_id, payload in rows:
        event = json.loads(payload)
        kind, details = event['kind'], event['details']
        path = (details.get('path') or details.get('source_path') or details.get('destination_path')) if isinstance(details,dict) else None
        if kind.startswith('file.') and isinstance(path,str) and tmp_file(path):
            if policy_packet is None:
                policy_packet = queued_policy(db)
            rules = policy_packet['body']['file_audit']['exclude_paths']
            if TMP_FILE_RULE in rules and excluded_activity(kind,details,(TMP_FILE_RULE,),event['severity']):
                excluded_ids.append((local_id,))
                continue
        if kind == 'application.stopped' or audit_collection.browser_kind(kind):
            if policy_packet is None:
                policy_packet = queued_policy(db)
            policy = policy_packet['body']
            if audit_collection.browser_kind(kind):
                account = audit_collection.browser_account(kind, details)
                policy = policy_packet.get('user_policies', {}).get(account, policy_packet)['body']
                event['details'] = audit_collection.browser_details(kind, details, policy)
            if event['details'] is None or audit_collection.excluded_stop(kind, event['severity'], details, policy):
                excluded_ids.append((local_id,))
                continue
        if (excluded_unconfirmed_write(kind, event['severity'], details) or event['severity']=='info'
                and ((kind=='file.opened' and shell_shortcut_access(details)) or security_shortcut_access(kind,details))):
            excluded_ids.append((local_id,))
            continue
        identity = observation(event, device_id)
        key = canonical([device_id, identity])
        if kind == 'file.opened' and event['severity'] == 'info' and details.get('deduplication') != ACCESS_SECOND:
            shared = access_second_key(event['occurred'], details)
            if shared is not None:
                shared_key = canonical([device_id, shared])
                db.execute('INSERT INTO upload_receipts(observation,wire_id,acknowledged) '
                           'SELECT ?,wire_id,acknowledged FROM upload_receipts WHERE observation=? '
                           'AND (acknowledged IS NULL OR acknowledged BETWEEN ? AND ?) '
                           'ON CONFLICT(observation) DO UPDATE SET wire_id=excluded.wire_id,acknowledged=excluded.acknowledged '
                           'WHERE upload_receipts.acknowledged NOT BETWEEN ? AND ? OR '
                           '(upload_receipts.acknowledged IS NULL AND excluded.acknowledged IS NOT NULL)',
                           (shared_key,key,now-RECEIPT_SECONDS,now,now-RECEIPT_SECONDS,now))
                db.execute('DELETE FROM upload_receipts WHERE observation=? AND acknowledged IS NULL', (key,))
                identity, key = shared, shared_key
        eligible.append((local_id, event, identity, key))
    acknowledged = set()
    for local_id, event, identity, key in eligible:
        local_keys[local_id] = key
        if key in keys:
            if local_id == keys[key] and local_id in outgoing:
                outgoing[local_id] = event
            continue
        receipt = db.execute('SELECT wire_id,acknowledged FROM upload_receipts WHERE observation=?',
                             (key,)).fetchone()
        if receipt and receipt[1] is not None and now - RECEIPT_SECONDS <= receipt[1] <= now:
            keys[key] = receipt[0]
            acknowledged.add(receipt[0])
            continue
        if identity.startswith('obs:'):
            if receipt and receipt[1] is None:
                event['event_id'] = receipt[0]
            else:
                db.execute('INSERT OR REPLACE INTO upload_receipts VALUES (?,?,NULL)', (key, event['event_id']))
        keys[key] = event['event_id']
        wire_id = event['event_id']
        if wire_id not in outgoing or local_id == wire_id:
            outgoing[wire_id] = event
    # Apply the current collection policy to older queued writes before any
    # request. Unsent exclusions should never create an upload receipt.
    if excluded_ids:
        db.executemany('DELETE FROM outbox WHERE event_id=?', excluded_ids)
        db.executemany('DELETE FROM outbox_priority WHERE event_id=?', excluded_ids)
    return [event for eid,event in outgoing.items() if eid not in acknowledged], keys, local_keys


def confirm(db, keys, accepted):
    stamp = time.time()
    db.executemany('UPDATE upload_receipts SET acknowledged=? WHERE wire_id=? AND acknowledged IS NULL',
                   ((stamp,eid) for eid in accepted))
    remember(db, keys, accepted, stamp)


def remember(db, keys, accepted, stamp):
    # confirm() has already marked reserved IDs and their aliases. Fill missing
    # receipts and refresh stale ones without deleting and re-indexing them.
    db.executemany('INSERT INTO upload_receipts VALUES (?,?,?) ON CONFLICT(observation) '
                   'DO UPDATE SET wire_id=excluded.wire_id, acknowledged=excluded.acknowledged '
                   'WHERE wire_id IS NOT excluded.wire_id OR acknowledged IS NOT excluded.acknowledged',
                   ((key, eid, stamp) for key, eid in keys.items() if eid in accepted))
    db.execute('DELETE FROM upload_receipts WHERE rowid IN (SELECT rowid FROM upload_receipts '
               'WHERE acknowledged < ? ORDER BY acknowledged LIMIT 200)', (stamp - RECEIPT_SECONDS,))
    db.execute('DELETE FROM upload_receipts WHERE rowid IN (SELECT rowid FROM upload_receipts '
               'WHERE acknowledged IS NOT NULL ORDER BY acknowledged DESC LIMIT -1 OFFSET ?)', (MAX_RECEIPTS,))
