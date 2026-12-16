"""MIS-controlled repair tracking. Only a fresh read-only check crosses to the worker.

No certificate, executable, installation grant or command can be supplied here.
The operator uses the independently approved interactive maintenance procedure.
"""
import re
import secrets
import time

from . import installation_health, update_health
from .management import ManagementError
from .store import Store
from .update_packages import version

FIRST_CHECK = (0, 4, 148)
FIRST_REPORT = (0, 4, 146)
MAX_BATCH = 100
TTL = 7 * 86400
BLOCKING = frozenset(('quarantined', 'restored_pending', 'stopped', 'revoked', 'identity_error',
                      'publisher', 'enrollment', 'legacy', 'publisher_expired', 'refresh_failed',
                      'refresh_timeout', 'usb_invalid', 'usb_unreadable'))
TOKEN = re.compile('[0-9a-f]{32}')


def read_diagnostics(body, report):
    if 'certificate_check' in body:
        check = body['certificate_check']
        if not isinstance(check, str) or not TOKEN.fullmatch(check) or not report.get('installation_health'):
            raise ValueError('憑證檢查識別碼不正確')
    if 'publisher_expires' in body:
        expiry = body['publisher_expires']
        if (type(expiry) is not int or not 0 < expiry <= 253402300799
                or report.get('installation_health', {}).get('root') != 'ok'):
            raise ValueError('公司憑證到期日不正確')
        report['publisher_expires'] = expiry


def expiry_level(expiry, now):
    if not expiry:
        return 'unknown'
    if expiry <= now:
        return 'expired'
    return next((str(days) for days in (30, 60, 90) if expiry-now <= days*86400), 'ok')


def warn_expiry(db, did, expiry, previous, now):
    """One audit event per device, expiry day and warning band, without a history scan."""
    level = expiry_level(expiry, now)
    if level in ('ok', 'unknown') or previous == level:
        return
    Store.event(db, did, 'certificate.expiry', 'warning', dict(level=level, expires=expiry),
                event_id=f'certificate-expiry-{did}-{expiry // 86400}-{level}')


def unclaimed(db, did, now):
    """Only a never-claimed dispatch reservation can be linked after scheduling."""
    row = db.execute("""SELECT j.id,j.expires FROM update_jobs j
        JOIN update_dispatch_jobs p ON j.id=p.job_id
        WHERE j.device_id=? AND j.status='reserved' AND j.expires>? AND p.legacy_preflight=0
        AND NOT EXISTS (SELECT 1 FROM update_status s WHERE s.job_id=j.id
                         AND (s.state!='queued' OR s.received!=0))
        AND NOT EXISTS (SELECT 1 FROM certificate_repairs t WHERE t.job_id=j.id)
        ORDER BY j.created DESC LIMIT 1""", (did, now)).fetchone()
    return (row['id'],row['expires']) if row else (None,None)


def eligible(health):
    # A second signature problem is not proof of a missing root alone.
    checks = health['checks'] or {}
    return bool(health['native'] and version(health['native']) >= FIRST_REPORT
                and checks.get('root') == 'missing'
                and installation_health.complete({**checks, 'root': 'ok'})
                and not BLOCKING.intersection(health['issues']))


def approvable(health):
    # A separate company policy may already have supplied the certificate
    # between the reservation and the MIS operator reviewing the ticket.
    return (not (BLOCKING | {'stale','paused'}).intersection(health['issues'])
            and (eligible(health) or installation_health.complete(health['checks'])))


def record(db, ticket, event, actor):
    detail = dict(ticket=ticket['id'], action=ticket['kind'], actor=actor)
    if ticket['job_id']:
        detail['job_id'] = ticket['job_id']
    Store.event(db, ticket['device_id'], 'certificate.' + event,
                'info' if event in ('checked', 'verified', 'recheck') else 'warning', detail)


def finish(db, ticket, state, actor, now):
    changed = db.execute('UPDATE certificate_repairs SET state=?,finished=? WHERE id=? AND finished IS NULL',
                         (state, now, ticket['id'])).rowcount
    if not changed:
        return
    if ticket['job_id'] and state != 'verified':
        db.execute("UPDATE update_jobs SET status='cancelled' WHERE id=? AND status='reserved'", (ticket['job_id'],))
    record(db, ticket, state, actor)


def cancelled(db, job_id, actor, now):
    ticket = db.execute('SELECT * FROM certificate_repairs WHERE job_id=? AND finished IS NULL', (job_id,)).fetchone()
    if ticket:
        finish(db, ticket, 'cancelled', actor, now)


def current(db, did, now):
    ticket = db.execute('SELECT * FROM certificate_repairs WHERE device_id=? AND finished IS NULL', (did,)).fetchone()
    if ticket and ticket['expires'] <= now:
        finish(db, ticket, 'expired', 'system', now)
        return None
    return ticket


def create(db, did, health, actor, now, kind='repair', job_id=None, expires=None):
    if current(db, did, now):
        return None
    if kind == 'repair' and not eligible(health):
        return None
    ticket = dict(id=secrets.token_hex(16), device_id=did, job_id=job_id, actor=actor,
                  kind=kind, state='requested' if kind == 'repair' else 'checking',
                  created=now, requested=now, worker=health['native'], expires=expires or now+TTL,
                  challenge=secrets.token_hex(16))
    db.execute("""INSERT INTO certificate_repairs
        (id,device_id,job_id,kind,state,actor,created,expires,challenge,requested,worker)
        VALUES (:id,:device_id,:job_id,:kind,:state,:actor,:created,:expires,:challenge,:requested,:worker)""", ticket)
    record(db, ticket, ticket['state'], actor)
    return ticket['id']


def blocked(db, job_id):
    return bool(db.execute("SELECT 1 FROM certificate_repairs WHERE job_id=? AND state!='verified'",
                           (job_id,)).fetchone())


def reply(db, did, body, report):
    """Called in the same transaction as the authenticated native USB report."""
    now = time.time()
    result = {'ok': True}
    native = update_health.verified_version(report.get('worker_version'))
    if not native or version(native) < FIRST_REPORT:
        return result  # e.g. the legacy uninstall handshake carries no certificate report
    ticket = current(db, did, now)
    if not ticket:
        return result
    checks = report.get('installation_health')
    if now <= ticket['requested']:
        return result
    if ticket['worker'] and version(native) < version(ticket['worker']):
        return result
    if version(native) >= FIRST_CHECK:
        if body.get('certificate_check') != ticket['challenge']:
            return dict(result, certificate_check=ticket['challenge'])
    elif now-ticket['requested'] < 600:
        # 146/147 cannot echo a challenge. Wait past their full sample lifetime,
        # not just one poll, before accepting any legacy evidence.
        return result
    if not checks:
        return result
    if ticket['kind'] == 'check':
        finish(db, ticket, 'checked', 'endpoint', now)
        return result
    row = update_health.observations(db, [did])[did]
    health = update_health.evaluate(row, now)
    if BLOCKING.intersection(health['issues']):
        finish(db, ticket, 'failed', 'system', now)
    elif (ticket['state'] == 'approved' and installation_health.complete(checks)
          and (version(native) < FIRST_CHECK or report.get('publisher_expires', 0) > now)):
        # A fresh report only clears this restriction. Normal admission and
        # the updater's local signature and rollback checks are still required.
        finish(db, ticket, 'verified', 'endpoint', now)
    return result


def perform(db, user, body):
    from . import update_dispatch
    action = body.get('action')
    if (not isinstance(action, str) or action not in ('request', 'approve', 'recheck', 'cancel', 'fail')
            or set(body) != {'action', 'targets', 'confirm'} or body['confirm'] != action):
        raise ManagementError(400, '請確認憑證作業')
    targets = body['targets']
    if not isinstance(targets, list) or not 1 <= len(targets) <= MAX_BATCH:
        raise ManagementError(400, '一次可選取 1 至 100 台')
    selected = {}
    for item in targets:
        if (not isinstance(item, dict) or set(item) != {'device_id', 'ticket'}
                or not isinstance(item['device_id'], str) or not re.fullmatch('[0-9a-f]{24}', item['device_id'])
                or item['device_id'] in selected or not isinstance(item['ticket'], str)
                or item['ticket'] and not TOKEN.fullmatch(item['ticket'])):
            raise ManagementError(400, '端點或修復工作識別碼不正確')
        selected[item['device_id']] = item['ticket']
    now, actor = time.time(), user['username']
    rows = update_health.observations(db, selected)
    changed = []
    for did, expected in selected.items():
        row = rows.get(did)
        if not row or row['revoked']:
            continue
        ticket = current(db, did, now)
        if (ticket['id'] if ticket else '') != expected:
            continue  # never approve a replacement ticket from an old browser tab
        health = update_health.evaluate(row, now)
        if action == 'request' and not ticket:
            jid, expires = unclaimed(db, did, now)
            if update_dispatch.conflicts(db, did, now, jid or '') or not create(
                    db, did, health, actor, now, job_id=jid, expires=expires):
                continue
        elif action in ('cancel', 'fail') and ticket:
            finish(db, ticket, 'cancelled' if action == 'cancel' else 'failed', actor, now)
        elif action == 'approve' and ticket and ticket['state'] == 'requested':
            if (not approvable(health)
                    or update_dispatch.conflicts(db, did, now, ticket['job_id'] or '')):
                continue
            db.execute("""UPDATE certificate_repairs SET state='approved',approved_by=?,approved_at=?,
                          challenge=?,requested=? WHERE id=?""",
                       (actor, now, secrets.token_hex(16), now, expected))
            record(db, ticket, 'approved', actor)
        elif action == 'recheck' and not ticket:
            if not health['native'] or version(health['native']) < FIRST_REPORT:
                continue
            if not create(db, did, health, actor, now, kind='check'):
                continue
        elif action == 'recheck' and now-ticket['requested'] >= 30:
            db.execute('UPDATE certificate_repairs SET challenge=?,requested=? WHERE id=?',
                       (secrets.token_hex(16), now, expected))
            record(db, ticket, 'recheck', actor)
        else:
            continue
        changed.append(did)
    return dict(changed=changed, skipped=[did for did in selected if did not in changed])


def catalog(db, query):
    if set(query) - {'q', 'state', 'page', 'device_id'} or any(len(v) != 1 for v in query.values()):
        raise ManagementError(400, '憑證查詢條件不正確')
    now = time.time()
    did = query.get('device_id', [''])[0]
    if did:
        if not re.fullmatch('[0-9a-f]{24}', did):
            raise ManagementError(400, '端點識別碼不正確')
        history = db.execute("""SELECT t.id,t.created,t.actor,t.approved_by,t.approved_at,t.kind,
            t.state,t.finished,t.expires,t.job_id FROM certificate_repairs t
            JOIN devices d ON d.id=t.device_id AND d.revoked=0 WHERE t.device_id=?
            ORDER BY t.created DESC LIMIT 30""", (did,))
        return {'history': [dict(t, state='expired' if not t['finished'] and t['expires'] <= now
                                 else t['state']) for t in history]}
    term, state, page = (query.get(k, [default])[0] for k, default in (('q',''),('state','all'),('page','1')))
    counts = dict(all=0, missing=0, warning=0, unknown=0, review=0, ok=0, active=0)
    if state not in counts or len(term) > 80 or not re.fullmatch('[1-9][0-9]{0,5}', page):
        raise ManagementError(400, '搜尋或頁碼不正確')
    tickets = {r['device_id']:r for r in db.execute("""SELECT device_id,id,state,expires,job_id,kind
        FROM certificate_repairs WHERE finished IS NULL AND expires>?""", (now,))}
    rows = []
    for did, row in update_health.observations(db).items():
        if row['revoked'] or term.casefold() not in row['name'].casefold():
            continue
        health = update_health.evaluate(row, now)
        checks = health['checks'] or {}
        issues = set(health['issues'])
        expiry = row['publisher_expires']
        level = expiry_level(expiry, now)
        if BLOCKING.intersection(issues) or issues.intersection(('signature', 'broker_signature')):
            status = 'review'
        elif 'root' in issues:
            status = 'missing'
        elif not installation_health.complete(checks) or not 0 <= now-health['native_received'] < 120:
            status = 'unknown'
        else:
            status = 'warning' if level in ('30', '60', '90') else 'ok'
        active = tickets.get(did)
        counts['all'] += 1
        counts[status] += 1
        counts['active'] += int(bool(active))
        if state not in ('all', status) and not (active and state == 'active'):
            continue
        rows.append(dict(device_id=did, name=row['name'], status=status, root=checks.get('root', 'unknown'),
                         native=health['native'], received=health['native_received'], expires=expiry, level=level,
                         issues=sorted(issues), eligible=eligible(health), ticket=active['id'] if active else '',
                         phase=active['state'] if active else '', linked=bool(active and active['job_id']),
                         can_approve=approvable(health)))
    rows.sort(key=lambda item:(not bool(item['ticket']),item['name'].casefold(),item['device_id']))
    pages = max(1, (len(rows)+49)//50)
    number = min(int(page), pages)
    visible = rows[(number-1)*50:number*50]
    # Only look up the latest outcome for the displayed page, not fleet history.
    for item in visible:
        if item['ticket']:
            continue
        last = db.execute('SELECT state,finished FROM certificate_repairs WHERE device_id=? '
                          'ORDER BY created DESC LIMIT 1', (item['device_id'],)).fetchone()
        if last:
            item['last'] = last['state'] if last['finished'] else 'expired'
    return dict(rows=visible, counts=counts, total=len(rows), page=number, pages=pages)
