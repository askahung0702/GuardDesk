"""Read-only current evidence, distinct from the immutable two-role job result."""
import json

from . import defender_incident, installation_health, usb_records
from .policy_progress import ONLINE_SECONDS, timestamp, availability, mapping
from .update_packages import version

TRUST = installation_health.TRUST_FIELDS
REVIEW = frozenset((*TRUST,'publisher_expired','quarantined','restored_pending','stopped','identity_error',
                    'refresh_failed','refresh_timeout','broker_error','old_broker','usb_failed','legacy',
                    'usb_invalid','usb_unreadable','native_silent'))


def verified_version(value):
    try:
        version(value)
    except ValueError:
        return ''
    return value


def connection_hint(row,now,issues):
    """Explain partial contact without treating diagnostics as permission to deploy."""
    if 'last_contact' not in row.keys() or availability(
            {'last_seen':row['last_seen'],'last_contact':row['last_contact'],'revoked':row['revoked']},now)!='partial':
        return ''
    if 'quarantined' in issues or 'restored_pending' in issues:return ''
    if 'broker_error' in issues and row['diagnostic']=='recovery_failed':
        return '更新器回報復原未完成。保留交易與備份，請 MIS 核對服務及回復紀錄，暫勿重派。'
    if 'stopped' in issues:return '主服務已停止。請 MIS 核對服務與防護紀錄。'
    if 'native_silent' in issues:return '更新器仍在線，原生 USB 回報已超過 120 秒。請先檢查原生服務與 USB 管理紀錄。'
    if row['extended_received'] and 0<=now-row['extended_received']<ONLINE_SECONDS:
        machine=mapping(json.loads(row['machine_json'])) if row['machine_json'] else {}
        if machine.get('scope')=='machine':
            if machine.get('status')=='failed':return '使用者收集器管理程序啟動失敗，請 MIS 查核端點服務。'
            if machine.get('sessions')==0:return '最近回報未偵測到登入工作階段。請在端點登入後等候一般心跳。'
            if machine.get('helpers')==0:
                if mapping(machine.get('handoff')).get('status')=='waiting':
                    return '使用者收集器在等候安裝或更新交易結束。請核對原工作結果與回復紀錄。'
                return '尚未啟動使用者收集器。請 MIS 核對登入狀態、服務及防護紀錄。'
            if type(machine.get('helpers')) is int and machine['helpers']>0:
                return '已偵測到使用者收集器，中心仍未收到近期一般心跳。請檢查端點通訊與登入狀態。'
    if not row['broker_received'] or not 0<=now-row['broker_received']<ONLINE_SECONDS:
        return '獨立更新器也沒有近期輪詢。請 MIS 核對更新器排程、連線及防護紀錄。'
    return '更新器仍有回報。請核對使用者登入與一般 Agent，等候實際心跳。'


def evaluate(row, now, target=None, since=0):
    if row is None:
        return dict(main='', native='', broker='', broker_received=0, native_received=0, checks=None,
                    issues=['stale','trust_unknown'], review=False, verified=False)
    main = verified_version(row['main_version'])
    native = verified_version(row['native_version'])
    broker = verified_version(row['broker_version'])
    goal = target or max(filter(None, (main, native)), key=version, default='')
    incident = defender_incident.projection(row['defender_health'], now)
    trust = installation_health.sanitize(json.loads(row['checks'])) if row['checks'] else None
    seen = timestamp(row['last_seen'])
    usb = timestamp(row['native_received'])
    poll = timestamp(row['broker_received'])
    stale = (not min(seen,usb,poll) or min(seen,usb,poll) < since or
             not 0 <= now-seen < ONLINE_SECONDS or not 0 <= now-usb < 120 or
             not 0 <= now-poll < ONLINE_SECONDS)
    issues = []
    if incident and incident['state'] in ('quarantined', 'restored_pending'):
        issues.append(incident['state'])
    elif incident and incident['service_state'] == 'stopped':
        issues.append('stopped')
    if row['revoked']:
        issues.append('revoked')
    if row['heartbeat_only']:
        issues.append('paused')
    if trust:
        for key in TRUST:
            if trust[key] in ('missing', 'invalid'):
                issues.append(key)
        if trust['refresh'] == 'identity_error':
            issues.append('identity_error')
        elif trust['refresh'] == 'error':
            issues.append('refresh_failed')
        elif trust['refresh'] == 'unknown':
            issues.append('refresh_pending')
    if row['refresh_state'] in ('failed', 'rolled_back') and row['refresh_version'] == goal and 'refresh_failed' not in issues:
        issues.append('refresh_failed')
    if row['refresh_state'] == 'active' and row['refresh_version'] == goal:
        issues.append('refreshing' if row['refresh_expires'] > now else 'refresh_timeout')
    if row['diagnostic'] and row['diagnostic_received'] > poll and 0 <= now-row['diagnostic_received'] < ONLINE_SECONDS:
        issues.append('broker_error')
    if row['usb_state'] == 'failed':
        if row['usb_error'] == usb_records.INVALID:
            issues.append('usb_invalid')
        elif row['usb_error'] == usb_records.UNREADABLE:
            issues.append('usb_unreadable')
    # A recent updater poll cannot vouch for the service it is about to stop.
    if usb and not 0 <= now-usb < 120:
        issues.append('native_silent' if poll and 0 <= now-poll < ONLINE_SECONDS
                      and not row['heartbeat_only'] else 'native_stale')
    if broker and goal and version(broker) < version(goal):
        issues.append('old_broker')
    if broker and version(broker) <= (0,4,126):
        issues.append('legacy')
    if not broker:
        issues.append('unknown_broker')
    if not main or not native:
        issues.append('unknown_version')
    elif main != goal or native != goal:
        issues.append('different_version')
    if stale:
        issues.append('stale')
    if row['usb_state'] != 'configured_replug_required' or row['readback'] != 1:
        issues.append('usb_failed' if row['usb_state'] == 'failed' else 'usb_pending')
    if not trust or any(trust[k] == 'unknown' for k in TRUST):
        issues.append('trust_unknown')
    if 'publisher_expires' in row.keys() and row['publisher_expires'] and row['publisher_expires'] <= now:
        issues.append('publisher_expired')
    return dict(main=main, native=native, broker=broker, broker_received=poll,
                main_received=seen,connection_hint=connection_hint(row,now,issues),
                publisher_expires=row['publisher_expires'] if 'publisher_expires' in row.keys() else None,
                review=bool(REVIEW.intersection(issues)),
                native_received=usb, checks=trust, issues=issues, verified=not issues)


def observations(db, ids=None):
    """Only current metadata. Never read audit history or treat broker polling as worker health."""
    if ids is not None and not ids:
        return {}
    sql = """SELECT d.id,d.name,d.last_seen,d.last_contact,d.revoked,d.heartbeat_only,d.defender_health,
        CASE WHEN json_type(x.body,'$.machine_agent')='object'
             THEN json_extract(x.body,'$.machine_agent') END AS machine_json,x.received AS extended_received,
        json_extract(d.inventory,'$.agent_version') AS main_version,
        json_extract(u.body,'$.worker_version') AS native_version,
        json_extract(u.body,'$.status') AS usb_state,
        json_extract(u.body,'$.error') AS usb_error,
        json_extract(u.body,'$.verified_readback') AS readback,
        json_extract(u.body,'$.publisher_expires') AS publisher_expires,
        CASE WHEN json_type(u.body,'$.installation_health')='object'
             THEN json_extract(u.body,'$.installation_health') END AS checks,
        u.received AS native_received,b.version AS broker_version,b.received AS broker_received,
        r.version AS refresh_version,r.state AS refresh_state,r.expires AS refresh_expires,
        e.code AS diagnostic,e.received AS diagnostic_received
        FROM devices d
        LEFT JOIN extended_status x ON x.device_id=d.id
        LEFT JOIN native_usb_status u ON u.device_id=d.id
        LEFT JOIN update_broker_presence b ON b.device_id=d.id
        LEFT JOIN updater_refresh r ON r.device_id=d.id
        LEFT JOIN update_diagnostics e ON e.device_id=d.id AND e.role='native'"""
    if ids is not None:
        sql += ' WHERE d.id IN (' + ','.join('?' for _ in ids) + ')'
    return {r['id']:r for r in db.execute(sql, tuple(ids or ()))}


def attach_jobs(db, jobs, now):
    """No changes to admission or execution. A completed main/native job permits broker refresh."""
    rows = observations(db, {j['device_id'] for j in jobs})
    for job in jobs:
        row = rows.get(job['device_id'])
        if row is None:
            continue
        parts = job['components']
        since = max(job['created'],job['not_before'])
        if job['status'] == 'completed':
            since = max(since, *(parts.get(k,{}).get('received',0) for k in ('main','native')))
        job['update_health'] = evaluate(row, now, job['version'], since)
        job['verified'] = (job['status'] == 'completed' and job['update_health']['verified']
                           and all(parts.get(k,{}).get('state') == 'healthy' and
                                   parts[k]['version'] == job['version'] for k in ('main','native')))


def hold_reason(health, target):
    """A diagnostic can only restrict new work, never grant permission or undo a hold."""
    issues = health['issues']
    if 'quarantined' in issues or 'restored_pending' in issues:
        return '主程式隔離或尚未確認恢復，暫停派送並交資安審查'
    if 'stopped' in issues:
        return '主服務已停止，請 MIS 核對服務狀態與防護紀錄'
    if 'root' in issues:
        return '電腦缺少公司簽署憑證，請先由公司群組原則或核准的 MSI 佈建後重查'
    if 'publisher_expired' in issues:
        return '公司簽署憑證已到期，請 MIS 確認換證計畫'
    if any(k in issues for k in (*TRUST,'identity_error')):
        return '安裝信任或更新器身分驗證異常，請 MIS 核對端點明細'
    # Use the observed legacy generation as a migration guard, not a signature verdict.
    if 'legacy' in issues and version(target) >= (0,4,139):
        return '舊更新器須先經公司核准的安裝流程移轉，請核對原端點身分與簽章'
    if 'usb_invalid' in issues:
        return usb_records.INVALID
    if 'usb_unreadable' in issues:
        return usb_records.UNREADABLE
    return ''


def wait_reason(health, target):
    """Keep a reservation, without occupying a download slot, until fresh evidence arrives."""
    issues = health['issues']
    if 'paused' in issues:
        return '目前只回報心跳，等候恢復正常模式'
    if 'native_silent' in issues:
        return '更新器在線，原生元件回報已過期，等候新的 USB 回報'
    if 'native_stale' in issues:
        return '等候原生元件重新回報'
    if 'usb_failed' in issues:
        return 'USB 策略套用失敗，保留工作並等候正常回讀'
    if 'usb_pending' in issues and (health['native_received'] or version(target) >= (0,4,139)):
        return '等候原生元件首次正常回報及 USB 策略回讀'
    # Earlier workers have no installation diagnostics. On their first upgrade
    # the incoming worker itself must confirm machine trust before reporting health.
    if 'trust_unknown' in issues and health['native'] and version(health['native']) >= (0,4,146):
        return '等候電腦憑證、站台信任與程式簽章完整回報'
    return ''


def dispatch_hold(db, did, now, target):
    row = observations(db, [did]).get(did)
    if row is None or row['revoked']:
        return '端點已撤銷或不存在'
    health = evaluate(row, now, target)
    return hold_reason(health, target) or wait_reason(health, target)
