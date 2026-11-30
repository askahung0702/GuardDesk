"""Merge the updater's limited Defender evidence with an ordinary Agent heartbeat."""
import json

from .management import ManagementError
from .policy_progress import ONLINE_SECONDS
from .serialization import canonical
from .update_packages import version


FIELDS = {'role', 'version', 'read_status', 'service_state', 'observed_at', 'quarantined_at', 'restored_at',
          'last_restore_seen_at'}


def validate(body, now):
    if (not isinstance(body, dict) or set(body) != FIELDS or body['role'] != 'native'
            or body['read_status'] not in ('ok', 'unknown')
            or body['service_state'] not in ('running', 'stopped', 'unknown')):
        raise ManagementError(400, '端點防護診斷欄位不正確')
    version(body['version'])
    observed, quarantine, restored = (body[k] for k in ('observed_at', 'quarantined_at', 'restored_at'))
    last_restore = body['last_restore_seen_at']
    if (any(type(value) not in (float, int) or not 0 <= value <= now + 300
            for value in (observed, quarantine, restored, last_restore))
            or not observed or quarantine > observed or not restored <= last_restore <= observed
            or (restored and (not quarantine or restored < quarantine))):
        raise ManagementError(400, '端點防護診斷時間不正確')


def fresh_service(state, now):
    return (0 <= now - state['received_at'] < ONLINE_SECONDS
            and abs(now - state['observed_at']) < ONLINE_SECONDS)


def recovery_boundary(state):
    # A path-only restoration can establish the need for a health check when
    # the isolation record rolled out. It cannot close a known, unmatched case.
    if state.get('quarantined_at') and not state.get('restored_at'):
        return 0
    return state.get('last_restore_seen_at', 0)


def confirm_recovery(state, now):
    boundary = recovery_boundary(state)
    if (boundary and not state.get('recovered_at')
            and state.get('heartbeat_at', 0) > state['restore_received_at']
            and 0 <= now - state['heartbeat_at'] < ONLINE_SECONDS
            and state['service_state'] == 'running' and state['read_status'] == 'ok'
            and state['observed_at'] >= boundary and fresh_service(state, now)):
        state['recovered_at'] = now


def save(db, device, state):
    data = canonical(state)
    if data != device['defender_health']:
        db.execute('UPDATE devices SET defender_health=? WHERE id=?', (data, device['id']))


def observe(db, device, body, now):
    """Called in the authenticated update request's write transaction."""
    validate(body, now)
    state = json.loads(device['defender_health'])
    previous_observation = state.get('observed_at', 0)
    quarantine = body['quarantined_at']
    seen = body['last_restore_seen_at']
    if seen >= device['enrolled_at'] and seen > state.get('last_restore_seen_at', 0):
        state.update(last_restore_seen_at=seen, restore_received_at=now, heartbeat_at=0, recovered_at=0)
    if quarantine and quarantine >= device['enrolled_at'] and quarantine > state.get('quarantined_at', 0):
        state.update(quarantined_at=quarantine, restored_at=0, restore_received_at=0, heartbeat_at=0, recovered_at=0)
    if (quarantine and quarantine == state.get('quarantined_at')
            and body['restored_at'] > state.get('restored_at', 0)):
        state.update(restored_at=body['restored_at'], restore_received_at=now, heartbeat_at=0, recovered_at=0)
    # A missing/rolled log or an old incident must never erase positive evidence.
    if state.get('quarantined_at') or state.get('last_restore_seen_at') or body['read_status'] == 'unknown':
        if body['observed_at'] > previous_observation:
            state.update(read_status=body['read_status'], service_state=body['service_state'],
                         observed_at=body['observed_at'], received_at=now)
        confirm_recovery(state, now)
    elif body['observed_at'] > previous_observation:
        state = {}
    save(db, device, state)
    return {'ok': True}


def heartbeat(db, device, now):
    if device['defender_health'] == '{}':
        return
    state = json.loads(device['defender_health'])
    if recovery_boundary(state) and not state.get('recovered_at') and now > state['restore_received_at']:
        state['heartbeat_at'] = now
        confirm_recovery(state, now)
        save(db, device, state)


def projection(raw, now):
    state = json.loads(raw)
    if not state:
        return None
    if state.get('recovered_at'):
        label = 'recovered'
    elif recovery_boundary(state):
        label = 'restored_pending'
    elif state.get('quarantined_at'):
        label = 'quarantined'
    else:
        label = 'unknown'
    return {'state': label, 'quarantined_at': state.get('quarantined_at', 0),
            'restored_at': state.get('restored_at', 0), 'recovered_at': state.get('recovered_at', 0),
            'last_restore_seen_at': state.get('last_restore_seen_at', 0),
            'read_status': state['read_status'],
            'service_state': state['service_state'] if fresh_service(state, now) else 'unknown'}
