"""Read-only Defender observations for the fixed, installed full-service worker."""
import json
import math
import ntpath
import re
import time
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from .update_packages import plain
from .windows_events import EventLog


CHANNEL = 'Microsoft-Windows-Windows Defender/Operational'
PROVIDER = 'Microsoft-Windows-Windows Defender'
PREDICATE = f"Provider[@Name='{PROVIDER}'] and (EventID=1117 or EventID=1009)"
PAGE_SIZE = 32
INITIAL_WINDOW_MS = 7 * 86400 * 1000
POLL_SECONDS = 30
MAX_PENDING = 12


def _empty_state():
    return dict(cursor=0, cursor_time=0, quarantined_at=0, restored_at=0,
                last_restore_seen_at=0, threat='', detection='', pending=[],
                overflow=False, uncertain=False)


def _valid_identity(threat, detection):
    return (isinstance(threat, str) and re.fullmatch(r'[0-9]{0,20}', threat)
            and isinstance(detection, str)
            and (not detection or str(uuid.UUID(detection)) == detection))


def _load(path):
    try:
        with plain(path).open('rb') as stream:
            raw = stream.read(4097)
    except FileNotFoundError:
        return _empty_state()
    if len(raw) > 4096:
        raise ValueError('Invalid Defender observation checkpoint')
    data = json.loads(raw)
    if not isinstance(data, dict) or data.keys() != _empty_state().keys():
        raise ValueError('Invalid Defender observation fields')
    if type(data['cursor']) is not int or not 0 <= data['cursor'] < 2**64:
        raise ValueError('Invalid Defender record cursor')
    for field in ('cursor_time', 'quarantined_at', 'restored_at', 'last_restore_seen_at'):
        if type(data[field]) not in (float, int) or not 0 <= data[field] < 253402300800:
            raise ValueError('Invalid Defender record time')
    if (bool(data['cursor']) != bool(data['cursor_time']) or
            data['restored_at'] and (not data['quarantined_at'] or data['restored_at'] < data['quarantined_at']) or
            data['last_restore_seen_at'] < data['restored_at'] or
            type(data['uncertain']) is not bool or type(data['overflow']) is not bool or
            not _valid_identity(data['threat'], data['detection']) or
            not isinstance(data['pending'], list) or len(data['pending']) > MAX_PENDING or
            any(not isinstance(key, list) or len(key) != 3 or type(key[2]) is not bool or not _valid_identity(*key[:2])
                for key in data['pending'])):
        raise ValueError('Invalid Defender observation state')
    return data


def _resources(fields):
    # Defender can include file, process and registry resources in one Path.
    # Compare the entire file resource; an occurrence in Process Name or a
    # same-named file elsewhere cannot establish which file Defender acted on.
    for key in ('path', 'resources', 'resource'):
        value = fields.get(key, '')
        for resource in re.split(r'[\r\n]+|;\s*(?=[a-z][a-z0-9_-]*:)', value, flags=re.I):
            path = resource.strip()
            if path[:5].lower() == 'file:':
                path = path[5:].lstrip().removeprefix('_')
            if path:
                yield ntpath.normcase(path.removeprefix('\\\\?\\'))


def _has_target(fields, target):
    return target in _resources(fields)


def _number(value):
    if re.fullmatch(r'[0-9]{1,20}', value):
        return int(value)
    if re.fullmatch(r'0[xX][0-9a-fA-F]{1,8}', value):
        return int(value, 16)
    return None


def install_failure_observations(started, *, ended=None):
    """Read only this attempt, independent of either installed worker. Never open flagged files."""
    from .update_native import folder
    try:
        ended = time.time() if ended is None else ended
        if not 0 < started <= ended:
            raise ValueError('Clock changed during installation')
        program = folder(38)
        roles = {ntpath.normcase(str(program / subdir / 'GuardDesk.exe')): role
                 for subdir, role in [('Updater', 'updater'), ('USBControl', 'native_worker')]}
        # A bounded reverse query favors the latest actions when the channel is busy.
        since, until = [datetime.fromtimestamp(t, timezone.utc).isoformat(timespec='microseconds').replace('+00:00','Z')
                        for t in (started, ended)]
        query = (f"*[System[Provider[@Name='{PROVIDER}'] and (EventID=1116 or EventID=1117) "
                 f"and TimeCreated[@SystemTime>='{since}' and @SystemTime<='{until}']]]")
        limit = 64
        records = EventLog(CHANNEL, (1116, 1117)).read(query, limit=limit+1, reverse=True)
        latest = {}
        for row in records[:limit]:
            event = row['event_id']
            if event not in (1116, 1117) or not started <= row['occurred'] <= ended:
                continue
            fields = {name.replace(' ', '').casefold(): value for name, value in row['data'].items()
                      if isinstance(name, str) and isinstance(value, str)}
            if event == 1117 and (_number(fields.get('actionid','')) != 2 or _number(fields.get('errorcode','')) != 0):
                continue
            resources = set(_resources(fields))
            for path in roles.keys() & resources:
                key = (roles[path], event)
                if key in latest:
                    continue
                entry = {'role':roles[path], 'action':'quarantined' if event == 1117 else 'detected',
                         'event_id':event, 'record_id':row['record_id'],
                         'time_utc':datetime.fromtimestamp(row['occurred'], timezone.utc).isoformat()}
                # A generic hash or a hash on a multi-resource action cannot identify this file.
                hashes = {value.lower() for name, value in fields.items() if name in ('filesha256', 'filesha-256')}
                if len(resources) == 1 and len(hashes) == 1:
                    value = hashes.pop()
                    if re.fullmatch('[0-9a-f]{64}', value):
                        entry['event_file_sha256'] = value
                latest[key] = entry
        return {'read_status':'partial' if len(records) > limit else 'ok',
                'events':sorted(latest.values(), key=lambda item:(item['record_id'],item['role']))}
    except (OSError, ValueError, KeyError, TypeError, OverflowError, ET.ParseError):
        return {'read_status':'unavailable', 'events':[]}


def _observe(state, record, target):
    fields = {name.replace(' ', '').casefold(): value for name, value in record['data'].items()
              if isinstance(name, str) and isinstance(value, str)}
    when = record['occurred']
    if not _has_target(fields, target):
        return
    error = _number(fields.get('errorcode', ''))
    if record['event_id'] == 1117:
        action = _number(fields.get('actionid', ''))
        if action is None or (action == 2 and error is None):
            state['uncertain'] = True
            return
        if action != 2 or error != 0:
            return
    elif record['event_id'] == 1009:
        # 1009 means successful restore. 1010 is restore failure. Some 1009
        # templates omit Error Code entirely; an explicit bad code is rejected.
        if 'errorcode' in fields and error != 0:
            state['uncertain'] = True
            return
        state['last_restore_seen_at'] = max(state['last_restore_seen_at'], when)
    else:
        return
    if when < max(state['quarantined_at'], state['restored_at']):
        return

    threat_id = _number(fields.get('threatid', ''))
    threat = '' if threat_id is None else str(threat_id)
    try:
        detection = str(uuid.UUID(fields.get('detectionid', '')))
    except ValueError:
        detection = ''
    if record['event_id'] == 1117:
        key = [threat, detection]
        # Defender may emit 1117 twice for the same detection. Distinct
        # detections of the same threat and file are separate open cases.
        if not detection or not any(pending[:2] == key for pending in state['pending']):
            if len(state['pending']) == MAX_PENDING:
                state['pending'].pop(0)
                state['overflow'] = True
            state['pending'].append([threat, detection, False])
        state.update(quarantined_at=when, restored_at=0, threat=threat, detection=detection, uncertain=False)
        return
    if not state['quarantined_at']:
        return
    matches = []
    for key in state['pending']:
        pending_threat, pending_detection, _ = key
        if threat and pending_threat and threat != pending_threat:
            continue
        if detection and pending_detection:
            if detection == pending_detection:
                matches.append(key)
        elif threat and threat == pending_threat:
            matches.append(key)
    # 1009 normally identifies the threat and exact path, but has no
    # Detection ID. Never allocate an ambiguous restore to the newest case.
    explicit = bool(detection) and len(matches) == 1 and matches[0][1] == detection
    if len(matches) > 1 or (not explicit and (state['overflow'] or any(key[2] for key in matches))):
        state['uncertain'] = True
        return
    if matches:
        key = matches[0]
        state['pending'].remove(key)
        if key[:2] == [state['threat'], state['detection']]:
            state.update(restored_at=when, uncertain=False)
    elif not threat and not detection:
        state['uncertain'] = True


class DefenderDiagnostic:
    """Single protected broker owns this checkpoint; publish only times and read status."""
    def __init__(self, state_dir):
        self.path = Path(state_dir) / 'defender-diagnostic.json'
        self._state = None
        self._source = None
        self._next = 0
        self._last_empty = 0
        self._view = dict(read_status='unknown', quarantined_at=0, restored_at=0, last_restore_seen_at=0)

    def snapshot(self):
        clock = time.monotonic()
        if clock < self._next:
            return self._view.copy()
        self._next = clock + POLL_SECONDS
        try:
            if self._state is None:
                self._state = _load(self.path)
                self._view.update({k: self._state[k] for k in self._view if k != 'read_status'})
            if self._source is None:
                self._source = EventLog(CHANNEL, (1117, 1009))
            from .update_native import folder
            target = ntpath.normcase(str(folder(38) / 'USBControl' / 'GuardDesk.exe'))
            self._poll(target)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, ET.ParseError):
            self._view['read_status'] = 'unknown'
        return self._view.copy()

    def _poll(self, target):
        state = {**self._state, 'pending': self._state['pending'].copy()}
        cursor = state['cursor']
        gap = False
        if cursor:
            # An ID can be reused after clearing the channel. Verify the
            # timestamp as well, before advancing over subsequent records.
            anchor = self._source.read(f'*[System[{PREDICATE} and EventRecordID={cursor}]]', limit=1)
            if not anchor or anchor[0]['occurred'] != state['cursor_time']:
                gap = True
                state.update(cursor=0, cursor_time=0)
                if state['pending']:
                    # Missing records may have introduced another detection
                    # of the same threat. Only an explicit detection ID can
                    # resolve an old open case across such a gap.
                    state.update(pending=[[key[0], key[1], True] for key in state['pending']], uncertain=True)
                cursor = 0
        now = time.time()
        window = INITIAL_WINDOW_MS
        if not cursor and 0 < self._last_empty <= now:
            window = min(window, int((now - self._last_empty + 300) * 1000))
        condition = (f'EventRecordID>{cursor}' if cursor else
                     f'TimeCreated[timediff(@SystemTime) <= {window}]')
        records = self._source.read(f'*[System[{PREDICATE} and {condition}]]', limit=PAGE_SIZE + 1)
        self._last_empty = now if not cursor and not records else 0
        for record in records[:PAGE_SIZE]:
            rid, when = record['record_id'], record['occurred']
            if not (state['cursor'] < rid < 2**64 and math.isfinite(when) and 0 < when <= now + 120):
                raise ValueError('Unexpected Defender event order or timestamp')
            _observe(state, record, target)
            state.update(cursor=rid, cursor_time=when)
        self._view.update({k: state[k] for k in self._view if k != 'read_status'})
        if state != self._state:
            from .update_client import save
            save(self.path, state)
            self._state = state
        complete = not gap and len(records) <= PAGE_SIZE and not state['uncertain']
        self._view['read_status'] = 'ok' if complete else 'unknown'
