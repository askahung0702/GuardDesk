"""Private USB policy records. Never reconstruct ownership from a damaged record."""
import json
import os
import tempfile
from contextlib import suppress

from .serialization import canonical
from .update_packages import plain

INVALID = 'USB 管理紀錄損壞或不完整，保留現有設定，請 MIS 核對原始備份'
UNREADABLE = 'USB 管理紀錄無法安全讀取，保留現有設定，請 MIS 核對權限與路徑'
KEYS = ('Deny_Read', 'Deny_Write')
MAX_BYTES = 1024


def _unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError('duplicate field')
    return data


def _validate(data):
    if type(data) is not dict or data.keys() != set(KEYS):
        raise ValueError('invalid fields')
    for entry in data.values():
        if entry is None:
            continue
        if (type(entry) is not dict or entry.keys() != {'kind', 'value'}
                or type(entry['kind']) is not int or entry['kind'] != 4
                or type(entry['value']) is not int or entry['value'] not in (0, 1)):
            raise ValueError('expected DWORD policy flag')
    return data


def _read(path):
    try:
        path = plain(path)
        with path.open('rb') as stream:
            raw = stream.read(MAX_BYTES + 1)
    except FileNotFoundError:
        return None
    except (ValueError, OSError) as exc:
        raise OSError(UNREADABLE) from exc
    try:
        if len(raw) > MAX_BYTES:
            raise ValueError('oversize')
        return _validate(json.loads(raw.decode('utf-8'), object_pairs_hook=_unique))
    except (ValueError, RecursionError) as exc:
        raise OSError(INVALID) from exc


def inspect(directory):
    original = _read(directory / 'usb-original.json')
    managed = _read(directory / 'usb-managed.json')
    if managed is not None and original is None:
        raise OSError(INVALID)
    return original, managed


def publish(path, data):
    """Write and flush in the same protected directory. Never truncate the last good copy."""
    try:
        path = plain(path)
        payload = canonical(_validate(data)).encode('utf-8')
    except ValueError as exc:
        raise OSError(INVALID) from exc
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=path.name + '.', suffix='.tmp', delete=False) as stream:
            temp = stream.name
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        if temp is not None:
            with suppress(OSError):
                os.unlink(temp)
