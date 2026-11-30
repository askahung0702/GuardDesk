"""Recovery records for local administrative removal of an incomplete GuardDesk installation."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import time
import uuid

from tools.endpoint_fresh_cleanup import CleanupError, io_path, optional_entries, plain
from tools.endpoint_remove import LEDGERS, digest, json_file


# Only files used by the shipped control owners for recovery. The Agent DB,
# identity, keys, queues and user documents are outside this list.
RECORDS = (*LEDGERS, 'windows/sacl-backup.json', 'windows/audit-original.json',
           'windows/audit-policy.csv', 'windows/qos-owned.json',
           'applications/applocker-original.xml', 'applications/process-audit.csv',
           'applications/document-sacl.sqlite3-journal',
           'applications/document-sacl.sqlite3-wal', 'applications/document-sacl.sqlite3-shm')
MAX_FILE = 128 * 1024 * 1024
MAX_TOTAL = 512 * 1024 * 1024


def archive_directory(platform, report):
    from guarddesk.protected_files import ProtectedFiles

    parent = plain(platform.data.parent)
    directory = parent / ('GuardDesk-ControlRecords-' + uuid.uuid4().hex)
    report['control_archive_candidate'] = str(directory)
    # Earlier maintenance tools granted individual operators access to their
    # backup directory. New records get their own protected DACL at creation.
    with platform.files.pinned(parent):
        ProtectedFiles().protect(directory, create=True, exist_ok=False)
    return directory


@contextmanager
def regular_file(files, path):
    with files.pinned(path.parent), files.handle(path) as (_, directory):
        info = os.stat(io_path(path))
        if directory or info.st_nlink != 1:
            raise CleanupError('INVALID_CONTROL_RECORD: ' + str(path))
        yield info


def present(path):
    try:
        os.lstat(io_path(path))
    except FileNotFoundError:
        return False
    return True


def legacy_config(files, root):
    path = root / 'config.json'
    if not present(path):
        return None
    with regular_file(files, path):
        try:
            config = json_file(path)
        except (ValueError, RecursionError, CleanupError):
            return {'identity_config': 'unreadable_format'}
    if config.get('proxy_enabled'):
        marker = {'proxy_enabled': True}
        port = config.get('proxy_port', 17879)
        if type(port) is int and 1 <= port <= 65535:
            marker['proxy_port'] = port
        return marker
    return None


def inventory(platform, profiles):
    roots = sorted(path for path in optional_entries(platform.data / 'USBControl', 256)
                   if re.fullmatch('[0-9a-f]{24}', path.name))
    roots.extend(client / 'runtime/agent' for _, _, client in profiles)
    records, markers = [], []
    for root in sorted(set(roots)):
        if not present(root):
            continue
        with platform.files.pinned(root):
            for name in RECORDS:
                path = root / name
                if present(path):
                    records.append(path)
            marker = legacy_config(platform.files, root)
            if marker:
                markers.append({'root': str(root), **marker})
    return records, markers


def inspect_record(files, path, deadline, remaining, target=None):
    with regular_file(files, path) as before:
        size = before.st_size
        if size > min(MAX_FILE, remaining):
            raise CleanupError('CONTROL_RECORD_SIZE_LIMIT: ' + str(path))
        if target is not None:
            with open(io_path(path), 'rb') as src, target.open('xb') as dst:
                left = size
                while left:
                    block = src.read(min(left, 1024 * 1024))
                    if not block or time.monotonic() > deadline:
                        raise CleanupError('CONTROL_RECORD_COPY_INCOMPLETE: ' + str(path))
                    dst.write(block)
                    left -= len(block)
                dst.flush()
                os.fsync(dst.fileno())
        checksum = digest(path, deadline, size)
        after = os.stat(io_path(path))
        if before.st_mtime_ns != after.st_mtime_ns or before.st_size != after.st_size:
            raise CleanupError('CONTROL_RECORD_CHANGED: ' + str(path))
        if target is not None and digest(target, deadline, size) != checksum:
            raise CleanupError('CONTROL_ARCHIVE_VERIFY_FAILED: ' + str(path))
        return {'source': str(path), 'bytes': size, 'sha256': checksum}


def write_manifest(directory, body):
    path = directory / 'manifest.json'
    raw = json.dumps(body, ensure_ascii=False, indent=2).encode('utf-8')
    with path.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    if path.read_bytes() != raw:
        raise CleanupError('CONTROL_MANIFEST_VERIFY_FAILED')
    return hashlib.sha256(raw).hexdigest()


def verify_archive(files, directory, checksum, deadline):
    with files.pinned(directory):
        raw = (directory / 'manifest.json').read_bytes()
        if hashlib.sha256(raw).hexdigest() != checksum:
            raise CleanupError('CONTROL_MANIFEST_VERIFY_FAILED')
        body = json.loads(raw)
        rows = body['records']
        for index, row in enumerate(rows):
            dest = directory / f'record-{index:04d}.bin'
            if digest(dest, deadline, row['bytes']) != row['sha256']:
                raise CleanupError('CONTROL_ARCHIVE_VERIFY_FAILED: ' + str(dest))
            del row['file']
        return rows, body['legacy_metadata']


def preserve(platform, profiles, report, *, preview=False):
    records, markers = inventory(platform, profiles)
    report['control_records'] = [str(p) for p in records]
    report['control_markers'] = markers
    if preview:
        report['control_outcome'] = 'would_preserve' if records or markers else 'no_records'
        return
    prior = None
    deadline = time.monotonic() + 300
    if report.get('control_archive'):
        prior = verify_archive(platform.files, Path(report['control_archive']),
                               report['control_manifest_sha256'], deadline)
    if not records and not markers:
        report['control_outcome'] = 'preserved_for_review' if report.get('control_archive') else 'no_records'
        return

    remaining = MAX_TOTAL
    if prior is not None:
        rows = []
        for path in records:
            row = inspect_record(platform.files, path, deadline, remaining)
            remaining -= row['bytes']
            rows.append(row)
        if (rows, markers) == prior:
            return

    directory = platform.new_control_archive(report)
    report.setdefault('control_archives', []).append(str(directory))
    contents = []
    remaining = MAX_TOTAL
    with platform.files.pinned(directory):
        for index, path in enumerate(records):
            target = directory / f'record-{index:04d}.bin'
            row = inspect_record(platform.files, path, deadline, remaining, target)
            remaining -= row['bytes']
            contents.append({**row, 'file': target.name})
        # A worker can flush a new recovery record while stopping. Validate the
        # entire set (including SQLite sidecars) before accepting this snapshot.
        if inventory(platform, profiles) != (records, markers):
            raise CleanupError('CONTROL_RECORD_INVENTORY_CHANGED')
        for path, row in zip(records, contents):
            if inspect_record(platform.files, path, deadline, MAX_FILE)['sha256'] != row['sha256']:
                raise CleanupError('CONTROL_RECORD_CHANGED: ' + str(path))
        body = {'format': 1, 'action': 'preserve_current_windows_settings',
                'records': contents, 'legacy_metadata': markers}
        checksum = write_manifest(directory, body)
    report.update(control_archive=str(directory), control_manifest_sha256=checksum,
                  control_outcome='preserved_for_review')
