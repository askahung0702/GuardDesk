"""Bind an independently verified Agent manifest to the Windows Installer database and embedded CAB bytes."""
import ctypes as c
from ctypes import wintypes as w
import hashlib
import json
from pathlib import Path
import re
import tempfile

from guarddesk import software_msi as msi, update_packages as packages


PUBLIC_INPUT_LIMITS = {'GuardDesk-CA.pem': 65536, 'publisher.sha256': 66,
                       'GuardDesk-Publisher.cer': 65536, 'enrollment-trust.json': 4096}
PUBLIC_INPUTS = PUBLIC_INPUT_LIMITS.keys()
MEDIA_INPUT_LIMITS = {'media/GuardDesk-CA.pem': 65536, 'media/endpoint-connection.json': 8192,
                      'media/update-trust.json': 4096, 'media/endpoint-files.json': 2 * 1024 * 1024,
                      'active/publisher.sha256': 66, 'active/enrollment-trust.json': 4096}
DOMAIN_INPUT = 'media/domain-enrollment.json'
PUBLIC_FILE_LIMITS = {**PUBLIC_INPUT_LIMITS, **MEDIA_INPUT_LIMITS, DOMAIN_INPUT: 4096}
MAX_FILES = packages.MAX_FILES + len(PUBLIC_FILE_LIMITS) + 1


def public_key(target):
    parent, _, name = target.rpartition('/')
    if parent == 'GuardDesk Setup':
        name = 'active/' + name
    elif parent.endswith('/media'):
        name = 'media/' + name
    return name if name in PUBLIC_FILE_LIMITS else None


def target_name(value, *, directory=False):
    """Decode MSI short|long and target:source names without constructing a disk path."""
    halves = value.split(':')
    if len(halves) > (2 if directory else 1):
        raise ValueError('Invalid MSI target name')
    for half in halves:
        if directory and half == '.':
            continue
        names = half.split('|')
        if len(names) > 2 or any(not n or len(n) > 255 or n.endswith(('.', ' '))
                                or re.search(r'[\x00-\x1f<>"/\\|?*]', n)
                                or n.split('.')[0].rstrip(' ').upper() in packages.DEVICE_NAMES for n in names):
            raise ValueError('Unsafe MSI target name')
    return halves[0].split('|')[-1]


def layout(dll, db, expected, version, *, require_site=False):
    dirs = {key: (parent, name) for key, parent, name in
            msi.rows(dll, db, 'SELECT `Directory`, `Directory_Parent`, `DefaultDir` FROM `Directory`', 3, MAX_FILES)}
    locations = {key: directory for key, directory in
                 msi.rows(dll, db, 'SELECT `Component`, `Directory_` FROM `Component`', 2, MAX_FILES)}
    if dirs.get('ProgramFiles64Folder', (None,))[0] != 'TARGETDIR':
        raise ValueError('Missing 64-bit Program Files root')

    aliases = {}
    def record_names(parent, encoded, entity):
        # Both MSI long names and explicitly assigned DOS aliases resolve in the same namespace.
        for name in encoded.partition(':')[0].split('|'):
            if name != '.' and aliases.setdefault((parent.casefold(), name.casefold()), entity) != entity:
                raise ValueError('Conflicting MSI file or directory alias')

    def directory_path(key):
        parts = []
        visited = set()
        while key != 'ProgramFiles64Folder':
            if key in visited or key not in dirs or len(visited) >= 64:
                raise ValueError('Invalid MSI component directory')
            visited.add(key)
            parent_key, encoded = dirs[key]
            segment = target_name(encoded, directory=True)
            if segment != '.':
                parts.append((key, encoded, segment))
            key = parent_key
        parent = ''
        for identifier, encoded, segment in reversed(parts):
            record_names(parent, encoded, ('directory', identifier))
            parent = (parent + '/' + segment).lstrip('/')
        return parent

    folder = f'GuardDesk Setup/standard/{version}/'
    has_media = 'GuardDeskMediaFolder' in dirs
    runtime = folder + 'media/GuardDesk/' if has_media else 'GuardDeskPilot/'
    external = {folder + 'enrollment/' + name for name in PUBLIC_INPUTS}
    if has_media:
        external.update(folder + name for name in MEDIA_INPUT_LIMITS if name.startswith('media/'))
        external.update('GuardDesk Setup/' + name.removeprefix('active/')
                        for name in MEDIA_INPUT_LIMITS if name.startswith('active/'))
        if 'GuardDeskDomainEnrollment' in locations:
            external.add(folder + DOMAIN_INPUT)
    entries = {}
    targets = set()
    member_ids = set()
    runtime_names = set()
    total = 0
    files = list(msi.rows(dll, db, 'SELECT `File`, `Component_`, `FileName`, `FileSize`, `Sequence` FROM `File`', 5, MAX_FILES))
    for key, component, encoded, size, seq in files:
        filename = target_name(encoded)
        directory = directory_path(locations.get(component))
        path = directory + '/' + filename
        record_names(directory, encoded, ('file', key))
        sequence, n = int(seq), int(size)
        total += n
        if (not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.]{0,71}', key) or key.casefold() in member_ids
                or sequence <= 0 or sequence in entries or path.casefold() in targets
                or n < 0 or total > packages.MAX_TOTAL or len(path) > 512):
            raise ValueError('Ambiguous or oversized MSI file layout')
        targets.add(path.casefold())
        member_ids.add(key.casefold())
        if path.startswith(runtime):
            name = path[len(runtime):]
            if expected is not None and name not in expected:
                raise ValueError('Unlisted MSI runtime target: ' + name)
            runtime_names.add(name)
        elif path in external or path == folder + 'GuardDeskSetup.exe':
            name = None
        else:
            raise ValueError('MSI contains an unverified target outside the Agent runtime: ' + path)
        entries[sequence] = (key, name, path, n)
    if expected is not None and runtime_names != expected.keys():
        raise ValueError('MSI is missing approved Agent runtime targets')
    if require_site or has_media:
        outside = {path for _, name, path, _ in entries.values() if name is None}
        if outside != external | {folder + 'GuardDeskSetup.exe'}:
            raise ValueError('MSI is missing the protected setup entry or public enrollment files')
        if not {'GuardDesk.exe', 'GuardDeskAgent.exe', '_internal/GuardDeskService.exe',
                '_internal/agent-release.json'} <= runtime_names:
            raise ValueError('MSI is missing required Agent files')
    return entries


class CabMember(c.Structure):
    _fields_ = [('name', w.LPCWSTR), ('size', w.DWORD), ('error', w.DWORD), ('date', w.WORD),
                ('time', w.WORD), ('attributes', w.WORD), ('target', w.WCHAR * 260)]


class FilePaths(c.Structure):
    _fields_ = [('target', w.LPCWSTR), ('source', w.LPCWSTR), ('error', w.UINT), ('flags', w.DWORD)]


def inspect_cabinet(cab, members, expected, signed, verify, public_files=None, setup_hashes=None):
    """The callback chooses all output names. Reject links to additional disks/cabinets."""
    with cab.open('rb') as stream:
        header = stream.read(36)
    if (len(header) < 36 or header[:4] != b'MSCF'
            or int.from_bytes(header[8:12], 'little') != cab.stat().st_size
            or int.from_bytes(header[30:32], 'little') & 3):
        raise ValueError('Invalid or externally linked MSI cabinet')
    callback_type = c.WINFUNCTYPE(w.UINT, w.LPVOID, w.UINT, c.c_size_t, c.c_size_t)
    iterate = c.WinDLL('setupapi', use_last_error=True).SetupIterateCabinetW
    iterate.argtypes = [w.LPCWSTR, w.DWORD, callback_type, w.LPVOID]
    iterate.restype = w.BOOL
    errors = []
    seen = set()
    active = None

    @callback_type
    def callback(context, notice, param1, param2):
        nonlocal active
        try:
            if errors:
                return 0 if notice == 0x11 else 1223
            if notice == 0x10:  # SPFILENOTIFY_CABINETINFO
                return 0
            if notice == 0x11:  # SPFILENOTIFY_FILEINCABINET
                item = c.cast(param1, c.POINTER(CabMember)).contents
                key = item.name
                if active or key not in members or key in seen:
                    raise ValueError('Missing or unexpected CAB member')
                name, target, size = members[key]
                if item.size != size:
                    raise ValueError('CAB file size differs from MSI File table')
                seen.add(key)
                filename = public_key(target) if name is None else None
                if filename:
                    if public_files is None:
                        return 2
                    if not 0 < size <= PUBLIC_FILE_LIMITS[filename]:
                        raise ValueError('MSI public enrollment file is empty or too large: ' + filename)
                elif name is not None and expected is None:
                    return 2  # Site-only checks do not certify the Agent runtime.
                ext = Path(target).suffix.lower()
                output = cab.parent / ('member' + (ext if ext in ('.exe', '.dll') else '.bin'))
                if len(str(output).encode('utf-16-le')) >= 520:
                    raise ValueError('Temporary inspection path exceeds SetupAPI limit')
                item.target = str(output)
                active = name, target, size, output
                return 1  # FILEOP_DOIT
            if notice == 0x13 and active:  # SPFILENOTIFY_FILEEXTRACTED
                status = c.cast(param1, c.POINTER(FilePaths)).contents
                name, target, size, output = active
                if status.error or status.target != str(output) or output.stat().st_size != size:
                    raise ValueError('Failed reading MSI cabinet member')
                if name is not None and packages.file_hash(output) != expected[name]:
                    raise ValueError('MSI cabinet content mismatch: ' + name)
                filename = public_key(target) if name is None else None
                if filename:
                    public_files[filename] = output.read_bytes()
                elif name is None or name in signed:
                    verify(output)
                    if name is None and setup_hashes is not None:
                        setup_hashes[target] = packages.file_hash(output)
                output.unlink()
                active = None
                return 0
            raise ValueError('Unexpected cabinet continuation or extraction request')
        except BaseException as exc:
            errors.append(exc)
            # FILEINCABINET expects FILEOP_ABORT. All other notifications expect an error code.
            return 0 if notice == 0x11 else 1223

    ok = iterate(str(cab), 0, callback, None)
    if errors:
        raise errors[0]
    if not ok:
        raise c.WinError(c.get_last_error())
    if active or seen != members.keys():
        raise ValueError('CAB differs from MSI File table')


def verify_site_data(files, record, publisher_sha256):
    from guarddesk.endpoint_msi_release import release_for_site
    from prepare_msi_enrollment import check_ca, check_enrollment_policy, check_publisher_certificate

    if set(files) != PUBLIC_INPUTS:
        raise ValueError('Incomplete embedded public enrollment inputs')
    pin = files['publisher.sha256']
    if not re.fullmatch(rb'[a-fA-F0-9]{64}(?:\r?\n)?', pin) or pin.strip().decode('ascii').lower() != publisher_sha256.lower():
        raise ValueError('Embedded publisher pin differs from the approved signer')
    check_publisher_certificate(files['GuardDesk-Publisher.cer'], publisher_sha256.lower())
    pem = files['GuardDesk-CA.pem']
    check_ca(pem)
    policy = check_enrollment_policy(files['enrollment-trust.json'], pem)
    release_for_site([record], policy['server'], policy['ca_sha256'], policy['update_key'])
    return {name: hashlib.sha256(raw).hexdigest() for name, raw in sorted(files.items())}


def verify_enrollment_media(files, record, expected, runtime_names):
    from guarddesk.connection_contract import validate_body
    from prepare_msi_enrollment import unique_fields

    required = set(MEDIA_INPUT_LIMITS)
    if DOMAIN_INPUT in files:
        required.add(DOMAIN_INPUT)
    if set(files) != required or ('domain_host' in record and DOMAIN_INPUT not in files):
        raise ValueError('Incomplete embedded enrollment media')
    if (files['active/publisher.sha256'] != (record['publisher_sha256'].lower() + '\n').encode('ascii')
            or hashlib.sha256(files['media/GuardDesk-CA.pem']).hexdigest() != record['ca_sha256']):
        raise ValueError('Enrollment media publisher or CA mismatch')

    def read(name):
        return json.loads(files[name].decode('utf-8'), object_pairs_hook=unique_fields)

    if DOMAIN_INPUT in files:
        from guarddesk.domain_install import AUTH_HOST
        domain = read(DOMAIN_INPUT)
        if (not isinstance(domain, dict) or domain.keys() != {'hostname'}
                or not isinstance(domain['hostname'], str) or len(domain['hostname']) > 253
                or not AUTH_HOST.fullmatch(domain['hostname'])
                or 'domain_host' in record and record['domain_host'] != domain['hostname']):
            raise ValueError('Domain enrollment hostname differs from the approved site')

    connection = read('media/endpoint-connection.json')
    validate_body(connection)
    if connection != {'version': 1, 'server': record['server'], 'ca': 'GuardDesk-CA.pem',
                       'ca_sha256': record['ca_sha256']}:
        raise ValueError('Enrollment media must use the approved center and interactive registration')
    update = read('media/update-trust.json')
    active = read('active/enrollment-trust.json')
    if (not isinstance(update, dict) or type(update.get('format')) is not int
            or update != {'format': 1, 'public_key': record['update_key']}
            or active != {key: record[key] for key in ('server', 'ca_sha256', 'update_key')}):
        raise ValueError('Enrollment media active trust or Agent update key mismatch')
    manifest = read('media/endpoint-files.json')
    contents = manifest.get('files') if isinstance(manifest, dict) else None
    if (not isinstance(contents, dict) or set(manifest) != {'version', 'files'}
            or manifest['version'] != record['version'] or contents.keys() != runtime_names
            or any(not isinstance(value, str) or not re.fullmatch('[0-9a-f]{64}', value) for value in contents.values())
            or (expected is not None and contents != expected)):
        raise ValueError('Enrollment media manifest differs from the approved Agent runtime')
    return {name: hashlib.sha256(raw).hexdigest() for name, raw in sorted(files.items())}


def verify_embedded_runtime(package, expected, signed, version, verify, *, site_record=None, publisher_sha256=None):
    if expected is None and site_record is None:
        raise ValueError('Expected an approved runtime manifest or site record')
    dll = msi.api()
    read = dll.MsiRecordReadStream
    read.argtypes = [w.UINT, w.UINT, c.POINTER(c.c_char), c.POINTER(w.DWORD)]
    read.restype = w.UINT
    with tempfile.TemporaryDirectory() as scratch, msi.handle(dll, dll.MsiOpenDatabaseW, str(package), None) as db:
        public_files = {} if site_record is not None else None
        setup_hashes = {}
        files = layout(dll, db, expected, version, require_site=site_record is not None)
        media = sorted((int(disk), int(last), name) for disk, last, name in
                       msi.rows(dll, db, 'SELECT `DiskId`, `LastSequence`, `Cabinet` FROM `Media`', 3, MAX_FILES))
        previous = 0
        total = 0
        cabinets = set()
        for _, last, name in media:
            if not re.fullmatch(r'#[A-Za-z0-9_.-]{1,128}', name) or name.casefold() in cabinets:
                raise ValueError('Invalid or external MSI cabinet')
            cabinets.add(name.casefold())
            members = {key: (rel, target, n) for sequence, (key, rel, target, n) in files.items()
                       if previous < sequence <= last}
            if not members:
                raise ValueError('Empty or unordered MSI Media range')
            cab = Path(scratch) / 'embedded.cab'
            query = "SELECT `Data` FROM `_Streams` WHERE `Name`='" + name[1:] + "'"
            with msi.handle(dll, dll.MsiDatabaseOpenViewW, db, query) as view:
                msi.check(dll.MsiViewExecute(view, 0))
                with msi.handle(dll, dll.MsiViewFetch, view) as record, cab.open('xb') as output:
                    buf = c.create_string_buffer(65536)
                    while True:
                        amount = w.DWORD(len(buf))
                        msi.check(read(record, 1, buf, c.byref(amount)))
                        if not amount.value:
                            break
                        total += amount.value
                        if total > packages.MAX_TOTAL:
                            raise ValueError('MSI cabinet streams exceed inspection limit')
                        output.write(buf.raw[:amount.value])
            inspect_cabinet(cab, members, expected, signed, verify, public_files, setup_hashes)
            cab.unlink()
            previous = last
        if not files or max(files) > previous:
            raise ValueError('MSI Media does not cover all files')
    outside = sorted(target for _, name, target, _ in files.values() if name is None)
    result = {'runtime_files': len(expected) if expected is not None else 0, 'cabinet_count': len(media),
              'verified_setup_entry': next(iter(setup_hashes), None), 'verified_setup_sha256': next(iter(setup_hashes.values()), None)}
    if site_record is None:
        result['public_inputs_layout_only'] = [path for path in outside if not path.endswith('/GuardDeskSetup.exe')]
    else:
        base = {key: raw for key, raw in public_files.items() if key in PUBLIC_INPUTS}
        result['verified_public_file_sha256'] = verify_site_data(base, site_record, publisher_sha256)
        extra = {key: raw for key, raw in public_files.items() if key in MEDIA_INPUT_LIMITS or key == DOMAIN_INPUT}
        if extra:
            names = {name for _, name, _, _ in files.values() if name is not None}
            result['verified_enrollment_media_sha256'] = verify_enrollment_media(extra, site_record, expected, names)
    return result
