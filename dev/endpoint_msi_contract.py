"""Read the GuardDesk Agent MSI's identity and upgrade tables without installing it.

For local, builder-controlled artifacts. Optional signing checks cover the MSI
envelope and its timestamp. Inner file signatures and field acceptance are separate.
"""
import argparse
from contextlib import contextmanager
import ctypes
from ctypes import wintypes as w
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'source'))
from guarddesk import software_msi as msi
from guarddesk.native_browser_identity import IdentityError, signed_publisher
from guarddesk.software_contract import product_code, version as check_msi_version


ENDPOINT_UPGRADE_CODE = '{B6073440-F02B-4329-A803-580E2B7D61E4}'


def endpoint_product_code(version, upgrade_code):
    """Rebuilding one version must never give it a second Windows Installer identity."""
    check_msi_version(version)
    if not re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', version):
        raise ValueError('GuardDesk requires exactly three canonical numeric version fields')
    namespace = uuid.UUID(product_code(upgrade_code))
    return '{' + str(uuid.uuid5(namespace, 'GuardDesk Agent/' + version)).upper() + '}'


def check_reboot_policy(dll, db):
    setting = [value for value, in msi.rows(dll, db, "SELECT `Value` FROM `Property` WHERE `Property`='REBOOT'", 1)]
    if setting != ['ReallySuppress']:
        raise ValueError('Manual Agent MSI must suppress automatic Windows restarts by default')
    actions = {action for action, in msi.rows(dll, db, 'SELECT `Action` FROM `InstallExecuteSequence`', 1)}
    if actions.intersection({'ForceReboot', 'ScheduleReboot'}):
        raise ValueError('Manual Agent MSI must not schedule a Windows restart')


def check_upgrades(dll, db, properties, version, upgrade_code, *, release=False):
    older = 'WIX_UPGRADE_DETECTED'
    newer = 'WIX_DOWNGRADE_DETECTED'
    secure = properties.get('SecureCustomProperties', '').split(';')
    if not {older, newer}.issubset(secure):
        raise ValueError('Upgrade detection must survive the switch to elevated installation')

    upgrades = list(msi.rows(dll, db, 'SELECT `UpgradeCode`, `VersionMin`, `VersionMax`, '
                             '`Language`, `Attributes`, `Remove`, `ActionProperty` FROM `Upgrade`', 7))
    if len(upgrades) != 2 or {row[-1] for row in upgrades} != {older, newer}:
        raise ValueError('Expected separate upgrade and downgrade detection rows')
    for family, lower, upper, language, attributes, remove, action in upgrades:
        if product_code(family) != upgrade_code or remove or language not in ('', properties['ProductLanguage']):
            raise ValueError('Wrong product family, language or removal scope in Upgrade table')
        flags = int(attributes)
        if action == older:
            if lower not in ('', '0', '0.0.0') or upper != version or flags & ~(1 | 256):
                raise ValueError('Upgrade removal must target older releases only')
        elif lower != version or upper or flags not in (2, 3):
            raise ValueError('Newer releases must be detected without removal')

    conditions = {row[0] for row in msi.rows(dll, db, 'SELECT `Condition` FROM `LaunchCondition`', 1)}
    if not {'NOT ' + newer, 'Installed OR NOT RollbackDisabled'} <= conditions:
        raise ValueError('Missing downgrade or rollback launch condition')
    if release and any(condition.strip() == '0' for condition in conditions):
        raise ValueError('Review-only MSI launch condition forbids installation')
    actions = {name: (condition, int(position or '0')) for name, condition, position in
               msi.rows(dll, db, 'SELECT `Action`, `Condition`, `Sequence` FROM `InstallExecuteSequence`', 3)}
    if 'DisableRollback' in actions or 'DISABLEROLLBACK' in properties:
        raise ValueError('Package disables rollback')
    order = ('FindRelatedProducts', 'LaunchConditions', 'InstallValidate', 'InstallInitialize',
             'RemoveExistingProducts', 'ProcessComponents', 'InstallFiles', 'InstallFinalize')
    previous = 0
    for name in order:
        condition, position = actions.get(name, ('', 0))
        if position <= previous or condition:
            raise ValueError('Incorrect or conditional major-upgrade sequence at ' + name)
        previous = position
    start = actions['InstallInitialize'][1]
    removal = actions['RemoveExistingProducts'][1]
    if any(start <= position <= removal for action, (_, position) in actions.items()
           if action not in ('InstallInitialize', 'RemoveExistingProducts')):
        raise ValueError('RemoveExistingProducts must run immediately after InstallInitialize')


def verify_timestamped_publisher(path, publisher_sha256):
    from internal_signing import require_verified_timestamp
    if not isinstance(publisher_sha256, str) or not re.fullmatch('[0-9A-Fa-f]{64}', publisher_sha256):
        raise ValueError('Invalid expected signer certificate SHA-256')
    try:
        publisher = signed_publisher(path, certificate_sha256=True)
    except IdentityError as exc:
        raise ValueError(f'Authenticode verification failed for {path.name}') from exc
    if publisher != publisher_sha256.lower():
        raise ValueError(f'Unexpected signer for {path.name}')
    require_verified_timestamp(path)
    return publisher


def check_extracted_payload(path, *, version, manifest_sha256, publisher_sha256, package=None, site_record=None):
    """Verify the projected standard Agent tree in a private, static extraction directory."""
    if site_record is not None and package is None:
        raise ValueError('Site verification requires the actual MSI cabinet bytes')
    from guarddesk import update_packages as packages
    from guarddesk.endpoint_payload import METADATA
    from guarddesk.remote_components import ENDPOINT_REMOTE_FILES

    packages.version(version)
    check_msi_version(version)
    root = packages.plain(path)
    manifest = packages.plain(root / METADATA)
    if not manifest.is_file():
        raise ValueError('Missing projected Agent release manifest')
    with manifest.open('rb') as stream:
        raw = stream.read(2 * 1024 * 1024 + 1)
    digest = hashlib.sha256(raw).hexdigest()
    if len(raw) > 2 * 1024 * 1024 or not isinstance(manifest_sha256, str) or digest != manifest_sha256.lower():
        raise ValueError('Approved Agent release manifest mismatch')

    def unique_fields(pairs):
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError('Duplicate Agent release manifest key')
        return fields

    body = json.loads(raw, object_pairs_hook=unique_fields)
    if (not isinstance(body, dict) or set(body) != {'format', 'version', 'files'}
            or type(body['format']) is not int or body['format'] != 1 or body['version'] != version
            or not isinstance(body['files'], dict) or not 0 < len(body['files']) < packages.MAX_FILES):
        raise ValueError('Invalid or wrong-version projected Agent release manifest')
    files = body['files']
    required_images = {'GuardDesk.exe', 'GuardDeskAgent.exe', '_internal/GuardDeskService.exe',
                       '_internal/GuardDeskRemote.exe', '_internal/guarddesk/windows/native/GuardDeskFileTrace.dll',
                       *('_internal/remote/' + item for item in ENDPOINT_REMOTE_FILES)}
    owned_images = set()
    for name, expected in files.items():
        packages.safe_name(name)
        if not isinstance(expected, str) or not re.fullmatch('[0-9a-f]{64}', expected):
            raise ValueError('Invalid Agent release file digest')
        item = Path(name)
        if item.name.lower().startswith('guarddesk') and item.suffix.lower() in ('.exe', '.dll'):
            owned_images.add(name)
    expected_files = {**files, METADATA: digest}
    if (owned_images != required_images or METADATA in files
            or len({name.casefold() for name in expected_files}) != len(expected_files)):
        raise ValueError('Unapproved or missing role, or ambiguous Agent release path')

    def walk_error(error):
        raise error

    seen = set()
    total = 0
    directories = 0
    for parent, folders, names in os.walk(root, onerror=walk_error):
        directories += len(folders)
        if directories > packages.MAX_FILES:
            raise ValueError('Too many directories in extracted Agent release')
        for folder in folders:
            packages.plain(Path(parent) / folder)
        for basename in names:
            item = packages.plain(Path(parent) / basename)
            name = item.relative_to(root).as_posix()
            if name not in expected_files or not item.is_file():
                raise ValueError('Unlisted or invalid Agent release file: ' + name)
            total += item.stat().st_size
            if total > packages.MAX_TOTAL or packages.file_hash(item) != expected_files[name]:
                raise ValueError('Extracted Agent release content mismatch: ' + name)
            seen.add(name)
    if seen != expected_files.keys():
        raise ValueError('Missing files in extracted Agent release')
    result = {'version': version, 'manifest_sha256': digest, 'publisher_sha256': publisher_sha256.lower(),
              'files_checked': len(seen), 'signed_images': {name: files[name] for name in sorted(owned_images)}}
    if package is None:
        for name in sorted(owned_images):
            verify_timestamped_publisher(root / name, publisher_sha256)
    else:
        from msi_runtime_contents import verify_embedded_runtime
        result['embedded_cabinets'] = verify_embedded_runtime(
            package, expected_files, owned_images, version,
            lambda item: verify_timestamped_publisher(item, publisher_sha256),
            site_record=site_record, publisher_sha256=publisher_sha256)
    return result


@contextmanager
def package_snapshot(path, record=None):
    """Pin the bytes before inspecting the Windows Installer database and its cabinets."""
    from guarddesk import update_packages as packages
    if Path(path).suffix.lower() != '.msi':
        raise ValueError('Expected an MSI file')
    if record is not None and (type(record.get('bytes')) is not int or not 0 < record['bytes'] <= packages.MAX_TOTAL
                               or not isinstance(record.get('sha256'), str) or not re.fullmatch('[a-f0-9]{64}', record['sha256'])):
        raise ValueError('Invalid MSI size or SHA-256 in release record')
    with tempfile.TemporaryDirectory() as scratch:
        snapshot = Path(scratch) / 'package.msi'
        size = 0
        digest = hashlib.sha256()
        with packages.plain(path).open('rb') as source, snapshot.open('xb') as output:
            if record is not None and os.fstat(source.fileno()).st_size != record['bytes']:
                raise ValueError('MSI size differs from release record')
            while block := source.read(1024 * 1024):
                size += len(block)
                if size > (record['bytes'] if record is not None else packages.MAX_TOTAL):
                    raise ValueError('MSI exceeds package inspection limit')
                output.write(block)
                digest.update(block)
        sha256 = digest.hexdigest()
        if record is not None and (size != record['bytes'] or sha256 != record['sha256']):
            raise ValueError('MSI content differs from approved release record')
        yield snapshot, sha256


def check_site_record(record, publisher_sha256):
    if not isinstance(record, dict) or not {'version','server','ca_sha256','update_key','publisher_sha256'} <= record.keys():
        raise ValueError('Expected the approved site release record')
    pin = record['publisher_sha256']
    if (not all(isinstance(value, str) and re.fullmatch('[0-9a-fA-F]{64}', value) for value in (pin, publisher_sha256))
            or pin.lower() != publisher_sha256.lower()):
        raise ValueError('MSI release record and independent publisher SHA-256 differ')
    if not all(isinstance(record[name], str) for name in ('version', 'server', 'ca_sha256', 'update_key')):
        raise ValueError('Invalid site release version or public trust values')


def verify_package_site(path, *, record, publisher_sha256, runtime_files=None):
    """Read signed site configuration and optionally verify the same-cohort runtime bytes."""
    from msi_runtime_contents import verify_embedded_runtime
    check_site_record(record, publisher_sha256)
    if 'grant_sha256' in record:
        from guarddesk.download_enrollment import MSI_GRANT, SHA256
        grant = record['grant_sha256']
        if (not isinstance(grant, str) or not SHA256.fullmatch(grant)
                or hashlib.sha256(msi.read_binary(path, MSI_GRANT, 43)).hexdigest() != grant):
            raise ValueError('MSI download grant differs from its release record')
    version = record['version']
    with package_snapshot(path, record) as (snapshot, digest):
        result = check_package(snapshot, version=version, upgrade_code=ENDPOINT_UPGRADE_CODE,
                               publisher_sha256=publisher_sha256, release=True)
        result['embedded_site'] = verify_embedded_runtime(snapshot, runtime_files, set(), version,
                lambda item: verify_timestamped_publisher(item, publisher_sha256),
                site_record=record, publisher_sha256=publisher_sha256)
        result['msi_sha256'] = digest
        return result


def check_package_and_runtime(path, runtime, *, version, upgrade_code, manifest_sha256, publisher_sha256, site_record=None):
    """Verify the envelope and cabinet against a single snapshot even if the input path changes."""
    if not publisher_sha256:
        raise ValueError('Expected a signed MSI and an independently approved publisher')
    if site_record is not None:
        check_site_record(site_record, publisher_sha256)
        if site_record['version'] != version or product_code(upgrade_code) != ENDPOINT_UPGRADE_CODE:
            raise ValueError('MSI version or family differs from the site release record')
    with package_snapshot(path, site_record) as (snapshot, digest):
        result = check_package(snapshot, version=version, upgrade_code=upgrade_code, publisher_sha256=publisher_sha256,
                               release=site_record is not None)
        result['extracted_runtime'] = check_extracted_payload(runtime, version=version, manifest_sha256=manifest_sha256,
                                                            publisher_sha256=publisher_sha256, package=snapshot,
                                                            site_record=site_record)
        result['msi_sha256'] = digest
        return result


def check_package(path, *, version, upgrade_code, publisher_sha256=None, release=False):
    path = Path(path).resolve(strict=True)
    family = product_code(upgrade_code)
    expected_product = endpoint_product_code(version, family)
    publisher = verify_timestamped_publisher(path, publisher_sha256) if publisher_sha256 is not None else None

    try:
        info = msi.inspect(path)
        if info['name'] != 'GuardDesk Agent' or info['version'] != version or info['product_code'] != expected_product:
            raise ValueError('MSI name, version or ProductCode does not match the endpoint contract')
        dll = msi.api()
        with msi.handle(dll, dll.MsiOpenDatabaseW, str(path), None) as db:
            props = dict(msi.rows(dll, db, 'SELECT `Property`, `Value` FROM `Property`', 2, 4096))
            if (props.get('ALLUSERS') != '1' or 'MSIINSTALLPERUSER' in props
                    or not props.get('ProductLanguage') or product_code(props.get('UpgradeCode')) != family):
                raise ValueError('Expected a per-machine MSI with the approved product family')

            with msi.handle(dll, dll.MsiGetSummaryInformationW, db, None, 0) as summary:
                template = ctypes.create_unicode_buffer(256)
                length = w.DWORD(len(template))
                msi.check(dll.MsiSummaryInfoGetPropertyW(summary, 7, ctypes.byref(w.UINT()),
                          ctypes.byref(ctypes.c_int()), ctypes.byref(w.FILETIME()), template, ctypes.byref(length)))
                if template.value.split(';')[0] != 'x64':
                    raise ValueError('GuardDesk Agent requires x64')

            cabinets = {cab[1:] for cab, in msi.rows(dll, db, 'SELECT `Cabinet` FROM `Media`', 1)}
            streams = {name for name, in msi.rows(dll, db, 'SELECT `Name` FROM `_Streams`', 1)}
            if not info['file_bytes'] or not cabinets or '' in cabinets or not cabinets <= streams:
                raise ValueError('The MSI must contain its payload cabinet streams')
            check_upgrades(dll, db, props, version, family, release=release)
            if release:
                check_reboot_policy(dll, db)
    except msi.MsiAPIError as exc:
        raise ValueError(f'Missing or unreadable MSI metadata (Windows Installer {exc.msi_code})') from exc
    return {'version': version, 'product_code': info['product_code'], 'upgrade_code': family,
            'verified_msi_publisher_sha256': publisher}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('msi', type=Path)
    parser.add_argument('--version')
    parser.add_argument('--upgrade-code')
    parser.add_argument('--diagnose-trust', action='store_true',
                        help='offline signer, current-user and machine chain diagnosis only')
    parser.add_argument('--publisher-sha256', help='also verify the signed and timestamped MSI envelope')
    parser.add_argument('--extracted-runtime', type=Path, help='controlled runtime tree extracted from this MSI')
    parser.add_argument('--manifest-sha256', help='independently approved hash of the projected release manifest')
    parser.add_argument('--site-record', type=Path,
                        help='also verify the MSI contents against one independently approved site release record')
    args = parser.parse_args()
    if args.diagnose_trust:
        if not args.publisher_sha256 or any((args.version, args.upgrade_code, args.extracted_runtime, args.manifest_sha256, args.site_record)):
            parser.error('--diagnose-trust takes only the MSI and --publisher-sha256')
        from msi_trust_diagnostics import diagnose
        try:
            report = diagnose(args.msi, args.publisher_sha256)
        except (ValueError, OSError) as exc:
            parser.exit(1, f'{exc}\n')
        print(json.dumps(report, indent=2))
        parser.exit(1 if report['findings'] else 0)
    if (not args.site_record or args.extracted_runtime) and (not args.version or not args.upgrade_code):
        parser.error('package inspection requires --version and --upgrade-code')
    if args.site_record and not args.publisher_sha256:
        parser.error('--site-record requires --publisher-sha256')
    if bool(args.extracted_runtime) != bool(args.manifest_sha256) or (args.extracted_runtime and not args.publisher_sha256):
        parser.error('checking a runtime requires --extracted-runtime, --manifest-sha256 and --publisher-sha256 together')
    try:
        record = None
        if args.site_record:
            from prepare_msi_enrollment import read_public_file, unique_fields
            record = json.loads(read_public_file(args.site_record, 8192).decode('utf-8-sig'), object_pairs_hook=unique_fields)
            if (not isinstance(record, dict) or args.version and record.get('version') != args.version
                    or args.upgrade_code and product_code(args.upgrade_code) != ENDPOINT_UPGRADE_CODE):
                raise ValueError('Site release version or family differs from requested MSI')
        if args.extracted_runtime:
            result = check_package_and_runtime(args.msi, args.extracted_runtime, version=args.version,
                upgrade_code=args.upgrade_code, publisher_sha256=args.publisher_sha256, manifest_sha256=args.manifest_sha256,
                site_record=record)
        elif args.site_record:
            result = verify_package_site(args.msi, record=record, publisher_sha256=args.publisher_sha256)
        else:
            result = check_package(args.msi, version=args.version, upgrade_code=args.upgrade_code,
                                   publisher_sha256=args.publisher_sha256)
        print(json.dumps(result, indent=2))
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, f'{exc}\n')
