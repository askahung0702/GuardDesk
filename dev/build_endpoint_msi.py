"""Build and verify a signed GuardDesk MSI from pinned public inputs and Agent artifacts."""
import argparse
import ctypes as c
from ctypes import wintypes as w
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from endpoint_msi_contract import ENDPOINT_UPGRADE_CODE, check_package_and_runtime, endpoint_product_code
from guarddesk import software_msi as msi
from guarddesk.download_enrollment import MSI_GRANT
from guarddesk.endpoint_payload import METADATA
from guarddesk.serialization import canonical
from guarddesk.update_packages import plain
from internal_signing import InternalSigner
from management_package import scan
from prepare_endpoint_msi_payload import identifier, prepare as prepare_payload
from prepare_msi_enrollment import prepare as prepare_public
from worktree import digest


AUTHORING = Path(__file__).resolve().parents[1] / 'source/installer/endpoint-msi'
REMOVAL_CONDITION = 'REMOVE = "ALL" AND GUARDDESK_NATIVE_SERVICE AND NOT UPGRADINGPRODUCTCODE'
ACTIVATION_CONDITION = 'UILevel = 5 AND NOT (REMOVE = "ALL") AND NOT UPGRADINGPRODUCTCODE'
ACTIVATION_ARGUMENTS = 'endpoint-setup --msi-interactive --connection "[#MediaConnection]"'
DOMAIN_ARGUMENTS = 'endpoint-setup --msi-domain --connection "[#MediaConnection]"'
DOWNLOAD_ARGUMENTS = 'endpoint-setup --msi-download "[OriginalDatabase]" --connection "[#MediaConnection]"'
DOMAIN_PREPARE_CONDITION = 'UILevel = 5 AND NOT (REMOVE = "ALL") AND NOT GUARDDESK_NATIVE_SERVICE'


def write_json(path, body):
    path.write_text(canonical(body) + '\n', encoding='utf-8')


def verify_handoff(path, agent_file, *, domain_setup_sha256=None, grant_sha256=None):
    dll = msi.api()
    with msi.handle(dll, dll.MsiOpenDatabaseW, str(path), None) as db:
        actions = {key: (flags, source, target) for key, flags, source, target in msi.rows(
            dll, db, 'SELECT `Action`, `Type`, `Source`, `Target` FROM `CustomAction`', 4)}
        expected_actions = {'RequireGuardDeskRemoval', 'ActivateGuardDesk'}
        if domain_setup_sha256:
            expected_actions.add('PrepareDomainIdentity')
        if grant_sha256:
            expected_actions.add('PreparePublisherTrust')
        arguments = DOMAIN_ARGUMENTS if domain_setup_sha256 else (DOWNLOAD_ARGUMENTS if grant_sha256 else ACTIVATION_ARGUMENTS)
        if (actions.keys() != expected_actions
                or actions['RequireGuardDeskRemoval'][0] != '19'
                or actions['ActivateGuardDesk'] != ('18', agent_file, arguments)):
            raise ValueError('MSI must synchronously invoke the signed Agent from the interactive client')
        sequence = {name: (condition, int(order)) for name, condition, order in msi.rows(
            dll, db, 'SELECT `Action`, `Condition`, `Sequence` FROM `InstallExecuteSequence`', 3)}
        condition, order = sequence['RequireGuardDeskRemoval']
        if condition != REMOVAL_CONDITION or not sequence['InstallValidate'][1] < order < sequence['InstallInitialize'][1]:
            raise ValueError('Removal guard must run before the MSI changes files')
        if grant_sha256:
            prepare, scheduled = sequence['PreparePublisherTrust']
            if (actions['PreparePublisherTrust'] != ('3602', 'SignedSetup', 'endpoint-msi-publisher-prepare')
                    or prepare != ACTIVATION_CONDITION
                    or not sequence['InstallFiles'][1] < scheduled < sequence['InstallFinalize'][1]):
                raise ValueError('The signed setup must prepare publisher trust in the elevated MSI commit before Agent activation')
        if domain_setup_sha256:
            # MSI EXE Binary type, commit script, and no impersonation.
            if actions['PrepareDomainIdentity'] != ('3586', 'DomainEnrollmentBootstrap',
                                                     'endpoint-msi-domain-prepare "[UserSID]"'):
                raise ValueError('MSI domain preparation must run the signed bootstrap as the computer')
            prepare, scheduled = sequence['PrepareDomainIdentity']
            if (prepare != DOMAIN_PREPARE_CONDITION
                    or not sequence['InstallFiles'][1] < scheduled < sequence['InstallFinalize'][1]):
                raise ValueError('MSI domain preparation has an unexpected sequence or condition')
            verify_domain_binary(dll, db, domain_setup_sha256)
        searches = list(msi.rows(dll, db, 'SELECT `Property`, `Signature_` FROM `AppSearch`', 2))
        locator = list(msi.rows(dll, db, 'SELECT `Signature_`, `Root`, `Key`, `Name`, `Type` FROM `RegLocator`', 5))
        if (searches != [['GUARDDESK_NATIVE_SERVICE', 'FindGuardDeskNativeService']]
                or locator != [['FindGuardDeskNativeService', '2', r'SYSTEM\CurrentControlSet\Services\GuardDeskRemote',
                                'ImagePath', '18']]):
            raise ValueError('Unexpected GuardDesk service removal guard')
        if not sequence['AppSearch'][1] < order:
            raise ValueError('Removal guard must read the GuardDesk service first')
        ui = {name: (condition, int(order)) for name, condition, order in msi.rows(
            dll, db, 'SELECT `Action`, `Condition`, `Sequence` FROM `InstallUISequence`', 3)}
        condition, order = ui['ActivateGuardDesk']
        if (condition != ACTIVATION_CONDITION or 'ActivateGuardDesk' in sequence
                or 'PreparePublisherTrust' in ui
                or not ui['CostFinalize'][1] < ui['ExecuteAction'][1] < order or ui['ExecuteAction'][0]):
            raise ValueError('MSI must launch interactive activation only after execution has returned to the client')
        conditions = {value for value, in msi.rows(dll, db, 'SELECT `Condition` FROM `LaunchCondition`', 1)}
        if 'REMOVE = "ALL" OR UILevel = 5' not in conditions:
            raise ValueError('MSI must require interactive activation for installation')
        retained = {'GuardDeskActivePublisher', 'GuardDeskActiveEnrollment', 'GuardDeskSetupEntry'}
        attributes = {key: int(flags) for key, flags in msi.rows(
            dll, db, 'SELECT `Component`, `Attributes` FROM `Component`', 2) if key in retained}
        # Windows Installer Component bits: 64-bit, NeverOverwrite, Permanent.
        retained_flags = 0x100 | 0x80 | 0x10
        if attributes.keys() != retained or any(flags & retained_flags != retained_flags for flags in attributes.values()):
            raise ValueError('MSI must retain protected files and preserve existing company provisioning')
        tables = {name for name, in msi.rows(dll, db, 'SELECT `Name` FROM `_Tables`', 1)}
        if 'Shortcut' in tables:
            raise ValueError('MSI must not publish Start menu shortcuts')
        if tables & {'Registry', 'ServiceInstall', 'ServiceControl', 'MsiLockPermissionsEx', 'LockPermissions'}:
            raise ValueError('MSI must delegate service and trust decisions to the signed Agent entry')
    if grant_sha256 and sha256(msi.read_binary(path, MSI_GRANT, 43)).hexdigest() != grant_sha256:
        raise ValueError('MSI enrollment grant differs from the approved download')


def verify_domain_binary(dll, db, expected):
    read = dll.MsiRecordReadStream
    read.argtypes = [w.UINT, w.UINT, c.POINTER(c.c_char), c.POINTER(w.DWORD)]
    read.restype = w.UINT
    query = "SELECT `Data` FROM `Binary` WHERE `Name`='DomainEnrollmentBootstrap'"
    with msi.handle(dll, dll.MsiDatabaseOpenViewW, db, query) as view:
        msi.check(dll.MsiViewExecute(view, 0))
        with msi.handle(dll, dll.MsiViewFetch, view) as record:
            digest = sha256()
            buffer = c.create_string_buffer(65536)
            total = 0
            while True:
                size = w.DWORD(len(buffer))
                msi.check(read(record, 1, buffer, c.byref(size)))
                if not size.value:
                    break
                total += size.value
                if total > 200 * 1024 * 1024:
                    raise ValueError('Embedded MSI domain bootstrap is too large')
                digest.update(buffer.raw[:size.value])
            if digest.hexdigest() != expected:
                raise ValueError('Embedded MSI computer bootstrap differs from the approved signed image')


def build(args):
    output = plain(args.output)
    payload = plain(args.agent)
    setup = plain(args.setup)
    wix = plain(args.wix)
    certificate = plain(args.certificate)
    pin = plain(args.publisher_pin).read_text(encoding='ascii').strip().lower()
    signer = InternalSigner(certificate, pin, timestamp=True)
    signer.check_account()
    if digest(setup) != args.setup_sha256:
        raise ValueError('Signed installer entry differs from its approved hash')
    signer.verify(setup)
    product = endpoint_product_code(args.version, ENDPOINT_UPGRADE_CODE)
    agent_file = identifier('File', 'GuardDesk.exe')
    output.mkdir()
    with tempfile.TemporaryDirectory(dir=output.parent) as temporary:
        staging = Path(temporary)
        public = prepare_public(args.enrollment_trust, args.publisher_pin, args.ca_certificate,
                                staging / 'public', publisher_certificate=certificate)
        policy = json.loads((public / 'enrollment-trust.json').read_bytes())
        components = prepare_payload(payload, staging / 'files.wxs', version=args.version,
                                     manifest_sha256=args.manifest_sha256, publisher_sha256=pin)
        manifest_bytes = (payload / METADATA).read_bytes()
        if sha256(manifest_bytes).hexdigest() != args.manifest_sha256:
            raise ValueError('Agent manifest changed after checking it')
        manifest = json.loads(manifest_bytes)
        write_json(staging / 'endpoint-connection.json',
                   {'version': 1, 'server': policy['server'], 'ca': 'GuardDesk-CA.pem', 'ca_sha256': policy['ca_sha256']})
        write_json(staging / 'update-trust.json', {'format': 1, 'public_key': policy['update_key']})
        write_json(staging / 'endpoint-files.json',
                   {'version': args.version, 'files': {**manifest['files'], METADATA: args.manifest_sha256}})
        unsigned = staging / 'unsigned.msi'
        definitions = {'ProductVersion': args.version, 'ProductCode': product, 'EnrollmentMedia': '1',
                       'PublicEnrollmentDir': str(public), 'MediaData': str(staging),
                       'MediaSetup': str(setup), 'AgentProgramFileId': agent_file}
        grant_sha256 = None
        shared_enrollment = getattr(args, 'shared_enrollment', False)
        if getattr(args, 'download_enrollment', False) or shared_enrollment:
            grant = staging / 'enrollment-grant.bin'
            value = secrets.token_urlsafe(32).encode('ascii')
            grant.write_bytes(value)
            grant_sha256 = sha256(value).hexdigest()
            definitions.update(DownloadEnrollment='1', MediaGrant=str(grant))
        if args.domain_host:
            from guarddesk.domain_install import AUTH_HOST
            if len(args.domain_host) > 253 or not AUTH_HOST.fullmatch(args.domain_host):
                raise ValueError('Expected an approved GuardDesk Server DNS hostname')
            definitions['DomainEnrollment'] = '1'
            write_json(staging / 'domain-enrollment.json', {'hostname': args.domain_host})
        if any('$(' in value or '!(' in value for value in definitions.values()):
            raise ValueError('Build inputs cannot contain WiX variable syntax')
        command = [str(wix), 'build', str(AUTHORING / 'Package.wxs'), str(AUTHORING / 'PublicEnrollment.wxs'),
                   str(AUTHORING / 'EnrollmentMedia.wxs'), str(components), '-arch', 'x64',
                   '-intermediatefolder', str(staging / 'obj'), '-o', str(unsigned)]
        for key, value in definitions.items():
            command.extend(['-d', f'{key}={value}'])
        print('Building the GuardDesk Agent MSI', flush=True)
        log = output / 'wix.log'
        with log.open('xb') as stream:
            result = subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT, timeout=300)
        if result.returncode:
            raise ValueError('WiX compilation or validation failed: ' + log.read_text(errors='replace')[-3000:])
        domain_setup = args.setup_sha256 if args.domain_host else None
        verify_handoff(unsigned, agent_file, domain_setup_sha256=domain_setup, grant_sha256=grant_sha256)
        signed = staging / f'GuardDesk-Agent-{args.version}-x64.msi'
        print('Signing and verifying the MSI and its embedded Agent files', flush=True)
        hashes = signer.sign_copy(unsigned, signed, digest(unsigned))
        site = {**policy, 'version': args.version, 'bytes': signed.stat().st_size,
                'sha256': hashes['signed_sha256'], 'publisher_sha256': pin}
        if args.domain_host:
            site['domain_host'] = args.domain_host
        if grant_sha256:
            site['grant_sha256'] = grant_sha256
        if shared_enrollment:
            site['shared_enrollment'] = True
        result = check_package_and_runtime(signed, payload, version=args.version, upgrade_code=ENDPOINT_UPGRADE_CODE,
                                           manifest_sha256=args.manifest_sha256, publisher_sha256=pin, site_record=site)
        cabinet = result['extracted_runtime']['embedded_cabinets']
        if (cabinet['verified_setup_sha256'] != args.setup_sha256
                or 'verified_enrollment_media_sha256' not in cabinet):
            raise ValueError('The signed MSI does not contain the approved enrollment entry')
        verify_handoff(signed, agent_file, domain_setup_sha256=domain_setup, grant_sha256=grant_sha256)
        defender = scan(output, [signed], os.environ.copy())
        if digest(signed) != site['sha256']:
            raise ValueError('Final MSI changed after verification')
        artifact = output / signed.name
        signed.rename(artifact)
        write_json(output / 'receipt.json', {
            'artifact': artifact.name, 'site': site, 'hashes': hashes, 'offline_verification': result,
            'defender': defender, 'timestamped': True, 'interactive_activation': True,
            'domain_enrollment': bool(args.domain_host),
            'windows_trust_store_changed': False, 'field_accepted': False, 'published_to_center': False,
        })
        artifact.with_suffix('.msi.sha256').write_text(f"{site['sha256']}  {artifact.name}\n", encoding='ascii')
    return artifact


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('output', 'agent', 'setup', 'wix', 'certificate', 'publisher-pin', 'enrollment-trust', 'ca-certificate'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('version', 'manifest-sha256', 'setup-sha256'):
        parser.add_argument('--' + name, required=True)
    enrollment = parser.add_mutually_exclusive_group()
    enrollment.add_argument('--domain-host', help='Approved Server hostname for automatic Windows computer enrollment')
    enrollment.add_argument('--download-enrollment', action='store_true', help='Use an independent grant activated by an authorized center download')
    enrollment.add_argument('--shared-enrollment', action='store_true', help='Use a revocable, reusable grant activated by an authorized center download')
    try:
        print(build(parser.parse_args()))
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        parser.exit(1, f'{exc}\n')
