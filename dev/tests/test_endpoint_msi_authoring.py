"""Link the MSI authoring with public test data and a non-installable text fixture."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


DEV = Path(__file__).resolve().parents[1]
TRUNK = DEV.parent
sys.path[:0] = [str(TRUNK), str(DEV), str(TRUNK / "source")]
WIX = TRUNK / "runtime/msi-authoring-tools/wix.exe"
SOURCE = TRUNK / "source/installer/endpoint-msi/Package.wxs"
VERSION = "0.0.1"
UPGRADE = "{B6073440-F02B-4329-A803-580E2B7D61E4}"

FIXTURE = """<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs">
  <Fragment>
    <Launch Condition="0" Message="Offline test data only." />
    <ComponentGroup Id="GuardDeskEndpointComponents" Directory="GuardDeskInstallFolder">
      <Component Id="InertText" Guid="ADC23C5E-CEF6-4079-A23E-E2561A67574A">
        <File Id="FixtureText" Source="fixture.txt" KeyPath="yes" />
      </Component>
    </ComponentGroup>
  </Fragment>
</Wix>"""


@unittest.skipUnless(os.name == "nt" and WIX.is_file(), "Requires the prepared Windows WiX tool")
class EndpointMsiAuthoringTests(unittest.TestCase):
    def setUp(self):
        from dev.tests.test_msi_enrollment import certificate, signing_certificate
        from endpoint_msi_contract import endpoint_product_code
        from prepare_msi_enrollment import prepare

        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        (self.folder / "components.wxs").write_text(FIXTURE, encoding="utf-8")
        (self.folder / "fixture.txt").write_text("Inert test data.", encoding="ascii")
        self.msi = self.folder / "fixture.msi"
        self.product = endpoint_product_code(VERSION, UPGRADE)
        ca = self.folder / "ca.pem"
        ca.write_bytes(certificate())
        policy = self.folder / "policy.json"
        policy.write_text(json.dumps({
            "server": "https://management.example.test",
            "update_key": base64.b64encode(bytes(range(32))).decode("ascii"),
            "ca_sha256": hashlib.sha256(ca.read_bytes()).hexdigest(),
        }), encoding="utf-8")
        publisher = self.folder / "signer.cer"
        publisher.write_bytes(signing_certificate())
        pin = self.folder / "pin.txt"
        pin.write_text(hashlib.sha256(publisher.read_bytes()).hexdigest(), encoding="ascii")
        self.public_dir = prepare(policy, pin, ca, self.folder / "prepared", publisher_certificate=publisher)

    def build(self, arch="x64", include_components=True, extra=()):
        args = [str(WIX), "build", str(SOURCE), str(SOURCE.with_name("PublicEnrollment.wxs")),
                "-arch", arch, "-d", "ProductVersion=" + VERSION, "-d", "ProductCode=" + self.product,
                "-d", "PublicEnrollmentDir=" + str(self.public_dir), "-intermediatefolder", str(self.folder / "obj"),
                "-o", str(self.msi)]
        if include_components:
            args.append("components.wxs")
        args.extend(extra)
        return subprocess.run(args, cwd=self.folder, capture_output=True, timeout=60)

    def test_downloaded_msi_contains_grant_in_binary_stream_and_uses_original_database(self):
        from build_endpoint_msi import verify_handoff
        from guarddesk.download_enrollment import MSI_GRANT
        from guarddesk.software_msi import read_binary

        value = b'X' * 43
        (self.folder / 'grant.bin').write_bytes(value)
        for name in ('endpoint-connection.json', 'endpoint-files.json', 'update-trust.json'):
            (self.folder / name).write_text('{}', encoding='ascii')
        definitions = {'EnrollmentMedia': '1', 'DownloadEnrollment': '1', 'MediaData': '.',
                       'MediaGrant': 'grant.bin', 'MediaSetup': 'fixture.txt', 'AgentProgramFileId': 'FixtureText'}
        command = [str(SOURCE.with_name('EnrollmentMedia.wxs'))]
        for name, definition in definitions.items():
            command.extend(['-d', f'{name}={definition}'])
        result = self.build(extra=command)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        verify_handoff(self.msi, 'FixtureText', grant_sha256=hashlib.sha256(value).hexdigest())
        self.assertEqual(read_binary(self.msi, MSI_GRANT, 43), value)
        with self.assertRaisesRegex(ValueError, 'input limit'):
            read_binary(self.msi, MSI_GRANT, 42)

    def test_compiled_database_has_package_contract_and_cannot_install(self):
        result = self.build()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.verify_built(self.msi)
        from endpoint_msi_contract import check_reboot_policy
        from guarddesk.software_msi import api, handle
        dll = api()
        with handle(dll, dll.MsiOpenDatabaseW, str(self.msi), None) as db:
            check_reboot_policy(dll, db)

    def verify_built(self, msi):
        from endpoint_msi_contract import check_package
        from guarddesk.software_msi import api, handle, rows

        self.assertEqual(check_package(msi, version=VERSION, upgrade_code=UPGRADE)["product_code"], self.product)
        expected = {"EnrollmentCA": "GuardDesk-CA.pem", "EnrollmentPublisher": "publisher.sha256",
                    "EnrollmentPublisherCertificate": "GuardDesk-Publisher.cer",
                    "EnrollmentTrust": "enrollment-trust.json"}
        dll = api()
        with handle(dll, dll.MsiOpenDatabaseW, str(msi), None) as db:
            tables = {name for name, in rows(dll, db, "SELECT `Name` FROM `_Tables`", 1)}
            self.assertFalse(tables & {"CustomAction", "Registry", "ServiceInstall", "ServiceControl"})
            files = list(rows(dll, db, "SELECT `File`, `FileName`, `Component_` FROM `File`", 3))
            self.assertEqual({f for f, _, _ in files}, {"FixtureText", *expected})
            directories = {key: (parent, name.split("|")[-1]) for key, parent, name in rows(
                dll, db, "SELECT `Directory`, `Directory_Parent`, `DefaultDir` FROM `Directory`", 3)}
            components = dict(rows(dll, db, "SELECT `Component`, `Directory_` FROM `Component`", 2))
            for file_id, name, component in files:
                if file_id in expected:
                    self.assertEqual(name.split("|")[-1], expected[file_id])
                    directory = components[component]
                    for segment in ("enrollment", VERSION, "standard", "GuardDesk Setup"):
                        directory, actual = directories[directory]
                        self.assertEqual(actual, segment)
                    self.assertEqual(directory, "ProgramFiles64Folder")
            conditions = list(rows(dll, db, "SELECT `Condition` FROM `LaunchCondition`", 1))
            self.assertIn(["0"], conditions)

        with tempfile.TemporaryDirectory(dir=self.folder) as inspection:
            export = Path(inspection) / "export"
            subprocess.run([str(WIX), "msi", "decompile", str(msi), "-x", str(export),
                            "-o", str(Path(inspection) / "decompiled.wxs")], cwd=self.folder,
                           capture_output=True, check=True, timeout=60)
            for file_id, name in expected.items():
                self.assertEqual((export / "File" / file_id).read_bytes(), (self.public_dir / name).read_bytes())
            signer_bytes = (export / "File/EnrollmentPublisherCertificate").read_bytes()
            exported_pin = (export / "File/EnrollmentPublisher").read_text(encoding="ascii").strip()
            self.assertEqual(hashlib.sha256(signer_bytes).hexdigest(), exported_pin)

    def test_wrong_architecture_fails_before_linking(self):
        result = self.build(arch="x86")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"requires an x64 package", result.stdout + result.stderr)
        self.assertFalse(self.msi.exists())

    def test_site_review_rejects_noninstallable_msi_even_with_matching_content(self):
        from endpoint_msi_contract import verify_package_site
        self.assertEqual(self.build().returncode, 0)
        policy = json.loads((self.public_dir / 'enrollment-trust.json').read_bytes())
        pin = (self.public_dir / 'publisher.sha256').read_text().strip()
        record = dict(policy, version=VERSION, bytes=self.msi.stat().st_size,
                      sha256=hashlib.sha256(self.msi.read_bytes()).hexdigest(), publisher_sha256=pin.upper())
        with patch('endpoint_msi_contract.verify_timestamped_publisher', return_value=pin):
            with self.assertRaisesRegex(ValueError, 'Review-only'):
                verify_package_site(self.msi, record=record, publisher_sha256=pin)
            with self.assertRaisesRegex(ValueError, 'differs from approved release'):
                verify_package_site(self.msi, record={**record, 'sha256':'0' * 64}, publisher_sha256=pin)
            from endpoint_msi_contract import check_package_and_runtime
            for bad in ([record], {**record, 'publisher_sha256':'f'*64}, {**record, 'publisher_sha256':None}):
                with self.subTest(record=bad), self.assertRaises(ValueError):
                    verify_package_site(self.msi, record=bad, publisher_sha256=pin)
                with self.subTest(combined=bad), self.assertRaises(ValueError):
                    check_package_and_runtime(self.msi, self.folder, version=VERSION, upgrade_code=UPGRADE,
                                              manifest_sha256='0'*64, publisher_sha256=pin, site_record=bad)

    def test_expected_public_publisher_and_enrollment_are_both_required(self):
        from dev.tests.test_msi_enrollment import signing_certificate
        from msi_runtime_contents import PUBLIC_INPUTS, verify_site_data
        files = {name:(self.public_dir / name).read_bytes() for name in PUBLIC_INPUTS}
        record = json.loads(files['enrollment-trust.json'])
        pin = files['publisher.sha256'].decode('ascii').strip()
        corrupt = [
            ('publisher.sha256', b'f'*64),
            ('GuardDesk-Publisher.cer', signing_certificate()),
            ('GuardDesk-CA.pem', b'not a CA'),
            ('enrollment-trust.json', json.dumps({**record, 'deployment_code':'sample'}).encode()),
        ]
        for name in PUBLIC_INPUTS:
            with self.subTest(missing=name), self.assertRaises(ValueError):
                verify_site_data({k:v for k,v in files.items() if k != name}, record, pin)
        for name, replacement in corrupt:
            with self.subTest(modified=name), self.assertRaises(ValueError):
                verify_site_data({**files, name:replacement}, record, pin)

    def test_enrollment_media_checks_the_site_and_exact_agent_file_list(self):
        from msi_runtime_contents import verify_enrollment_media

        policy_file = self.public_dir / 'enrollment-trust.json'
        policy = json.loads(policy_file.read_bytes())
        pin_file = self.public_dir / 'publisher.sha256'
        record = {**policy, 'version': VERSION, 'publisher_sha256': pin_file.read_text().strip()}
        hashes = {'GuardDesk.exe': 'a' * 64}
        connection = {'version': 1, 'server': policy['server'],
                      'ca': 'GuardDesk-CA.pem', 'ca_sha256': policy['ca_sha256']}
        files = {
            'active/publisher.sha256': pin_file.read_bytes(),
            'active/enrollment-trust.json': policy_file.read_bytes(),
            'media/GuardDesk-CA.pem': (self.public_dir / 'GuardDesk-CA.pem').read_bytes(),
            'media/endpoint-connection.json': json.dumps(connection).encode(),
            'media/update-trust.json': json.dumps({'format': 1, 'public_key': policy['update_key']}).encode(),
            'media/endpoint-files.json': json.dumps({'version': VERSION, 'files': hashes}).encode(),
        }
        self.assertEqual(verify_enrollment_media(files, record, hashes, hashes.keys()).keys(), files.keys())
        corrupt = {
            'active/enrollment-trust.json': {**policy, 'server': 'https://other.example.test'},
            'media/endpoint-connection.json': {**connection, 'version': 2, 'deployment_code': 'a' * 43},
            'media/endpoint-files.json': {'version': VERSION, 'files': {'GuardDesk.exe': 'b' * 64}},
        }
        for name, replacement in corrupt.items():
            with self.subTest(modified=name), self.assertRaises(ValueError):
                verify_enrollment_media({**files, name: json.dumps(replacement).encode()}, record, hashes, hashes.keys())

    def test_runtime_verification_binds_approved_files_to_the_actual_cabinet(self):
        from endpoint_msi_contract import check_package_and_runtime
        from dev.tests.test_endpoint_msi_contract import ExtractedAgentReleaseTests
        from prepare_endpoint_msi_payload import prepare, WIX
        import shutil
        from xml.etree import ElementTree as ET

        # Every fixture payload is plain text. Both packages keep the always-false launch condition.
        runtime = self.folder / 'approved-tree'
        runtime.mkdir()
        files = sorted(ExtractedAgentReleaseTests.images | {ExtractedAgentReleaseTests.foreign})
        hashes = {}
        for name in files:
            path = runtime / name
            path.parent.mkdir(parents=True, exist_ok=True)
            content = ('Inert text for ' + name).encode()
            path.write_bytes(content)
            hashes[name] = hashlib.sha256(content).hexdigest()
        metadata = ExtractedAgentReleaseTests.manifest
        manifest = json.dumps({'format': 1, 'version': VERSION, 'files': hashes}).encode()
        (runtime / metadata).write_bytes(manifest)
        args = dict(version=VERSION, upgrade_code=UPGRADE, manifest_sha256=hashlib.sha256(manifest).hexdigest(),
                    publisher_sha256='ab'*32)
        self.assertEqual(self.build().returncode, 0)
        with patch('endpoint_msi_contract.verify_timestamped_publisher', return_value=args['publisher_sha256']):
            with self.assertRaisesRegex(ValueError, 'Unlisted MSI runtime target|missing approved'):
                check_package_and_runtime(self.msi, runtime, **args)

        assets = self.folder / 'link-assets'
        shutil.copytree(runtime, assets)
        components = self.folder / 'endpoint-files.wxs'
        compiler_inputs = {key:args[key] for key in ('version', 'manifest_sha256', 'publisher_sha256')}
        wrong_inputs = {**compiler_inputs, 'manifest_sha256':'0' * 64}
        with patch('endpoint_msi_contract.verify_timestamped_publisher', return_value=args['publisher_sha256']):
            with self.assertRaisesRegex(ValueError, 'manifest mismatch'):
                prepare(assets, components, **wrong_inputs)
            self.assertFalse(components.exists())
            prepare(assets, components, **compiler_inputs)
            backup = self.folder / 'endpoint-files-repeat.wxs'
            prepare(assets, backup, **compiler_inputs)
            self.assertEqual(components.read_bytes(), backup.read_bytes())
            with self.assertRaises(FileExistsError):
                prepare(assets, components, **compiler_inputs)
        tree = ET.parse(components).getroot()
        ns = '{' + WIX + '}'
        fragment = tree.find(ns + 'Fragment')
        group = fragment.find(ns + 'ComponentGroup')
        self.assertEqual(len(group), len(files) + 1)
        ET.SubElement(fragment, ns + 'Launch', Condition='0', Message='Inert fixture only.')
        bootstrap = self.folder / 'bootstrap.txt'
        bootstrap.write_bytes(b'Inert text for company bootstrap')
        setup_component = ET.SubElement(group, ns + 'Component', Id='SetupEntry', Guid='*', Directory='GuardDeskSetupVersionFolder')
        ET.SubElement(setup_component, ns + 'File', Id='Bootstrap', Name='GuardDeskSetup.exe', Source=str(bootstrap))
        (self.folder/'components.wxs').write_bytes(ET.tostring(tree))
        result = self.build()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        def inspect_signer(item, expected_pin):
            if item.suffix == '.msi':
                self.assertEqual(item.read_bytes(), self.msi.read_bytes())
            else:
                self.assertTrue(item.read_bytes().startswith(b'Inert text for '))
                self.assertFalse(item.is_relative_to(runtime))
            return expected_pin

        with patch('endpoint_msi_contract.verify_timestamped_publisher', side_effect=inspect_signer) as verify:
            receipt = check_package_and_runtime(self.msi, runtime, **args)
            self.assertEqual(verify.call_count, len(ExtractedAgentReleaseTests.images) + 2)
            self.assertEqual(receipt['msi_sha256'], hashlib.sha256(self.msi.read_bytes()).hexdigest())
            embedded = receipt['extracted_runtime']['embedded_cabinets']
            self.assertEqual(embedded['runtime_files'], len(files)+1)
            self.assertEqual(len(embedded['public_inputs_layout_only']), 4)
            self.assertEqual(embedded['verified_setup_entry'], f'GuardDesk Setup/standard/{VERSION}/GuardDeskSetup.exe')

        # Examine public data in this real, permanently non-installable fixture's cabinets.
        # Editing the input directory afterwards must not affect the verified bytes.
        from msi_runtime_contents import verify_embedded_runtime, PUBLIC_INPUTS
        policy = json.loads((self.public_dir / 'enrollment-trust.json').read_bytes())
        actual_pin = (self.public_dir / 'publisher.sha256').read_text().strip()
        public_hashes = {name:hashlib.sha256((self.public_dir / name).read_bytes()).hexdigest() for name in PUBLIC_INPUTS}
        other_policy = {**policy, 'server':'https://other.example.test'}
        (self.public_dir / 'enrollment-trust.json').write_text(json.dumps(other_policy), encoding='utf-8')
        def inspect_public(record):
            def setup_only(extracted):
                self.assertEqual(extracted.read_bytes(), bootstrap.read_bytes())
            return verify_embedded_runtime(self.msi, None, set(), VERSION, setup_only, site_record=record,
                                           publisher_sha256=actual_pin)
        site = inspect_public(policy)
        self.assertEqual(site['verified_public_file_sha256'], public_hashes)
        self.assertEqual(site['runtime_files'], 0)
        for wrong in [other_policy, {**policy, 'ca_sha256':'0'*64},
                      {**policy, 'update_key':base64.b64encode(bytes(32)).decode('ascii')}]:
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                inspect_public(wrong)
        self.assertEqual(self.build().returncode, 0)
        with self.assertRaises(ValueError):
            inspect_public(policy)
        self.assertEqual(len(inspect_public(other_policy)['verified_public_file_sha256']), 4)

        group.remove(setup_component)
        (self.folder / 'components.wxs').write_bytes(ET.tostring(tree))
        self.assertEqual(self.build().returncode, 0)
        with self.assertRaisesRegex(ValueError, 'missing the protected setup entry'):
            inspect_public(other_policy)
        group.append(setup_component)
        (self.folder / 'components.wxs').write_bytes(ET.tostring(tree))

        (assets / files[0]).write_bytes(b'Another same-named payload')
        self.assertEqual(self.build().returncode, 0)
        with patch('endpoint_msi_contract.verify_timestamped_publisher', return_value=args['publisher_sha256']):
            with self.assertRaisesRegex(ValueError, 'cabinet content mismatch'):
                check_package_and_runtime(self.msi, runtime, **args)

    def test_cannot_build_without_explicit_component_group(self):
        result = self.build(include_components=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"GuardDeskEndpointComponents", result.stdout + result.stderr)
        self.assertFalse(self.msi.exists())
