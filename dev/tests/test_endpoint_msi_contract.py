"""Read actual Windows Installer databases containing a single inert text file."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from ctypes import wintypes as w
from unittest.mock import patch


DEV = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(DEV), str(DEV.parent / "source")]

VERSION = "0.4.131"
# UUIDv5 of (UPGRADE, "GuardDesk Agent/0.4.131"), pinned independently of the checker.
PRODUCT = "{6891F49D-0FF2-5A56-B134-27CDEAAC1F47}"
UPGRADE = "{6DCCB546-9C6D-4DCA-A9B5-DB22298999B5}"
PACKAGE = "{F5B9C34E-63FF-4033-A3A3-F5943BE36094}"
OLDER = "WIX_UPGRADE_DETECTED"
NEWER = "WIX_DOWNGRADE_DETECTED"
BLOCK_DOWNGRADE = "NOT " + NEWER
REQUIRE_ROLLBACK = "Installed OR NOT RollbackDisabled"
TEXT = b"This is inert test data.\r\n"


def make_database(path, cabinet, *, properties=None, upgrade_rows=None,
                  conditions=None, sequence=None, media_name="#fixture.cab"):
    from guarddesk.software_msi import api, check, handle

    dll = api()
    signatures = {
        "MsiDatabaseImportW": [w.UINT, w.LPCWSTR, w.LPCWSTR],
        "MsiDatabaseCommit": [w.UINT],
        "MsiSummaryInfoSetPropertyW": [w.UINT, w.UINT, w.UINT, ctypes.c_int,
                                       ctypes.POINTER(w.FILETIME), w.LPCWSTR],
        "MsiSummaryInfoPersist": [w.UINT],
        "MsiCreateRecord": [w.UINT],
        "MsiRecordSetStringW": [w.UINT, w.UINT, w.LPCWSTR],
        "MsiRecordSetStreamW": [w.UINT, w.UINT, w.LPCWSTR],
    }
    for name, types in signatures.items():
        function = getattr(dll, name)
        function.argtypes = types
        function.restype = w.UINT

    props = {
        "ALLUSERS": "1", "ProductName": "GuardDesk Agent", "ProductVersion": VERSION,
        "ProductCode": PRODUCT, "UpgradeCode": UPGRADE, "Manufacturer": "Fixture",
        "ProductLanguage": "1033", "SecureCustomProperties": OLDER + ";" + NEWER,
    }
    props.update(properties or {})
    upgrades = [
        (UPGRADE, "", VERSION, "", 1, "", OLDER),
        (UPGRADE, VERSION, "", "", 2, "", NEWER),
    ] if upgrade_rows is None else upgrade_rows
    actions = {
        "FindRelatedProducts": 25, "LaunchConditions": 100, "InstallValidate": 1400,
        "InstallInitialize": 1500, "RemoveExistingProducts": 1501,
        "ProcessComponents": 1600, "InstallFiles": 4000, "InstallFinalize": 6600,
    }
    actions.update(sequence or {})
    checks = [BLOCK_DOWNGRADE, REQUIRE_ROLLBACK] if conditions is None else conditions
    # IDT is the tab-separated exchange format of Windows Installer. No installation API is called.
    tables = [
        ("Property", "Property Value", "s72 l0", "Property", list(props.items())),
        ("Media", "DiskId LastSequence DiskPrompt Cabinet VolumeLabel Source",
         "i2 i4 L64 S255 S32 S72", "DiskId", [(1, 1, "", media_name, "", "")]),
        ("File", "File Component_ FileName FileSize Version Language Attributes Sequence",
         "s72 s72 l255 i4 S72 S20 I2 i4", "File",
         [("Fixture", "FixtureComponent", "fixture.txt", len(TEXT), "", "", 16384, 1)]),
        ("Upgrade", "UpgradeCode VersionMin VersionMax Language Attributes Remove ActionProperty",
         "s38 S20 S20 S255 i4 S255 s72", "UpgradeCode VersionMin VersionMax Language Attributes", upgrades),
        ("LaunchCondition", "Condition Description", "s255 l255", "Condition",
         [(condition, "Fixture condition") for condition in checks]),
        ("InstallExecuteSequence", "Action Condition Sequence", "s72 S255 I2", "Action",
         [(name, "", index) for name, index in actions.items() if index is not None]),
    ]
    create_database = ctypes.cast(ctypes.c_void_p(3), w.LPCWSTR)  # MSIDBOPEN_CREATE
    with handle(dll, dll.MsiOpenDatabaseW, str(path), create_database) as db:
        for table, columns, types, keys, records in tables:
            idt = path.with_name(table + ".idt")
            data = [columns.split(), types.split(), [table, *keys.split()], *records]
            idt.write_bytes(b"".join(("\t".join(map(str, row)) + "\r\n").encode("ascii") for row in data))
            check(dll.MsiDatabaseImportW(db, str(idt.parent), idt.name))
        with handle(dll, dll.MsiGetSummaryInformationW, db, None, 4) as summary:
            for prop, value in [(7, "x64;1033"), (9, PACKAGE)]:
                check(dll.MsiSummaryInfoSetPropertyW(summary, prop, 30, 0, None, value))
            for prop, number in [(14, 500), (15, 2)]:
                check(dll.MsiSummaryInfoSetPropertyW(summary, prop, 3, number, None, None))
            check(dll.MsiSummaryInfoPersist(summary))
        with handle(dll, dll.MsiDatabaseOpenViewW, db, "INSERT INTO `_Streams` (`Name`,`Data`) VALUES (?,?)") as view:
            record = dll.MsiCreateRecord(2)
            try:
                check(dll.MsiRecordSetStringW(record, 1, "fixture.cab"))
                check(dll.MsiRecordSetStreamW(record, 2, str(cabinet)))
                check(dll.MsiViewExecute(view, record))
            finally:
                dll.MsiCloseHandle(record)
        check(dll.MsiDatabaseCommit(db))


@unittest.skipUnless(os.name == "nt", "Requires the Windows Installer database API")
class EndpointMsiContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        data = Path(folder.name)
        (data / "fixture.txt").write_bytes(TEXT)
        cls.cabinet = data / "fixture.cab"
        makecab = Path(os.environ["SystemRoot"]) / "System32" / "makecab.exe"
        subprocess.run([str(makecab), "fixture.txt", cls.cabinet.name], cwd=data,
                       check=True, capture_output=True)

    def inspect(self, **options):
        from endpoint_msi_contract import check_package

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample.msi"
            make_database(path, self.cabinet, **options)
            return check_package(path, version=VERSION, upgrade_code=UPGRADE)

    def test_cabinet_continuations_and_unlisted_members_stop_before_writing(self):
        from msi_runtime_contents import inspect_cabinet
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            cab = root / 'sample.cab'
            cab.write_bytes(self.cabinet.read_bytes())
            with self.assertRaisesRegex(ValueError, 'unexpected CAB member'):
                inspect_cabinet(cab, {}, {}, set(), self.fail)
            original = cab.read_bytes()
            for flag in (1, 2):
                raw = bytearray(original)
                raw[30] |= flag
                cab.write_bytes(raw)
                with patch('ctypes.WinDLL', side_effect=AssertionError('Unexpected cabinet access')):
                    with self.assertRaisesRegex(ValueError, 'externally linked'):
                        inspect_cabinet(cab, {}, {}, set(), self.fail)
            self.assertEqual(list(root.iterdir()), [cab])

    def test_runtime_targets_reject_partial_dos_paths_and_directory_alias_collisions(self):
        import msi_runtime_contents as contents
        for value in ('X|..', 'LONGNA~1|C:/outside', 'x|CON.txt', 'a/b', 'x|a.', 'x|a|b', 'a:b:c'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                contents.target_name(value, directory=True)
        directories = [('ProgramFiles64Folder', 'TARGETDIR', '.'), ('root', 'ProgramFiles64Folder', 'GuardDeskPilot'),
                       ('a', 'root', 'SHARED~1|_internal'), ('b', 'root', 'SHARED~1|different')]
        components = [('x', 'a'), ('y', 'b')]
        files = [('F1','x','a.bin','5','1'), ('F2','y','b.bin','5','2')]
        with patch.object(contents.msi, 'rows', side_effect=[directories, components, files]):
            with self.assertRaisesRegex(ValueError, 'alias'):
                contents.layout(None, None, {'_internal/a.bin': 'fixture'}, VERSION)

    def test_positive_unsigned_structure(self):
        result = self.inspect()
        self.assertEqual(result["version"], VERSION)
        self.assertEqual(result["product_code"], PRODUCT)
        self.assertEqual(result["upgrade_code"], UPGRADE)

    def test_manual_release_rejects_automatic_or_explicit_restart(self):
        from endpoint_msi_contract import check_reboot_policy
        from guarddesk.software_msi import api, handle

        for setting, action in [(None, None), ('Suppress', None), ('Force', None),
                                ('ReallySuppress', 'ForceReboot'), ('ReallySuppress', 'ScheduleReboot')]:
            with self.subTest(setting=setting, action=action), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / 'fixture.msi'
                make_database(path, self.cabinet, properties={'REBOOT': setting} if setting else {},
                              sequence={action: 6000} if action else {})
                dll = api()
                with handle(dll, dll.MsiOpenDatabaseW, str(path), None) as db, self.assertRaisesRegex(ValueError, 'restart'):
                    check_reboot_policy(dll, db)

    def test_machine_product_identity(self):
        for properties in [
            {"ALLUSERS": "2"}, {"MSIINSTALLPERUSER": "1"}, {"ProductName": "Other Agent"},
            {"ProductCode": UPGRADE}, {"ProductCode": "{B92F47C7-2FA7-4E65-835D-C50A52A7CC7D}"},
            {"UpgradeCode": PRODUCT}, {"ProductVersion": "0.4.130"},
        ]:
            with self.subTest(properties=properties), self.assertRaises(ValueError):
                self.inspect(properties=properties)

    def test_reject_external_cab_and_missing_embedded_stream(self):
        for name in ["fixture.cab", "#missing.cab"]:
            with self.subTest(cabinet=name), self.assertRaises(ValueError):
                self.inspect(media_name=name)

    def test_upgrade_requires_both_detections_and_blocking_condition(self):
        for high_flags, high_min, low_max in [(0, VERSION, VERSION), (2, "0.5.0", VERSION),
                                               (2, VERSION, "0.4.100")]:
            upgrades = [(UPGRADE, "", low_max, "", 1, "", OLDER),
                        (UPGRADE, high_min, "", "", high_flags, "", NEWER)]
            with self.subTest(upgrades=upgrades), self.assertRaises(ValueError):
                self.inspect(upgrade_rows=upgrades)
        with self.assertRaises(ValueError):
            self.inspect(conditions=[REQUIRE_ROLLBACK])
        with self.assertRaises(ValueError):
            self.inspect(sequence={"FindRelatedProducts": 105})

    def test_upgrade_removal_must_be_rollback_safe(self):
        for position in [None, 1450, 6700]:
            with self.subTest(position=position), self.assertRaises(ValueError):
                self.inspect(sequence={"RemoveExistingProducts": position})
        with self.assertRaises(ValueError):
            self.inspect(sequence={"RemoveExistingProducts": 1502, "CreateFolders": 1501})
        with self.assertRaises(ValueError):
            self.inspect(properties={"DISABLEROLLBACK": "1"})
        with self.assertRaises(ValueError):
            self.inspect(conditions=[BLOCK_DOWNGRADE])

    def test_publisher_request_rejects_unsigned_database(self):
        from endpoint_msi_contract import check_package

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "unsigned.msi"
            make_database(path, self.cabinet)
            with self.assertRaises(ValueError):
                check_package(path, version=VERSION, upgrade_code=UPGRADE, publisher_sha256="a" * 64)

    def test_timestamp_verification_rejects_warnings_and_errors(self):
        from endpoint_msi_contract import check_package
        from internal_signing import SIGNTOOL

        pin = "ab" * 32
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fixture.msi"
            make_database(path, self.cabinet)
            args = dict(version=VERSION, upgrade_code=UPGRADE, publisher_sha256=pin)
            with (patch("endpoint_msi_contract.signed_publisher", return_value=pin),
                  patch("endpoint_msi_contract.subprocess.run") as verify):
                for status in [2, 1, 0]:
                    with self.subTest(status=status):
                        verify.reset_mock()
                        verify.return_value = subprocess.CompletedProcess([], status)
                        if status:
                            with self.assertRaisesRegex(ValueError, f"SignTool {status}"):
                                check_package(path, **args)
                        else:
                            self.assertEqual(check_package(path, **args)["verified_msi_publisher_sha256"], pin)
                        verify.assert_called_once()
                        self.assertEqual(verify.call_args.args[0],
                                         [str(SIGNTOOL), "verify", "/pa", "/all", "/tw", str(path)])


class ExtractedAgentReleaseTests(unittest.TestCase):
    images = {
        "GuardDesk.exe", "GuardDeskAgent.exe", "_internal/GuardDeskRemote.exe", "_internal/GuardDeskService.exe",
        "_internal/remote/GuardDeskRemoteWorker.exe", "_internal/remote/GuardDeskRemoteMedia.exe",
        "_internal/remote/GuardDeskRemoteBridge.dll", "_internal/guarddesk/windows/native/GuardDeskFileTrace.dll",
    }
    foreign = "_internal/vendor.dll"
    manifest = "_internal/agent-release.json"
    pin = "ab" * 32

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.files = {}
        for name in self.images | {self.foreign}:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            content = ("inert fixture: " + name).encode()
            path.write_bytes(content)
            self.files[name] = hashlib.sha256(content).hexdigest()
        self.write_manifest()
        self.signer = self.enterContext(patch("endpoint_msi_contract.signed_publisher", return_value=self.pin))
        self.verify = self.enterContext(patch("endpoint_msi_contract.subprocess.run",
                                              return_value=subprocess.CompletedProcess([], 0)))

    def write_manifest(self):
        raw = json.dumps({"format": 1, "version": VERSION, "files": self.files}).encode()
        (self.root / self.manifest).write_bytes(raw)
        self.digest = hashlib.sha256(raw).hexdigest()

    def check(self):
        from endpoint_msi_contract import check_extracted_payload
        return check_extracted_payload(self.root, version=VERSION, manifest_sha256=self.digest,
                                       publisher_sha256=self.pin)

    def test_pins_manifest_and_verifies_each_owned_image(self):
        receipt = self.check()
        self.assertEqual(receipt["signed_images"], {name: self.files[name] for name in self.images})
        self.assertEqual(receipt["files_checked"], len(self.files) + 1)
        self.assertEqual(self.signer.call_count, len(self.images))
        self.assertEqual({call.args[0].relative_to(self.root).as_posix() for call in self.signer.call_args_list},
                         self.images)
        self.assertEqual({Path(call.args[0][-1]).relative_to(self.root).as_posix()
                          for call in self.verify.call_args_list if call.args[0][1:5] == ["verify", "/pa", "/all", "/tw"]},
                         self.images)
        self.digest = "00" * 32
        with self.assertRaisesRegex(ValueError, "manifest mismatch"):
            self.check()

    def test_rejects_altered_dependency_and_missing_image(self):
        vendor = self.root / self.foreign
        original = vendor.read_bytes()
        vendor.write_bytes(b"modified")
        with self.assertRaisesRegex(ValueError, "content mismatch"):
            self.check()
        vendor.write_bytes(original)
        (self.root / "GuardDesk.exe").unlink()
        with self.assertRaisesRegex(ValueError, "Missing files"):
            self.check()
        del self.files["GuardDesk.exe"]
        self.write_manifest()
        with self.assertRaisesRegex(ValueError, "missing role"):
            self.check()
        self.signer.assert_not_called()

    def test_extra_owned_image_is_rejected_even_in_an_approved_manifest(self):
        name = "_internal/GuardDeskUnexpected.dll"
        (self.root / name).write_bytes(b"unexpected")
        with self.assertRaisesRegex(ValueError, "Unlisted"):
            self.check()
        self.files[name] = hashlib.sha256(b"unexpected").hexdigest()
        self.write_manifest()
        with self.assertRaisesRegex(ValueError, "Unapproved"):
            self.check()
        self.verify.assert_not_called()

    def test_wrong_publisher_and_missing_timestamp_block_inner_images(self):
        self.signer.return_value = "00" * 32
        with self.assertRaisesRegex(ValueError, "Unexpected signer"):
            self.check()
        self.verify.assert_not_called()
        self.signer.return_value = self.pin
        self.verify.return_value = subprocess.CompletedProcess([], 2)
        with self.assertRaisesRegex(ValueError, "timestamp.*SignTool 2"):
            self.check()


if __name__ == "__main__":
    unittest.main()
