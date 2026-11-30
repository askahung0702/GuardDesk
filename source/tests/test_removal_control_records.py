"""Local removal entry point, using isolated NTFS trees and no live SCM/registry."""
from contextlib import nullcontext
import ctypes
import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from tools import endpoint_remove_direct as removal
from tools import removal_control_records as recovery


class ControlRecordsTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.platform = p = object.__new__(removal.StandaloneWindows)
        p.program = self.base / 'pf/GuardDeskPilot'
        p.data = self.base / 'pd/GuardDeskPilot'
        p.program.mkdir(parents=True)
        p.data.mkdir(parents=True)
        self.root = p.data / 'USBControl' / ('3' * 24)
        self.client = self.base / 'profile/AppData/Local/GuardDeskPilotClient'
        self.document = self.write(self.client / 'PilotDocuments/document.txt', b'user content')
        p.registry = Mock()
        p.registry.profiles.return_value = [('S-1-5-21-1-2-3-1000', self.base / 'profile', self.client)]
        p.registry.hive.return_value = nullcontext(object())
        p.registry.changes_all.return_value = []
        p.files = removal.DirectFiles()
        p.tasks = Mock(return_value=[])
        p.service = Mock()
        p.service.query.return_value = None
        p.processes = Mock(return_value=[])
        p.quiesce = Mock()
        self.archives = []
        p.new_control_archive = Mock(side_effect=self.archive)

    @staticmethod
    def write(path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def archive(self, report):
        directory = self.base / ('archive-' + str(len(self.archives)))
        directory.mkdir()
        self.archives.append(directory)
        return directory

    def execute(self, remove=True):
        return removal.execute(self.platform, remove, lambda *a, **k: None)

    def test_incomplete_install_missing_service_and_config(self):
        source = self.write(self.root / 'windows/usb-original.json', b'{"original":1}')
        self.write(self.root / 'windows/audit-policy.csv', b'audit baseline')
        self.write(self.root / 'agent.sqlite3', b'private queue')
        profile = self.client / 'runtime/agent'
        self.write(profile / 'config.json', b'{"proxy_enabled":true,"token":"secret value"}')
        self.write(profile / 'applications/document-sacl.sqlite3-wal', b'pending changes')
        second = self.root.with_name('4' * 24) / 'applications/applocker-original.xml'
        self.write(second, b'<policy/>')
        report = self.execute()
        self.assertEqual(report['result'], 'AGENT_REMOVED_NO_BACKUP')
        self.assertEqual(report['control_outcome'], 'preserved_for_review')
        self.assertFalse(report['backup_created'])
        self.assertEqual(len(self.archives), 1)
        archive = Path(report['control_archive'])
        raw = (archive / 'manifest.json').read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), report['control_manifest_sha256'])
        body = json.loads(raw)
        rows = {r['source']: r for r in body['records']}
        self.assertEqual(set(rows), {str(source), str(second), str(self.root / 'windows/audit-policy.csv'),
                                     str(profile / 'applications/document-sacl.sqlite3-wal')})
        self.assertEqual(body['legacy_metadata'], [{'root': str(profile), 'proxy_enabled': True, 'proxy_port': 17879}])
        for row in rows.values():
            data = (archive / row['file']).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), row['sha256'])
            self.assertEqual(len(data), row['bytes'])
        self.assertNotIn(b'secret value', raw)
        self.assertFalse(source.exists())
        self.assertEqual(self.document.read_bytes(), b'user content')
        self.assertFalse(self.platform.data.exists())
        self.assertFalse(self.platform.program.exists())
        self.assertEqual(self.execute()['result'], 'AGENT_REMOVED_NO_BACKUP')
        self.assertEqual(len(self.archives), 1)

    def test_archive_denied_leaves_service_and_files(self):
        source = self.write(self.root / 'windows/usb-managed.json', b'{}')
        self.platform.new_control_archive.side_effect = PermissionError('archive denied')
        with self.assertRaises(PermissionError):
            self.execute()
        self.platform.quiesce.assert_not_called()
        self.assertTrue(source.is_file())
        self.assertEqual(self.platform.last_result['control_records'], [str(source)])
        self.assertFalse(self.platform.last_result['company_changed'])

    def test_latest_worker_changes_get_a_new_verified_snapshot(self):
        source = self.write(self.root / 'windows/usb-original.json', b'first')
        self.platform.quiesce.side_effect = lambda *_: source.write_bytes(b'last')
        report = self.execute()
        self.assertEqual(len(report['control_archives']), 2)
        self.assertEqual([(p / 'record-0000.bin').read_bytes() for p in self.archives], [b'first', b'last'])

    def test_archive_corruption_prevents_file_and_registry_removal(self):
        source = self.write(self.root / 'windows/usb-managed.json', b'1234')
        self.platform.quiesce.side_effect = lambda *_: (self.archives[0] / 'record-0000.bin').write_bytes(b'4321')
        with self.assertRaisesRegex(removal.CleanupError, 'VERIFY_FAILED'):
            self.execute()
        self.assertTrue(source.is_file())
        self.platform.registry.apply.assert_not_called()
        self.assertFalse(self.platform.last_result['files_deleted'])

    def test_preview_lists_records_without_writing_or_stopping(self):
        source = self.write(self.root / 'website-policy-edge.json', b'{}')
        report = self.execute(remove=False)
        self.assertEqual(report['control_records'], [str(source)])
        self.assertEqual(report['result'], 'REMOVAL_PREVIEW')
        self.platform.quiesce.assert_not_called()
        self.platform.new_control_archive.assert_not_called()

    def test_no_records_needs_no_archive(self):
        self.write(self.root / 'config.json', b'{"token":"secret"}')
        report = self.execute()
        self.assertEqual(report['control_outcome'], 'no_records')
        self.platform.new_control_archive.assert_not_called()

    def test_record_first_written_on_stop_and_archive_denied(self):
        source = self.root / 'windows/usb-managed.json'
        self.platform.quiesce.side_effect = lambda *_: self.write(source, b'{}')
        self.platform.new_control_archive.side_effect = PermissionError('archive denied')
        with self.assertRaises(PermissionError):
            self.execute()
        self.assertEqual(self.platform.last_result['phase'], 'verify_control_records')
        self.assertTrue(source.is_file())
        self.platform.registry.apply.assert_not_called()

    def test_old_operator_backup_is_untouched_and_all_five_records_survive_removal(self):
        parent = self.platform.data.parent
        legacy = self.write(parent / 'GuardDeskMaintenanceBackups/old-backup.bin', b'old backup')
        names = ['windows/usb-original.json', 'windows/usb-managed.json',
                 'applications/process-audit-original.json', 'browser-policy-owned.json',
                 'browser-trust-owned.json']
        for name in names:
            self.write(self.root / name, name.encode())
        del self.platform.new_control_archive  # exercise the standalone entry point
        def create_directory(path, *, create, exist_ok):
            self.assertEqual(path.parent, parent)
            self.assertRegex(path.name, r'^GuardDesk-ControlRecords-[a-f0-9]{32}$')
            self.assertTrue(create)
            self.assertFalse(exist_ok)
            path.mkdir(exist_ok=False)
        with patch('guarddesk.protected_files.ProtectedFiles.protect', side_effect=create_directory) as create:
            report = self.execute()
        create.assert_called_once()
        self.assertEqual(report['control_archive_candidate'], report['control_archive'])
        self.assertEqual(legacy.read_bytes(), b'old backup')
        self.assertEqual(list(legacy.parent.iterdir()), [legacy])
        directory = Path(report['control_archive'])
        manifest = json.loads((directory / 'manifest.json').read_bytes())
        self.assertEqual({(directory / row['file']).read_bytes().decode() for row in manifest['records']},
                         set(names))
        self.assertEqual(report['result'], 'AGENT_REMOVED_NO_BACKUP')

    def test_real_creator_rejects_untrusted_parent_before_stopping(self):
        from guarddesk.source_permissions import SYSTEM
        source = self.write(self.root / 'browser-policy-owned.json', b'[]')
        del self.platform.new_control_archive
        unsafe = (SYSTEM, [(0, 0, 0x40, 'S-1-5-32-545')])  # Users: FILE_DELETE_CHILD
        with patch('guarddesk.source_permissions.WindowsSecurity.descriptor', return_value=unsafe):
            with self.assertRaisesRegex(OSError, '安裝父目錄可由非信任帳戶替換子目錄'):
                self.execute()
        candidate = Path(self.platform.last_result['control_archive_candidate'])
        self.assertEqual(candidate.parent, self.platform.data.parent)
        self.assertFalse(candidate.exists())
        self.assertTrue(source.exists())
        self.platform.quiesce.assert_not_called()

    def test_real_native_mkdir_refuses_preexisting_archive(self):
        from guarddesk.source_permissions import SYSTEM
        directory = self.platform.data.parent / ('GuardDesk-ControlRecords-' + 'a' * 32)
        original = self.write(directory / 'sentinel', b'keep')
        with patch.object(recovery.uuid, 'uuid4', return_value=Mock(hex='a' * 32)), \
             patch('guarddesk.source_permissions.WindowsSecurity.descriptor', return_value=(SYSTEM, [])):
            with self.assertRaises(FileExistsError):
                recovery.archive_directory(self.platform, {})
        self.assertEqual(original.read_bytes(), b'keep')
        self.assertEqual(list(directory.iterdir()), [original])

    def test_existing_nonexclusive_protected_directory_still_requires_acl_readback(self):
        from guarddesk.protected_files import ProtectedFiles
        directory = self.platform.data.parent
        with patch('guarddesk.protected_files.protected_tree', side_effect=PermissionError('untrusted')) as check:
            with self.assertRaisesRegex(PermissionError, 'untrusted'):
                ProtectedFiles().protect(directory, create=True)
        check.assert_called_once_with(directory, recursive=False)

    def test_native_mkdir_requests_private_inheritable_dacl_and_checks_it_after_creation(self):
        from ctypes import wintypes as w
        from guarddesk.source_permissions import SYSTEM
        from guarddesk.protected_files import ProtectedFiles
        directory = self.platform.data.parent / 'fixture-archive'
        load = ctypes.WinDLL
        kernel = load('kernel32', use_last_error=True)
        kernel.LocalFree.argtypes = [w.LPVOID]
        adv = load('advapi32', use_last_error=True)
        decode = adv.ConvertSecurityDescriptorToStringSecurityDescriptorW
        decode.argtypes = [w.LPVOID, w.DWORD, w.DWORD, ctypes.POINTER(w.LPWSTR), w.LPVOID]
        decode.restype = w.BOOL
        def create(path, attributes):
            sddl = w.LPWSTR()
            if not decode(attributes._obj.descriptor, 1, 5, ctypes.byref(sddl), None):
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                self.assertEqual(sddl.value, 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;RC;;;OW)')
            finally:
                kernel.LocalFree(ctypes.cast(sddl, w.LPVOID))
            Path(path).mkdir()
            return True
        kernel.CreateDirectoryW = Mock(side_effect=create)
        # Only the successful admin-only syscall and the resulting fake object's
        # readback are simulated. Windows parses the production descriptor.
        with patch.object(ctypes, 'WinDLL', side_effect=lambda n, **kw: kernel if n=='kernel32' else load(n, **kw)), \
             patch('guarddesk.source_permissions.WindowsSecurity.descriptor', return_value=(SYSTEM, [])), \
             patch('guarddesk.protected_files.protected_tree', side_effect=PermissionError('readback rejected')) as check:
            with self.assertRaisesRegex(PermissionError, 'readback rejected'):
                ProtectedFiles().protect(directory, create=True, exist_ok=False)
        self.assertTrue(directory.is_dir())
        kernel.CreateDirectoryW.assert_called_once()
        check.assert_called_once_with(directory, recursive=False)

    def test_oversized_and_hardlinked_records_stop_before_removal(self):
        source = self.write(self.root / 'windows/usb-original.json', b'1234')
        with patch.object(recovery, 'MAX_FILE', 3), self.assertRaisesRegex(removal.CleanupError, 'SIZE_LIMIT'):
            self.execute()
        os.link(source, self.base / 'external-file')
        with self.assertRaisesRegex(removal.CleanupError, 'INVALID_CONTROL_RECORD'):
            self.execute()
        self.platform.quiesce.assert_not_called()
        self.assertTrue(source.is_file())

    def test_remote_control_gate_still_requires_owned_restoration(self):
        self.write(self.root / 'windows/usb-original.json', b'{}')
        with self.assertRaisesRegex(removal.CleanupError, 'OWNED_CONTROL_RESTORE_REQUIRED'):
            removal.control_changes(self.platform, [], {})
