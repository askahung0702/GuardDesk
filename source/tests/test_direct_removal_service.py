"""Exercise the standalone uninstaller without opening the host SCM."""
import ctypes
import subprocess
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from guarddesk.remote_service import Config, Service
from guarddesk.update_native import system_tool
from tools import endpoint_remove_direct as removal


class StandaloneServiceRemovalTest(unittest.TestCase):
    def setUp(self):
        self.platform = object.__new__(removal.StandaloneWindows)
        self.platform.program = Path('C:/Program Files/GuardDeskPilot')
        self.platform.service = self.service = Mock(spec=Service)
        did = 'a' * 24
        image = self.platform.program / 'USBControl/_internal/GuardDeskService.exe'
        self.expected = {'kind': 'remote-service-v1', 'device_id': did,
                         'binary': subprocess.list2cmdline([str(image), '--device-id', did])}
        self.platform.saved_service = self.expected
        self.service.read.return_value = self.expected
        self.service.state.return_value = SimpleNamespace(state=1)
        self.service.query.return_value = None
        self.handle_open = False
        self.handle = 17

        @contextmanager
        def opened(access, missing):
            self.assertEqual((access, missing), (5, True))
            self.handle_open = True
            try:
                yield self.handle
            finally:
                self.handle_open = False

        self.service.opened.side_effect = opened
        self.command = patch.object(removal.subprocess, 'run').start()
        self.addCleanup(patch.stopall)
        self.command.side_effect = self.sc_success
        self.clock_sleep = patch.object(removal.time, 'sleep').start()

    def sc_success(self, argv, **options):
        self.assertTrue(self.handle_open)
        self.service.read.assert_called_with(self.handle, allow_disabled=True)
        self.service.state.assert_called_with(self.handle)
        self.assertEqual(argv, [system_tool('sc.exe'), 'delete', 'GuardDeskRemote'])
        self.assertEqual(options['cwd'], Path(argv[0]).parent)
        return SimpleNamespace(returncode=0)

    def test_stops_deletes_then_checks_absence_before_process_cleanup(self):
        self.platform.stop_tasks = Mock()
        self.platform.processes = Mock(return_value=[])
        def check_absent():
            self.assertFalse(self.handle_open)
            self.platform.processes.assert_not_called()
            return None
        self.service.query.side_effect = check_absent
        report = {'stopped_processes': []}
        self.platform.quiesce([], report)
        self.service.action.assert_called_once_with(self.expected, 'stop')
        self.command.assert_called_once()
        self.service.query.assert_called_once()
        self.assertEqual(report['service_removed'], 'GuardDeskRemote')

    def test_service_already_absent(self):
        self.handle = None
        self.platform.delete_stopped_service()
        self.command.assert_not_called()

    def test_running_or_changed_service_preserved(self):
        self.service.state.return_value.state = 4
        with self.assertRaisesRegex(removal.CleanupError, 'NOT_STOPPED'):
            self.platform.delete_stopped_service()
        foreign = {**self.expected, 'binary': 'C:/other/GuardDeskService.exe'}
        self.service.read.return_value = foreign
        for saved in (self.expected, foreign):
            with self.subTest(saved=saved):
                self.platform.saved_service = saved
                with self.assertRaisesRegex(removal.CleanupError, 'FOREIGN'):
                    self.platform.delete_stopped_service()
        self.command.assert_not_called()

    def test_permission_failure_prevents_file_cleanup(self):
        self.command.side_effect = None
        self.command.return_value.returncode = 5
        self.platform.stop_tasks = Mock()
        self.platform.processes = Mock()
        report = {'stopped_processes': []}
        with self.assertRaises(OSError) as error:
            self.platform.quiesce([], report)
        self.assertEqual(error.exception.winerror, 5)
        self.assertNotIn('service_removed', report)
        self.platform.processes.assert_not_called()

    def test_marked_for_deletion_waits_for_absence(self):
        self.command.side_effect = None
        self.command.return_value.returncode = 1072
        self.service.query.side_effect = [ctypes.WinError(1072), self.expected, None]
        self.platform.delete_stopped_service()
        self.assertEqual(self.clock_sleep.call_count, 2)
        self.command.assert_called_once()

    def test_delete_pending_timeout_is_incomplete(self):
        self.service.query.side_effect = ctypes.WinError(1072)
        with patch.object(removal.time, 'monotonic', side_effect=[10, 25]):
            with self.assertRaisesRegex(removal.CleanupError, 'DELETE_PENDING'):
                self.platform.delete_stopped_service()
        self.command.assert_called_once()

    def test_replacement_and_query_errors_propagate(self):
        self.service.query.return_value = {**self.expected, 'device_id': 'b' * 24}
        with self.assertRaisesRegex(removal.CleanupError, 'FOREIGN'):
            self.platform.delete_stopped_service()
        self.service.query.side_effect = ctypes.WinError(5)
        with self.assertRaises(OSError) as error:
            self.platform.delete_stopped_service()
        self.assertEqual(error.exception.winerror, 5)
        self.assertEqual(self.command.call_count, 2)

    def test_real_config_parser_recognizes_disabled_owned_service_with_missing_image(self):
        service = object.__new__(Service)
        config = Config(type=0x10, start=4, binary=self.expected['binary'], account='LocalSystem')
        def query_config(handle, data, size, required):
            required._obj.value = ctypes.sizeof(config)
            if data is None:
                return False
            ctypes.memmove(data, ctypes.byref(config), ctypes.sizeof(config))
            return True
        service.api = SimpleNamespace(QueryServiceConfigW=query_config)
        for start in (2, 4):
            config.start = start
            self.assertEqual(service.read(17, allow_disabled=True), self.expected)
        config.account = 'LocalService'
        with self.assertRaises(PermissionError):
            service.read(17, allow_disabled=True)
