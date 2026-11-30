"""Independent broker diagnostics with synthetic evidence, SCM, and transport."""
import sqlite3
import tempfile
import threading
import unittest
from contextlib import ExitStack, nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from guarddesk import update_defender, update_native
from guarddesk.transport_errors import CenterTransportError


class ServiceObservationTest(unittest.TestCase):
    def test_same_handle_identity_and_state_are_required(self):
        expected = {'device_id': 'a' * 24, 'binary': 'owned'}
        cases = ((None, expected, 4, 123, 'unknown'),
                 (1, {'binary': 'other'}, 4, 123, 'unknown'),
                 (1, expected, 1, 0, 'stopped'), (1, expected, 4, 123, 'running'),
                 (1, expected, 4, 0, 'unknown'), (1, expected, 2, 123, 'unknown'))
        for handle, identity, state, pid, result in cases:
            with self.subTest(handle=handle, identity=identity, state=state, pid=pid):
                service = Mock()
                service.opened.return_value = nullcontext(handle)
                service.read.return_value = identity
                service.state.return_value = SimpleNamespace(state=state, pid=pid)
                with patch.object(update_defender, '_service_api', return_value=service):
                    self.assertEqual(update_defender.service_state(expected), result)
                service.opened.assert_called_once_with(5, missing=True)
                if handle and identity == expected:
                    service.read.assert_called_once_with(handle, allow_disabled=True)
                    service.state.assert_called_once_with(handle)
                else:
                    service.state.assert_not_called()
                service.action.assert_not_called()
        with patch.object(update_defender, '_service_api', side_effect=PermissionError()):
            self.assertEqual(update_defender.service_state(expected), 'unknown')


class IndependentReportTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        db.execute('CREATE TABLE state (key TEXT, value TEXT)')
        self.db = db
        self.agent = SimpleNamespace(config_path=Path(tmp.name)/'config.json',
            config={'device_id':'a' * 24}, db=lambda: nullcontext(db), call=Mock())
        self.diag = update_defender.BrokerDefenderReport(self.agent)
        self.reader = Mock()
        self.reader.snapshot.return_value = {'read_status':'ok', 'quarantined_at':101, 'restored_at':0,
                                            'last_restore_seen_at':102,
                                            'unreported_private_field':'must stay local'}
        self.diag.reader = self.reader
        self.diag.expected_service = {'binary':'owned'}
        self.now = 1000
        stack = self.enterContext(ExitStack())
        stack.enter_context(patch.object(update_defender.time, 'monotonic', side_effect=lambda: self.now))
        stack.enter_context(patch.object(update_defender.time, 'time', side_effect=lambda: self.now + 10))
        self.scm = stack.enter_context(patch.object(update_defender, 'service_state', return_value='stopped'))

    def test_offline_retries_latest_durable_verdict_with_a_new_service_observation(self):
        self.agent.call.side_effect = [ConnectionError('offline'), {'ok':True}]
        self.diag.report_if_due()
        self.diag.report_if_due()
        self.agent.call.assert_called_once()
        self.reader.snapshot.return_value.update(restored_at=103, last_restore_seen_at=103)
        self.scm.return_value = 'running'
        self.now += 30
        self.diag.report_if_due()
        reports = [entry.args for entry in self.agent.call.call_args_list]
        self.assertEqual([r[0] for r in reports], ['/api/agent/updates/defender-diagnostic'] * 2)
        self.assertEqual([(r[1]['observed_at'], r[1]['service_state'], r[1]['restored_at']) for r in reports],
                         [(1010, 'stopped', 0), (1040, 'running', 103)])
        self.assertEqual(reports[1][1]['quarantined_at'], 101)
        self.assertEqual([r[1]['last_restore_seen_at'] for r in reports], [102, 103])
        self.assertEqual(set(reports[1][1]), {'role','version','read_status','quarantined_at',
                                              'restored_at','last_restore_seen_at','service_state','observed_at'})

    def test_legacy_server_backoff_continues_local_evidence_collection(self):
        self.agent.call.side_effect = CenterTransportError('http', http_status=404)
        self.diag.report_if_due()
        self.now += 30
        self.diag.report_if_due()
        self.assertEqual(self.reader.snapshot.call_count, 2)
        self.agent.call.assert_called_once()
        self.now += 270
        self.diag.report_if_due()
        self.assertEqual(self.agent.call.call_count, 2)

    def test_paused_or_untrusted_endpoint_does_not_collect_or_post(self):
        self.db.execute("INSERT INTO state VALUES ('heartbeat_only', '7')")
        self.diag.report_if_due()
        self.reader.snapshot.assert_not_called()
        self.db.execute('DELETE FROM state')
        self.now += 30
        self.diag.reader = None
        with patch.object(self.diag, '_prepare', side_effect=PermissionError()):
            self.diag.report_if_due()
        self.scm.assert_not_called()
        self.agent.call.assert_not_called()

    def test_prepare_verifies_installed_broker_and_config_without_touching_the_missing_main(self):
        root = self.agent.config_path.parent
        program, data = root/'Program', root/'Data'
        config = data/'USBControl'/self.agent.config['device_id']/'config.json'
        broker = program/'Updater/GuardDesk.exe'
        config.parent.mkdir(parents=True)
        config.write_text('{}')
        broker.parent.mkdir(parents=True)
        broker.write_bytes(b'synthetic')
        self.agent.config_path = config
        self.diag.reader = None
        with ExitStack() as stack:
            stack.enter_context(patch.object(update_native, 'folder', side_effect={38:program, 35:data}.__getitem__))
            stack.enter_context(patch.object(update_native.sys, 'executable', str(broker)))
            stack.enter_context(patch.object(update_native.sys, 'frozen', True, create=True))
            acl = stack.enter_context(patch.object(update_native, 'protected_tree'))
            reader = stack.enter_context(patch('guarddesk.defender_diagnostic.DefenderDiagnostic'))
            self.diag._prepare()
            reader.assert_called_once_with(config.parent)
            observed = {call.args[0] for call in acl.call_args_list}
            self.assertEqual(observed, {program, broker.parent, broker, data, config.parent.parent,
                                        config.parent, config})
            self.assertTrue(all(c.kwargs == {'recursive':False} for c in acl.call_args_list))
            self.assertFalse((program/'USBControl').exists())
            self.agent.config_path = root/'user-config.json'
            with self.assertRaises(OSError):
                self.diag._prepare()
            reader.assert_called_once()

    def test_broker_reports_before_missing_main_can_stop_the_poll(self):
        stop = threading.Event()
        order = []
        def post(path, body, **kwargs):
            order.append(path)
            return {'ok': True}
        def missing(*args):
            order.append('missing_main')
            raise FileNotFoundError()
        self.agent.call.side_effect = post
        with ExitStack() as stack:
            stack.enter_context(patch('guarddesk.agent.Agent', return_value=self.agent))
            stack.enter_context(patch('guarddesk.windows_privilege.is_admin', return_value=True))
            stack.enter_context(patch.object(update_native, 'broker_scope', return_value=nullcontext()))
            stack.enter_context(patch('guarddesk.machine_service.enabled', return_value=True))
            stack.enter_context(patch('guarddesk.decommission.saved', return_value=None))
            stack.enter_context(patch.object(update_defender, 'BrokerDefenderReport', return_value=self.diag))
            stack.enter_context(patch.object(update_native, 'NativeAdapter', side_effect=missing))
            stack.enter_context(patch.object(update_native, 'broker_error', side_effect=lambda *a: stop.set()))
            update_native.run(self.agent.config_path, stop)
        self.assertEqual(order, ['/api/agent/updates/defender-diagnostic', 'missing_main'])
