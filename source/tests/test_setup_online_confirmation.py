"""Offline endpoint-setup checks. No center, installed service, UAC or IPC."""
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from guarddesk import __main__ as cli, __version__, endpoint_setup
from guarddesk.agent import Agent


class Clock:
    def __init__(self):
        self.now = 0

    def monotonic(self):
        return self.now

    def sleep(self, duration):
        if duration <= 0:
            raise AssertionError('Expected a positive wait before retrying')
        self.now += duration
        if self.now > 60:
            raise AssertionError('Confirmation did not terminate within a minute')


class SetupOnlineConfirmationTest(unittest.TestCase):
    device_id = 'a' * 24

    def test_confirmation_uses_matching_machine_and_waits_for_positive_ack(self):
        result = {'status': 'installed', 'scope': 'machine', 'device_id': self.device_id, 'version': __version__}
        clock = Clock()
        with patch.object(endpoint_setup, 'time', clock), patch(
            'guarddesk.machine_agent_session.center_heartbeat', side_effect=[False, True]
        ) as probe:
            confirmed = endpoint_setup.confirm_center_online(result)
        self.assertEqual(confirmed, {**result, 'center_connection': 'confirmed'})
        self.assertEqual(probe.call_count, 2)
        self.assertGreater(clock.now, 0)
        for call in probe.call_args_list:
            self.assertEqual(call.args, (self.device_id, __version__))
            self.assertGreater(call.kwargs['timeout'], 0)
            self.assertLessEqual(call.kwargs['timeout'], 1)
        self.assertNotIn('center_connection', result)

    def test_non_machine_or_unfinished_install_never_claims_center_confirmation(self):
        with patch('guarddesk.machine_agent_session.center_heartbeat') as probe:
            for result in ({'status': 'installed', 'scope': 'user'}, {'status': 'incomplete', 'scope': 'machine'}):
                with self.subTest(result=result):
                    self.assertEqual(endpoint_setup.confirm_center_online(result),
                                     {**result, 'center_connection': 'unconfirmed'})
        probe.assert_not_called()

    def test_timeout_then_ack_reuses_existing_identity_and_pending_event(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            ca = root / 'fixture.pem'
            ca.write_bytes(b'synthetic unauthenticated fixture for local file integrity')
            authority = {'server': 'https://example.invalid', 'ca': ca.name, 'ca_sha256': endpoint_setup.sha(ca)}
            connection = root / 'endpoint-connection.json'
            connection.write_text(json.dumps({**authority, 'version': 1}), encoding='utf-8')
            machine = {**authority, 'device_id': self.device_id, 'version': __version__}
            config = root / 'runtime/agent/config.json'
            config.parent.mkdir(parents=True)
            config.write_text(json.dumps({**machine, 'token': 'fixture-only', 'watch': str(root/'documents')}), encoding='utf-8')
            marker = root / 'endpoint-install.json'
            marker.write_text(json.dumps({'product': 'GuardDeskEndpoint', 'config': str(config),
                                         'last_result': 'completed'}), encoding='utf-8')
            agent = Agent(config)
            agent.queue('fixture.pending', {'sample': True}, event_id='fixture-event')
            def queued():
                with agent.db() as db:
                    return db.execute('SELECT event_id,payload FROM outbox').fetchall()
            original_config, original_marker, original_events = config.read_bytes(), marker.read_bytes(), queued()
            self.assertEqual(len(original_events), 1)

            clock = Clock()
            with (
                patch.object(sys, 'argv', ['GuardDesk', 'endpoint-setup', '--connection', str(connection)]),
                patch.object(cli.signal, 'signal'), patch.object(cli.logging, 'basicConfig'),
                patch.object(endpoint_setup, 'client_root', return_value=root),
                patch.object(endpoint_setup, 'time', clock),
                patch.object(endpoint_setup, '_install', side_effect=AssertionError('Unexpected installation')),
                patch.object(endpoint_setup, 'enroll', side_effect=AssertionError('Unexpected enrollment')),
                patch('guarddesk.machine_agent_session.discover', return_value=machine),
                patch('guarddesk.machine_agent_session.center_heartbeat', return_value=False) as probe,
            ):
                output = io.StringIO()
                with redirect_stdout(output), self.assertRaises(SystemExit) as exit_status:
                    cli.main()
                self.assertEqual(exit_status.exception.code, 3)
                self.assertIn('本機已安裝', output.getvalue())
                self.assertIn('尚未取得中心心跳確認', output.getvalue())
                self.assertIn('"center_connection": "unconfirmed"', output.getvalue())
                self.assertGreaterEqual(clock.now, 30)
                self.assertGreater(probe.call_count, 1)
                self.assertEqual((config.read_bytes(), marker.read_bytes(), queued()),
                                 (original_config, original_marker, original_events))

                probe.reset_mock()
                probe.return_value = True
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertIsNone(cli.main())
                self.assertEqual(probe.call_count, 1)
                self.assertIn('管理中心已確認收到', output.getvalue())
                self.assertIn('"center_connection": "confirmed"', output.getvalue())
                self.assertEqual((config.read_bytes(), marker.read_bytes(), queued()),
                                 (original_config, original_marker, original_events))
