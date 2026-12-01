import base64
from email.message import Message
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from guarddesk import domain_enrollment as enrollment
from guarddesk import domain_install
from guarddesk.domain_kerberos import AuthenticationError
from guarddesk.server import APIError
from guarddesk.source_permissions import SYSTEM
from guarddesk.store import Store


class DomainEnrollmentTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.store = Store(Path(root.name) / 'test.sqlite3')
        self.sid = 'S-1-5-21-1-2-3-1000'
        self.policy = enrollment.Policy('guarddesk.example.test', 'OU=Company,DC=example,DC=test', b'bindings')
        headers = Message()
        headers['Host'] = 'guarddesk.example.test:8787'
        headers['Authorization'] = enrollment.SCHEME + ' ' + base64.b64encode(b'ap-request').decode()
        server = SimpleNamespace(server_port=8787, tls=True, store=self.store,
                                 domain_enrollment_slots=threading.BoundedSemaphore(4))
        self.handler = SimpleNamespace(server=server, headers=headers, client_address=('192.0.2.10', 50000))
        self.request = {'token_sha256': 'a' * 64}

    def test_approved_machine_retry_keeps_one_device_and_credential(self):
        context = Mock()
        context.complete = True
        context.step.return_value = b'ap-reply'
        context.peer_sid.return_value = self.sid
        with patch.object(enrollment, 'Kerberos') as kerberos, \
                patch.object(enrollment, 'approved_computer', return_value='TEST-PC') as scope:
            kerberos.return_value.__enter__.return_value = context
            status, first, headers, _ = enrollment.register(self.handler, self.request, self.policy)
            repeat_status, second, _, _ = enrollment.register(self.handler, self.request, self.policy)
            self.assertEqual((status, repeat_status), (200, 200))
            self.assertEqual(first, second)
            self.assertEqual(enrollment.decode_proof(headers['WWW-Authenticate']), b'ap-reply')
            scope.assert_called_with(self.policy, self.sid)
            with self.assertRaises(APIError) as denied:
                enrollment.register(self.handler, {'token_sha256': 'b' * 64}, self.policy)
            self.assertEqual(denied.exception.status, 403)
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM devices').fetchone()[0], 1)

    def test_directory_denial_and_tls_hostname_do_not_enroll(self):
        with patch.object(enrollment, 'Kerberos') as kerberos, \
                patch.object(enrollment, 'approved_computer', side_effect=AuthenticationError('outside approved range')):
            context = kerberos.return_value.__enter__.return_value
            context.complete = True
            context.step.return_value = b'ap-reply'
            context.peer_sid.return_value = self.sid
            with self.assertRaises(APIError) as denied:
                enrollment.register(self.handler, self.request, self.policy)
            self.assertEqual(denied.exception.status, 403)
            self.handler.headers.replace_header('Host', '192.0.2.10:8787')
            with self.assertRaises(APIError) as wrong_host:
                enrollment.register(self.handler, self.request, self.policy)
            self.assertEqual(wrong_host.exception.status, 403)
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM devices').fetchone()[0], 0)

    def test_challenge_uses_one_context_and_waits_to_register(self):
        context = Mock()
        context.complete = False
        context.step.return_value = b'first-server-proof'
        context.peer_sid.return_value = self.sid
        with patch.object(enrollment, 'Kerberos') as kerberos, \
                patch.object(enrollment, 'approved_computer', return_value='TEST-PC'):
            kerberos.return_value.__enter__.return_value = context
            code, body, headers, _ = enrollment.register(self.handler, self.request, self.policy)
            self.assertEqual((code, body), (401, {'state': 'continue'}))
            self.assertEqual(enrollment.decode_proof(headers['WWW-Authenticate']), b'first-server-proof')
            context.peer_sid.assert_not_called()
            with self.store.connect() as db:
                self.assertEqual(db.execute('SELECT count(*) FROM devices').fetchone()[0], 0)
            context.complete = True
            context.step.return_value = b''
            code, result, headers, _ = enrollment.register(self.handler, self.request, self.policy)
            self.assertEqual(code, 200)
            self.assertIn('device_id', result)
            self.assertFalse(headers)
            kerberos.assert_called_once()
            self.assertIsNone(self.handler._domain_exchange)

    def test_fresh_pc_does_not_depend_on_old_agent_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            programdata = Path(temp)
            old_root = programdata / 'GuardDeskPilot'
            def create(path, **_):
                path.mkdir()
            with patch('guarddesk.update_native.folder', return_value=old_root), \
                    patch.object(domain_install, 'directory', side_effect=create):
                token, identity = domain_install.identity_paths(self.sid, create=True)
            self.assertFalse(old_root.exists())
            self.assertEqual(token.parent, programdata / 'GuardDesk Enrollment')
            self.assertTrue(identity.parent.is_dir())

    def test_handoff_rejects_read_access_for_unrelated_users(self):
        security = Mock()
        security.descriptor.return_value = (SYSTEM, [(0, 0, 1, self.sid)])
        domain_install.validate_private('handoff', security, user=self.sid)
        with self.assertRaises(AuthenticationError):
            domain_install.validate_private('computer-secret', security)
        security.descriptor.return_value = (SYSTEM, [(0, 0, 0x20, 'S-1-5-11')])
        domain_install.validate_private('traversable root', security)
