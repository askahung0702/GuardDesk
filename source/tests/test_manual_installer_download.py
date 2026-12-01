"""Exercise the management download route using local bytes, without a listener."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zipfile

from guarddesk import endpoint_msi_release as manual
from guarddesk.server import Handler
from guarddesk.store import Store, digest


class ManualInstallerDownloadTest(unittest.TestCase):
    version = '9.1.2'
    payload = b'inert manual download fixture'

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        self.package = base / manual.PACKAGE_NAME
        self.package.write_bytes(self.payload)
        root = base / 'synthetic-center'
        root.mkdir()
        self.store = Store(root / 'synthetic.db')
        ca = b'synthetic CA file'
        public_key = base64.b64encode(bytes(range(32))).decode('ascii')
        key_folder = root / 'update-signing'
        key_folder.mkdir()
        (key_folder / 'public.json').write_text(json.dumps({'format':1, 'public_key':public_key}))
        ca_hash = hashlib.sha256(ca).hexdigest()
        with zipfile.ZipFile(root / 'Endpoint-Connection.zip', 'w') as bundle:
            bundle.writestr('GuardDesk-CA.pem', ca)
            bundle.writestr('endpoint-connection.json', json.dumps({
                'version':1, 'server':'https://office.test', 'ca':'GuardDesk-CA.pem', 'ca_sha256':ca_hash}))
        self.record = dict(version=self.version, bytes=len(self.payload), sha256=hashlib.sha256(self.payload).hexdigest(),
                           server='https://OFFICE.test:443/', ca_sha256=ca_hash, update_key=public_key)
        self.enterContext(patch.object(manual, 'APPROVED_RELEASES', (self.record,)))
        self.enterContext(patch('guarddesk.endpoint_package.application_directory', return_value=base / 'GuardDesk'))
        self.enterContext(patch('guarddesk.server.__version__', self.version))
        self.enterContext(patch('guarddesk.deployment.prepare_connection', side_effect=AssertionError('unexpected rotation')))
        self.enterContext(patch('guarddesk.endpoint_package.build', side_effect=AssertionError('unexpected ZIP build')))
        with self.store.connect() as db:
            for role in ('admin', 'audit'):
                db.execute('INSERT INTO users VALUES (?,?,?)', (role, 'unused', role))
                db.execute('INSERT INTO sessions VALUES (?,?,?,9999999999)', (digest(role), role, 'fixture-csrf'))
        self.server = SimpleNamespace(store=self.store, tls=False, surface='console', endpoint_source=None,
                                      server_address=('127.0.0.1', 0), manual_installer_slot=threading.BoundedSemaphore(1))

    def request(self, *, body=b'{}', cookie='admin', csrf='fixture-csrf', path='/api/endpoint-package', method='POST'):
        handler = Handler.__new__(Handler)
        handler.path, handler.server = path, self.server
        handler.client_address = ('192.0.2.10', 1212)
        handler.headers = {'Host':'localhost', 'Cookie':'gd_session=' + cookie, 'Content-Type':'application/json',
                           'X-CSRF-Token':csrf, 'Content-Length':str(len(body))}
        handler.connection, handler.rfile, handler.wfile = Mock(), io.BytesIO(body), io.BytesIO()
        headers = {}
        handler.send_response, handler.send_header, handler.end_headers = Mock(), headers.__setitem__, Mock()
        handler.handle_request(method)
        status, = handler.send_response.call_args.args
        handler.send_response.assert_called_once_with(status)
        return status, headers, handler.wfile.getvalue()

    def test_download_is_the_exact_reviewed_stream_with_an_msi_filename(self):
        for _ in range(2):
            status, headers, data = self.request()
            self.assertEqual((status, headers['Content-Type'], data), (200, 'application/x-msi', self.payload))
            self.assertEqual(headers['Content-Disposition'], 'attachment; filename="GuardDesk-Agent-9.1.2-x64.msi"')
            self.assertEqual(headers['Content-Length'], str(len(data)))
            self.assertEqual(headers['Cache-Control'], 'no-store')
        with self.store.connect() as db:
            events = db.execute("SELECT details FROM events WHERE kind='admin.endpoint_package'").fetchall()
            self.assertEqual([json.loads(event[0])['sha256'] for event in events], [self.record['sha256']] * 2)
            self.assertEqual(db.execute('SELECT count(*) FROM deployment_codes').fetchone()[0], 0)

    def test_missing_release_or_file_and_same_size_corruption_never_return_an_attachment(self):
        with patch.object(manual, 'APPROVED_RELEASES', ()):
            status, headers, body = self.request()
            self.assertEqual(status, 409)
            self.assertNotIn('Content-Disposition', headers)
            self.assertIn('尚無', json.loads(body)['error'])
        self.package.write_bytes(b'X' * len(self.payload))
        self.assertEqual(self.request()[0], 409)
        self.package.unlink()
        self.assertEqual(self.request()[0], 409)

    def test_all_site_pins_and_target_version_must_match(self):
        for field, other in [('server', 'https://office.test:8443'), ('ca_sha256', '0' * 64),
                             ('update_key', 'unrelated'), ('version', '9.1.3')]:
            with self.subTest(field=field), patch.object(manual, 'APPROVED_RELEASES', ({**self.record, field:other},)):
                self.assertEqual(self.request()[0], 409)
        connection = self.store.path.parent / 'Endpoint-Connection.zip'
        with zipfile.ZipFile(connection) as bundle:
            manifest = bundle.read('endpoint-connection.json')
        with zipfile.ZipFile(connection, 'w') as bundle:
            bundle.writestr('endpoint-connection.json', manifest)
            bundle.writestr('GuardDesk-CA.pem', b'rotated CA')
        self.assertEqual(self.request()[0], 409)

    def test_only_authenticated_admin_with_csrf_on_console_can_download(self):
        self.assertEqual(self.request(cookie='')[0], 401)
        self.assertEqual(self.request(csrf='')[0], 403)
        self.assertEqual(self.request(cookie='audit')[0], 403)
        self.assertEqual(self.request(body=b'{"path":"other.msi"}')[0], 400)
        self.server.surface = 'agent'
        self.assertEqual(self.request()[0], 403)

    def test_authorized_download_activates_exactly_one_grant(self):
        from guarddesk.download_enrollment import ROUTE

        grant = 'Z' * 43
        record = {**self.record, 'grant_sha256': digest(grant)}
        self.package.rename(self.package.with_name(manual.package_name(record)))
        self.enterContext(patch.object(manual, 'APPROVED_RELEASES', (record,)))
        security = self.enterContext(patch.object(manual, 'check_grant_file', side_effect=manual.ManualInstallerError('需要保護檔案')))
        self.server.tls = True
        self.server.surface = 'all'
        request = json.dumps({'grant': grant, 'token_sha256': digest('machine-one'), 'name': 'NEW-PC'}).encode()
        self.assertEqual(self.request(body=request, path=ROUTE)[0], 401)
        self.assertEqual(self.request(cookie='audit')[0], 403)
        self.assertEqual(self.request(body=request, path=ROUTE)[0], 401)
        self.assertEqual(self.request()[0], 409)
        self.assertEqual(self.request(body=request, path=ROUTE)[0], 401)
        security.side_effect = None
        self.assertEqual(self.request()[2], self.payload)
        self.assertEqual(self.request()[0], 409)
        code, headers, body = self.request(body=request, path=ROUTE)
        self.assertEqual((code, headers['Cache-Control']), (200, 'no-store'))
        device = json.loads(body)['device_id']
        self.assertEqual(json.loads(self.request(body=request, path=ROUTE)[2])['device_id'], device)
        second = request.replace(digest('machine-one').encode(), digest('machine-two').encode())
        self.assertEqual(self.request(body=second, path=ROUTE)[0], 401)
        with self.store.connect() as db:
            row, = db.execute('SELECT id,last_seen FROM devices').fetchall()
            self.assertEqual((row['id'], row['last_seen']), (device, 0))
            db.execute('UPDATE devices SET revoked=1 WHERE id=?', (device,))
        self.assertEqual(self.request(body=request, path=ROUTE)[0], 401)

    def test_expired_unused_grant_cannot_be_downloaded_or_redeemed_again(self):
        from guarddesk.download_enrollment import issue, register

        body = {'grant': 'Q' * 43, 'token_sha256': digest('some-local-token'), 'name': 'NEW-PC'}
        with self.store.connect() as db:
            grant = digest(body['grant'])
            self.assertTrue(issue(db, grant, self.version, now=0))
            self.assertFalse(issue(db, grant, self.version, now=4000))
            self.assertIsNone(register(db, body, self.version, '192.0.2.10', now=4000))
            self.assertEqual(db.execute('SELECT count(*) FROM devices').fetchone()[0], 0)

    def test_same_shared_msi_downloads_again_and_can_be_revoked(self):
        from guarddesk.download_enrollment import ROUTE, register

        grant = 'S' * 43
        record = {**self.record, 'grant_sha256': digest(grant), 'shared_enrollment': True}
        self.package.rename(self.package.with_name(manual.package_name(record)))
        self.enterContext(patch.object(manual, 'APPROVED_RELEASES', (record,)))
        self.enterContext(patch.object(manual, 'check_grant_file'))
        self.server.tls, self.server.surface = True, 'all'
        first = {'grant': grant, 'token_sha256': digest('shared-device-1'), 'name': 'NEW-PC-1'}
        second = {**first, 'token_sha256': digest('shared-device-2'), 'name': 'NEW-PC-2'}
        third = {**first, 'token_sha256': digest('shared-device-3'), 'name': 'NEW-PC-3'}
        self.assertEqual(self.request(body=json.dumps(first).encode(), path=ROUTE)[0], 401)
        self.assertEqual(self.request(cookie='audit')[0], 403)
        self.assertEqual(self.request(), self.request())
        self.assertEqual(self.request()[0], 200)
        status, _, payload = self.request(body=json.dumps(first).encode(), path=ROUTE)
        self.assertEqual(status, 200)
        first_id = json.loads(payload)['device_id']
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            self.assertEqual(register(db, first, '9.2.0', '192.0.2.10', now=5_000_000_000)['device_id'], first_id)
            second_id = register(db, second, '9.2.0', '192.0.2.11', now=5_000_000_000)['device_id']
            self.assertNotEqual(first_id, second_id)
        revoke = {'path': '/api/deployment/revoke-msi', 'body': b'{"confirm":"revoke-msi"}'}
        self.assertEqual(self.request(cookie='audit', **revoke)[0], 403)
        self.assertEqual(self.request(csrf='', **revoke)[0], 403)
        status, _, payload = self.request(**revoke)
        self.assertEqual((status, json.loads(payload)['msi']), (200, {'issued': 1, 'active': 0}))
        self.assertEqual(self.request()[0], 409)
        self.assertEqual(self.request(body=json.dumps(third).encode(), path=ROUTE)[0], 401)
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM devices WHERE revoked=0').fetchone()[0], 2)
            self.assertEqual(db.execute('SELECT count(*) FROM msi_shared_enrollments').fetchone()[0], 1)

    def shared_msi_with_inherited_users_access(self, rights):
        from guarddesk.endpoint_files import secure_directory

        record = {**self.record, 'grant_sha256': digest('G' * 43), 'shared_enrollment': True}
        directory = secure_directory(self.package.parent / 'grant-media')
        target = directory / manual.package_name(record)
        self.enterContext(patch.object(manual, 'APPROVED_RELEASES', (record,)))
        self.enterContext(patch('guarddesk.endpoint_package.application_directory', return_value=directory / 'GuardDesk'))
        self.server.tls, self.server.surface = True, 'all'
        subprocess.run(['icacls.exe', str(target.parent), '/grant', '*S-1-5-32-545:(OI)(CI)(' + rights + ')'],
                       check=True, capture_output=True, timeout=15)
        target.write_bytes(self.payload)
        return target

    @unittest.skipUnless(os.name == 'nt', 'NTFS ACL test')
    def test_valid_admin_download_protects_inherited_read_access_after_hash_verification(self):
        from guarddesk.source_permissions import WindowsSecurity

        target = self.shared_msi_with_inherited_users_access('RX')
        security = WindowsSecurity()
        parent_before = security.descriptor(target.parent)
        before = security.descriptor(target)
        with self.assertRaises(manual.GrantReadAccess):
            manual.check_grant_file(target)
        self.assertEqual(self.request(cookie='audit')[0], 403)
        self.assertEqual(self.request(csrf='')[0], 403)
        self.assertEqual(security.descriptor(target), before)
        target.write_bytes(b'!' * len(self.payload))
        self.assertEqual(self.request()[0], 409)
        self.assertEqual(security.descriptor(target), before)
        with self.store.connect() as db:
            self.assertFalse(db.execute('SELECT 1 FROM msi_shared_enrollments').fetchone())
        target.write_bytes(self.payload)
        status, headers, data = self.request()
        self.assertEqual((status, headers['Content-Type'], data), (200, 'application/x-msi', self.payload))
        manual.check_grant_file(target)
        self.assertEqual(security.descriptor(target)[0], before[0])
        self.assertEqual(security.descriptor(target.parent), parent_before)
        self.assertEqual(target.read_bytes(), self.payload)
        self.assertEqual(self.request()[2], self.payload)

    @unittest.skipUnless(os.name == 'nt', 'NTFS ACL test')
    def test_untrusted_msi_writers_are_rejected_without_changing_permissions(self):
        from guarddesk.source_permissions import WindowsSecurity

        target = self.shared_msi_with_inherited_users_access('M')
        security = WindowsSecurity()
        before = security.descriptor(target)
        self.assertEqual(self.request()[0], 409)
        self.assertEqual(security.descriptor(target), before)
        with self.store.connect() as db:
            self.assertFalse(db.execute('SELECT 1 FROM msi_shared_enrollments').fetchone())

    def test_site_mode_in_state_and_independent_download_capacity(self):
        path = '/api/state?stats=0&compact=1'
        for source, mode in [(None, 'msi'), ({'version':'preview'}, 'remote_trial_zip')]:
            self.server.endpoint_source = source
            status, _, body = self.request(path=path, method='GET')
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['endpoint_package_format'], mode)
        self.server.endpoint_source = None
        with self.server.manual_installer_slot:
            self.assertEqual(self.request()[0], 429)
        self.assertEqual(self.request()[0], 200)

    def test_served_snapshot_survives_release_file_replacement(self):
        with manual.verified_installer(self.package.parent, self.store.path.parent, self.version) as (_, stream):
            self.package.write_bytes(b'different content')
            self.assertEqual(stream.read(), self.payload)
