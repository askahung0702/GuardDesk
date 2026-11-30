"""Real filesystem reinstall boundary, no center, enrollment or installed Agent."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from guarddesk import endpoint_setup as setup
from guarddesk import installer_trust
from guarddesk.source_permissions import SYSTEM, WindowsSecurity
from guarddesk.update_packages import trust_file


# Public, offline TLS fixture. No private key or machine trust-store change.
TEST_CA = b"""-----BEGIN CERTIFICATE-----
MIIBYTCCAQegAwIBAgIBfzAKBggqhkjOPQQDAjAuMSwwKgYDVQQDDCNHdWFyZERl
c2sgb2ZmbGluZSByZWluc3RhbGwgdGVzdCBDQTAeFw0yNjAxMDEwMDAwMDBaFw0z
NjAxMDEwMDAwMDBaMC4xLDAqBgNVBAMMI0d1YXJkRGVzayBvZmZsaW5lIHJlaW5z
dGFsbCB0ZXN0IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEhcH0w2T1cP01
HOqMwJ6xJGCnsn1EDn/FE6tHAwWiTuHEYrHjaNE1RxHniDIuF0MQJ39ZZ4UHnc/u
kI6WzI0kaaMWMBQwEgYDVR0TAQH/BAgwBgEB/wIBADAKBggqhkjOPQQDAgNIADBF
AiEAqm6eLDm3/PKdJvQb8/gVRptBwDa5qVZvOOh8I93GMd0CIFedZewEaFaIeLqP
e/Qo98ksxmod98f/q4wOrUTXKgjj
-----END CERTIFICATE-----
"""
TEST_UPDATE_KEY = 'ZERazBRcnhYxURgnvcDqF8MgcaKoiwr9+V1B+PiixYw='


class StageReached(Exception):
    pass


class ReinstallRootTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / 'client'
        self.package = self.base / 'package'
        self.package.mkdir()
        self.connection = self.package / 'endpoint-connection.json'
        self.ca = self.package / 'GuardDesk-CA.pem'
        self.ca.write_bytes(TEST_CA)
        self.connection.write_text(json.dumps({
            'version': 1, 'server': 'https://reinstall.invalid', 'ca': self.ca.name,
            'ca_sha256': hashlib.sha256(TEST_CA).hexdigest(),
        }), encoding='utf-8')
        (self.package / 'update-trust.json').write_text(json.dumps({
            'format': 1, 'public_key': TEST_UPDATE_KEY,
        }), encoding='utf-8')
        # Model the separately provisioned publisher and enrollment authority.
        # These files belong to the fixture, outside both package and client.
        self.policy = self.base / 'company-policy'
        self.release = self.policy / 'standard' / setup.__version__
        self.release.mkdir(parents=True)
        self.bootstrap = self.release / 'GuardDeskSetup.exe'
        self.bootstrap.write_bytes(b'offline bootstrap fixture')
        self.publisher = 'ac' * 32
        self.publisher_file = self.policy / 'publisher.sha256'
        self.publisher_file.write_text(self.publisher, encoding='ascii')
        self.authority = self.policy / 'enrollment-trust.json'
        self.authority.write_text(json.dumps({
            'server': 'https://reinstall.invalid', 'update_key': TEST_UPDATE_KEY,
            'ca_sha256': hashlib.sha256(TEST_CA).hexdigest(),
        }), encoding='utf-8')

    def attempt(self):
        # Supply only the OS identity of the fixture bootstrap and its parents.
        # Keep the release, signer-pin and authority comparisons in the product.
        policy_paths = {self.bootstrap, self.publisher_file, self.authority, *self.bootstrap.parents}
        descriptor = WindowsSecurity.descriptor
        def fixture_descriptor(api, path):
            return (SYSTEM, []) if path in policy_paths else descriptor(api, path)
        def fixture_signer(path, *, certificate_sha256):
            self.assertEqual(path, self.bootstrap)
            self.assertTrue(certificate_sha256)
            return self.publisher
        with patch.object(installer_trust, 'release_directory', return_value=self.release), \
             patch.object(WindowsSecurity, 'descriptor', fixture_descriptor), \
             patch.object(installer_trust, 'signed_publisher', fixture_signer), \
             patch('guarddesk.windows_privilege.is_admin', return_value=False), \
             patch.object(setup, 'stage_application', side_effect=StageReached), \
             patch.object(setup, 'enroll', side_effect=AssertionError('No enrollment allowed')):
            setup._install(self.connection, self.root)

    def accepted(self):
        with self.assertRaises(StageReached):
            self.attempt()
        state = json.loads((self.root / 'endpoint-install.json').read_text())
        self.assertEqual(state['product'], 'GuardDeskEndpoint')
        self.assertEqual(state['phase'], 'created')

    def rejected(self, reason):
        with self.assertRaisesRegex(ValueError, reason):
            self.attempt()
        self.assertFalse((self.root / 'endpoint-install.json').exists())

    def test_public_connection_inputs_and_changed_ca(self):
        self.assertEqual(setup.read_connection(self.connection), ('https://reinstall.invalid', str(self.ca.resolve())))
        self.assertEqual(trust_file(self.package / 'update-trust.json'), TEST_UPDATE_KEY)
        self.ca.write_bytes(b'altered')
        with self.assertRaisesRegex(ValueError, 'CA'):
            setup.read_connection(self.connection)

    def test_new_directory(self):
        self.accepted()

    def test_wrong_publisher_or_enrollment_authority_preserves_client(self):
        self.publisher_file.write_text('ba' * 32, encoding='ascii')
        with self.assertRaisesRegex(PermissionError, 'installer_trust'):
            self.attempt()
        self.assertFalse(self.root.exists())
        self.publisher_file.write_text(self.publisher, encoding='ascii')
        self.authority.write_text('{}', encoding='utf-8')
        with self.assertRaisesRegex(PermissionError, 'installer_trust'):
            self.attempt()
        self.assertFalse(self.root.exists())

    def test_empty_existing_directory(self):
        self.root.mkdir()
        self.accepted()

    def test_empty_preserved_documents_after_removal(self):
        (self.root / 'PilotDocuments').mkdir(parents=True)
        self.accepted()

    def test_nonempty_documents_preserved(self):
        docs = self.root / 'PilotDocuments'
        docs.mkdir(parents=True)
        (docs / 'keep.txt').write_bytes(b'user-owned')
        self.rejected('PilotDocuments 尚有文件')
        self.assertEqual((docs / 'keep.txt').read_bytes(), b'user-owned')

    def test_documents_file_preserved(self):
        self.root.mkdir()
        (self.root / 'PilotDocuments').write_bytes(b'not-a-directory')
        self.rejected('文件目錄類型不符')
        self.assertEqual((self.root / 'PilotDocuments').read_bytes(), b'not-a-directory')

    def test_unknown_contents_preserved(self):
        self.root.mkdir()
        (self.root / 'unknown').write_bytes(b'keep')
        self.rejected('目錄已有其他資料')
        self.assertEqual((self.root / 'unknown').read_bytes(), b'keep')

    def test_old_identity_without_marker_not_reenrolled(self):
        config = self.root / 'runtime' / 'agent' / 'config.json'
        config.parent.mkdir(parents=True)
        config.write_bytes(b'old-identity')
        self.rejected('目錄已有其他資料')
        self.assertEqual(config.read_bytes(), b'old-identity')

    def test_existing_marker_not_overwritten(self):
        self.root.mkdir()
        marker = self.root / 'endpoint-install.json'
        marker.write_text(json.dumps({'product': 'GuardDeskEndpoint', 'phase': 'created',
                                     'config': str(self.root / 'runtime/agent/config.json')}))
        before = marker.read_bytes()
        self.accepted()
        self.assertEqual(marker.read_bytes(), before)

    def test_new_file_before_empty_root_recreation_preserved(self):
        self.root.mkdir()
        secure = setup.secure_directory
        def concurrent_file(path, **kwargs):
            (path / 'appeared.txt').write_bytes(b'keep-race')
            return secure(path, **kwargs)
        with patch.object(setup, 'secure_directory', side_effect=concurrent_file):
            self.rejected('資料夾已有資料')
        self.assertEqual((self.root / 'appeared.txt').read_bytes(), b'keep-race')

    @unittest.skipUnless(os.name == 'nt', 'Windows junction boundary')
    def test_documents_junction_not_followed(self):
        self.root.mkdir()
        target = self.base / 'outside'
        target.mkdir()
        junction = self.root / 'PilotDocuments'
        made = subprocess.run(['cmd.exe', '/d', '/c', 'mklink', '/J', str(junction), str(target)],
                              capture_output=True)
        self.assertEqual(made.returncode, 0, made.stderr)
        try:
            self.rejected('junction／符號連結')
            self.assertTrue(target.is_dir())
            self.assertTrue(junction.exists())
        finally:
            junction.rmdir()  # Remove only the owned junction, never its target.


if __name__ == '__main__':
    unittest.main()
