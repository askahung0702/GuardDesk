import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from prepare_msi_enrollment import prepare
from guarddesk import installer_trust
from guarddesk.update_packages import public_key


def certificate(is_ca=True, *, purpose=None, encoding=Encoding.PEM):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Offline MSI fixture')])
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
               .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True))
    if purpose is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage([purpose]), critical=False)
    return builder.sign(key, hashes.SHA256()).public_bytes(encoding)


def signing_certificate():
    """A synthetic public DER code-signing leaf, distinct from the enrollment CA."""
    return certificate(False, purpose=ExtendedKeyUsageOID.CODE_SIGNING, encoding=Encoding.DER)


class MsiEnrollmentTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.output = self.root / 'prepared'
        self.trust = self.root / 'enrollment-trust.json'
        self.publisher = self.root / 'publisher.sha256'
        self.ca = self.root / 'GuardDesk-CA.pem'
        self.pem = certificate().replace(b'\n', b'\r\n')
        self.ca.write_bytes(self.pem)
        self.publisher.write_bytes(b'AB' * 32 + b'\r\n')
        self.policy = {'server': 'https://management.example.test:8787',
                       'update_key': public_key(ed25519.Ed25519PrivateKey.generate()),
                       'ca_sha256': hashlib.sha256(self.pem).hexdigest()}
        self.write_policy(self.policy)

    def write_policy(self, policy):
        self.trust.write_text(json.dumps(policy), encoding='utf-8')

    def prepare(self, **options):
        return prepare(self.trust, self.publisher, self.ca, self.output, **options)

    def reject(self):
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertFalse(self.output.exists())

    def test_public_snapshot_matches_runtime_and_ignores_unrelated_files(self):
        (self.root / 'endpoint-connection.json').write_bytes(b'unrelated synthetic deployment file')
        self.prepare()
        self.assertEqual(set(p.name for p in self.output.iterdir()),
                         {'GuardDesk-CA.pem', 'publisher.sha256', 'enrollment-trust.json'})
        pem = (self.output / 'GuardDesk-CA.pem').read_bytes()
        self.assertEqual(pem, self.pem)
        release = self.output / 'standard' / '1.0.0'
        with patch.object(installer_trust, 'release_directory', return_value=release), \
             patch.object(installer_trust, 'protected_browser_image') as check_path:
            self.assertEqual(installer_trust.publisher_pin(), 'ab' * 32)
            installer_trust.require_enrollment_authority(self.policy, pem)
            self.assertEqual([call.args[0].parent for call in check_path.call_args_list], [self.output] * 2)
            with self.assertRaises(PermissionError):
                installer_trust.require_enrollment_authority(self.policy, pem.replace(b'\r\n', b'\n'))

    def test_includes_only_the_independently_pinned_public_signer(self):
        signer = self.root / 'approved.cer'
        der = signing_certificate()
        signer.write_bytes(der)
        self.publisher.write_bytes(hashlib.sha256(der).hexdigest().upper().encode('ascii') + b'\r\n')
        self.prepare(publisher_certificate=signer)
        self.assertEqual((self.output / 'GuardDesk-Publisher.cer').read_bytes(), der)
        self.assertEqual(set(path.name for path in self.output.iterdir()),
                         {'GuardDesk-Publisher.cer', 'GuardDesk-CA.pem', 'publisher.sha256', 'enrollment-trust.json'})

    def test_rejects_wrong_publisher_before_staging(self):
        signer = self.root / 'different.cer'
        signer.write_bytes(signing_certificate())
        with self.assertRaisesRegex(ValueError, 'approved SHA-256'):
            self.prepare(publisher_certificate=signer)
        self.assertFalse(self.output.exists())

    def test_rejects_wrong_certificate_purposes_and_non_certificate_input_even_if_pinned(self):
        signer = self.root / 'invalid.cer'
        der = signing_certificate()
        leaf = x509.load_der_x509_certificate(der)
        pfx = pkcs12.serialize_key_and_certificates(b'public fixture', None, leaf, None, NoEncryption())
        private_der = ec.generate_private_key(ec.SECP256R1()).private_bytes(Encoding.DER, PrivateFormat.PKCS8,
                                                                            NoEncryption())
        cases = {'missing EKU': certificate(False, encoding=Encoding.DER),
                 'TLS leaf': certificate(False, purpose=ExtendedKeyUsageOID.SERVER_AUTH, encoding=Encoding.DER),
                 'CA with signing EKU': certificate(True, purpose=ExtendedKeyUsageOID.CODE_SIGNING, encoding=Encoding.DER),
                 'enrollment CA PEM': self.pem, 'public signer PEM': leaf.public_bytes(Encoding.PEM), 'PFX': pfx,
                 'private key': private_der, 'trailing bytes': der + b'X', 'two certificates': der + der}
        for reason, content in cases.items():
            with self.subTest(reason=reason):
                signer.write_bytes(content)
                self.publisher.write_text(hashlib.sha256(content).hexdigest(), encoding='ascii')
                with self.assertRaises(ValueError):
                    self.prepare(publisher_certificate=signer)
                self.assertFalse(self.output.exists())

    def test_extra_or_duplicate_fields_are_rejected(self):
        self.write_policy({**self.policy, 'deployment_token': 'synthetic'})
        self.reject()
        self.trust.write_text('{"server":"https://ignored.example",' + json.dumps(self.policy)[1:], encoding='utf-8')
        self.reject()

    def test_wrong_or_non_origin_server_is_rejected(self):
        for url in ('http://test.example', 'https://user@test.example', 'https://@test.example',
                    'https://test.example/path', 'https://test.example/?x=y', 'https://test.example?',
                    'https://test.example#', 'https://test.example:99999', 'https://test.example:',
                    'https://test%40example', 'https://[::1]extra', 'https://test.example\\hidden',
                    'https://foo..example'):
            with self.subTest(url=url):
                self.write_policy({**self.policy, 'server': url})
                self.reject()

    def test_valid_ipv6_origin_preserves_exact_runtime_spelling(self):
        self.policy['server'] = 'https://[2001:db8::1]:8787/'
        self.write_policy(self.policy)
        self.prepare()
        self.assertEqual(json.loads((self.output / self.trust.name).read_bytes()), self.policy)

    def test_invalid_update_key_or_mismatched_ca_is_rejected(self):
        for key in (None, 'invalid', base64.b64encode(b'X' * 31).decode(), 'A' * 42 + 'B='):
            with self.subTest(key=key):
                self.write_policy({**self.policy, 'update_key': key})
                self.reject()
        self.write_policy({**self.policy, 'ca_sha256': '00' * 32})
        self.reject()

    def test_mixed_pem_or_leaf_rejected_even_when_pinned(self):
        for pem in (certificate(False), self.pem * 2, self.pem + b'unrelated',
                    self.pem + b'-----BEGIN PRIVATE KEY-----\nsynthetic\n-----END PRIVATE KEY-----\n',
                    b'-----BEGIN CERTIFICATE-----\nQQ==\n-----END CERTIFICATE-----\n'):
            with self.subTest(length=len(pem)):
                self.ca.write_bytes(pem)
                self.write_policy({**self.policy, 'ca_sha256': hashlib.sha256(pem).hexdigest()})
                self.reject()

    def test_oversize_and_invalid_pin_are_rejected(self):
        self.publisher.write_bytes(b'Z' * 64)
        self.reject()
        self.publisher.write_bytes(b'B' * 64)
        self.trust.write_bytes(b' ' * 4097)
        self.reject()
        self.write_policy(self.policy)
        self.ca.write_bytes(b'Z' * 65537)
        self.reject()

    def test_failed_write_and_retry_never_replace_a_snapshot(self):
        with patch('pathlib.Path.write_bytes', side_effect=OSError('disk full')), self.assertRaises(OSError):
            self.prepare()
        self.assertFalse(self.output.exists())
        self.assertEqual(len(list(self.root.iterdir())), 3)
        self.prepare()
        self.publisher.write_bytes(b'BB' * 32)
        with self.assertRaises(FileExistsError):
            self.prepare()
        self.assertEqual((self.output / self.publisher.name).read_bytes(), b'ab' * 32 + b'\n')


if __name__ == '__main__':
    unittest.main()
