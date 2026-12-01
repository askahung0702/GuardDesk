"""Read-only certificate diagnostics, including a real unsigned Windows Installer database."""
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest

DEV = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(DEV), str(DEV.parent / 'source')]
from msi_trust_diagnostics import diagnose, findings


class MsiTrustDiagnosticsTest(unittest.TestCase):
    def setUp(self):
        self.pin = 'ab' * 32
        trusted = {'status': 'trusted', 'errors': 0}
        self.report = {'authenticode_error': 0, 'signer_sha256': self.pin,
                       'current_user': trusted, 'local_machine': trusted,
                       'timestamp': 'verified', 'timestamp_machine_chain': trusted}

    def test_machine_and_time_must_both_be_verified(self):
        self.report['local_machine_trusted_publisher'] = 'absent'
        self.assertEqual(findings(self.report, self.pin), [])
        self.report.update(local_machine={'status': 'untrusted', 'errors': 0x20}, timestamp='missing')
        self.assertEqual(findings(self.report, self.pin), ['current_user_trust_only', 'timestamp_missing'])
        self.report['local_machine'] = {'status': 'untrusted', 'errors': 0x40}
        self.assertIn('machine_signer_chain_failed', findings(self.report, self.pin))
        self.report['local_machine'] = {'status': 'untrusted', 'errors': 0x24}
        self.assertNotIn('current_user_trust_only', findings(self.report, self.pin))

    def test_wrong_pin_bad_digest_and_timestamp_chain_fail_separately(self):
        self.report.update(authenticode_error=0x80096010, timestamp_machine_chain={'status': 'untrusted'},
                           signer_sha256='bc' * 32)
        self.assertEqual(findings(self.report, self.pin),
                         ['invalid_file_digest', 'wrong_publisher', 'machine_timestamp_chain_failed'])
        self.report['timestamp'] = 'present_unverified'
        self.assertIn('timestamp_present_unverified', findings(self.report, self.pin))

    @unittest.skipUnless(os.name == 'nt', 'Requires the volatile Windows certificate store')
    def test_conditional_public_certificate_import_in_memory_only(self):
        import ctypes as c
        from ctypes import wintypes as w
        from msi_trust_diagnostics import bind, Certificate, publisher_membership
        from prepare_msi_enrollment import read_publisher_certificate
        from test_msi_enrollment import signing_certificate

        crypt = c.WinDLL('crypt32', use_last_error=True)
        cert_ptr = c.POINTER(Certificate)
        open_memory = bind(crypt, 'CertOpenStore', w.HANDLE, w.LPVOID, w.DWORD, w.HANDLE, w.DWORD, w.LPVOID)
        close = bind(crypt, 'CertCloseStore', w.BOOL, w.HANDLE, w.DWORD)
        add = bind(crypt, 'CertAddEncodedCertificateToStore', w.BOOL, w.HANDLE, w.DWORD, c.c_char_p,
                   w.DWORD, w.DWORD, w.LPVOID)
        enumerate_cert = bind(crypt, 'CertEnumCertificatesInStore', cert_ptr, w.HANDLE, cert_ptr)
        # CERT_STORE_PROV_MEMORY; no system-store name or writable persistent handle exists here.
        scratch = open_memory(2, 0, None, 0x2000, None)
        self.assertTrue(scratch)
        self.addCleanup(lambda: self.assertTrue(close(scratch, 2)))

        def contents():
            result = []
            entry = enumerate_cert(scratch, None)
            while entry:
                result.append(c.string_at(entry.contents.der, entry.contents.length))
                entry = enumerate_cert(scratch, entry)
            return result

        def import_approved(path, approved_pin):
            der = read_publisher_certificate(path, approved_pin)
            state = publisher_membership(crypt, scratch, der)
            if state == 'same_subject_conflict':
                raise ValueError('Conflicting certificate for the same subject')
            self.assertIn(state, ('already_present', 'absent'))
            if state == 'absent':
                self.assertTrue(add(scratch, 1, der, len(der), 1, None))  # X509_ASN_ENCODING, ADD_NEW

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'publisher.cer'
            original = signing_certificate()
            approved_pin = hashlib.sha256(original).hexdigest()
            path.write_bytes(original)
            self.assertEqual(contents(), [])
            self.assertEqual(publisher_membership(crypt, scratch, original), 'absent')
            import_approved(path, approved_pin)
            self.assertEqual(publisher_membership(crypt, scratch, original), 'already_present')
            import_approved(path, approved_pin)
            self.assertEqual(contents(), [original])
            replacement = signing_certificate()
            path.write_bytes(replacement)
            with self.assertRaises(ValueError):
                import_approved(path, approved_pin)
            with self.assertRaisesRegex(ValueError, 'same subject'):
                import_approved(path, hashlib.sha256(replacement).hexdigest())
            self.assertEqual(contents(), [original])
            self.assertTrue(add(scratch, 1, replacement, len(replacement), 1, None))
            self.assertEqual(publisher_membership(crypt, scratch, original), 'same_subject_conflict')

    @unittest.skipUnless(os.name == 'nt', 'Requires Windows Installer')
    def test_real_unsigned_msi_and_rejected_paths(self):
        from test_endpoint_msi_contract import make_database
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            cab = root / 'fixture.cab'
            cab.write_bytes(b'no installation is performed')
            path = root / 'unsigned.msi'
            make_database(path, cab)
            before = hashlib.sha256(path.read_bytes()).digest()
            report = diagnose(path, self.pin)
            self.assertIn('unsigned', report['findings'])
            self.assertIsNone(report['signer_sha256'])
            self.assertIsNone(report['local_machine'])
            self.assertEqual(report['local_machine_trusted_publisher'], 'not_checked')
            self.assertEqual(hashlib.sha256(path.read_bytes()).digest(), before)
            with self.assertRaises(ValueError):
                diagnose(path, '')
            with self.assertRaises(ValueError):
                diagnose(r'\\\\invalid.example\share\file.msi', self.pin)
