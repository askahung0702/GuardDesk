import hashlib
import ipaddress
import json
from pathlib import Path
import tempfile
import unittest

from cryptography import x509

from guarddesk.server_setup import certificates, server_name
from guarddesk.server_tls_alias import prepare


class ServerTlsAliasTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.tls = self.root / 'tls'
        self.tls.mkdir()
        _, address = server_name('192.0.2.20')
        self.ca = certificates(self.tls, address)
        self.config = self.root / 'server.json'
        self.config.write_text(json.dumps({'db': 'existing.sqlite3', 'host': '0.0.0.0', 'port': 8787,
                                          'cert': 'tls/server.crt', 'key': 'tls/server.key'}), encoding='utf-8')
        self.output = self.root / 'prepared'

    def test_dns_leaf_preserves_existing_ip_and_ca(self):
        preserved = {item.name: item.read_bytes() for item in (*self.tls.iterdir(), self.config)}
        result = prepare(self.config, 'guarddesk.example.test', self.output)
        self.assertFalse(result['activated'])
        self.assertEqual(result['ca_sha256'], hashlib.sha256(self.ca).hexdigest())
        issued = x509.load_pem_x509_certificate((self.output / 'server.crt').read_bytes())
        issued.verify_directly_issued_by(x509.load_pem_x509_certificate(self.ca))
        names = issued.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        self.assertEqual(set(names), {x509.IPAddress(ipaddress.ip_address('192.0.2.20')),
                                      x509.DNSName('guarddesk.example.test')})
        self.assertEqual({item.name: item.read_bytes() for item in (*self.tls.iterdir(), self.config)}, preserved)
        self.assertFalse((self.root / 'existing.sqlite3').exists())
        with self.assertRaises(ValueError):
            prepare(self.config, 'guarddesk.example.test', self.output)

    def test_unrelated_ca_key_cannot_prepare_leaf(self):
        other = self.root / 'other-ca'
        other.mkdir()
        certificates(other, x509.DNSName('other.example.test'))
        (self.tls / 'ca.key').write_bytes((other / 'ca.key').read_bytes())
        with self.assertRaisesRegex(ValueError, '私鑰與公開 CA 不符'):
            prepare(self.config, 'guarddesk.example.test', self.output)
        self.assertFalse(self.output.exists())
