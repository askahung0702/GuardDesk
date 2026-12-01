import socket
import ssl
import unittest
from unittest.mock import Mock, patch

from dev import check_domain_msi_site


class DomainMsiSiteTests(unittest.TestCase):
    def test_tls_preflight_refuses_unexpected_dns(self):
        resolve = Mock(return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.0.2.33', 8787))])
        connect = Mock()
        with self.assertRaisesRegex(ValueError, 'expected site address'):
            check_domain_msi_site.verify_tls('guarddesk.example.test', 8787, 'ca.pem', '192.0.2.20',
                                            resolve=resolve, connect=connect)
        connect.assert_not_called()

    def test_site_with_correct_ad_objects_and_wrong_certificate_still_fails(self):
        directory = {'local_computer_in_approved_scope': True, 'server_computer_in_directory': True,
                     'domain_join_quota': 10}
        with patch.object(check_domain_msi_site, 'verify_directory', return_value=directory):
            with patch.object(check_domain_msi_site, 'verify_tls',
                              side_effect=ssl.SSLCertVerificationError('hostname mismatch')):
                result = check_domain_msi_site.check('GUARDDESK.example.test.', 8787, 'ca.pem',
                                                     '192.0.2.20', 'OU=Company,DC=example,DC=test')
        self.assertEqual(result['host'], 'guarddesk.example.test')
        self.assertFalse(result['https']['verified'])
        self.assertFalse(result['site_preflight_passed'])
