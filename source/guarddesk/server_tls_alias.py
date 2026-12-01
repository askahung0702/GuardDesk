"""Prepare a GuardDesk HTTPS leaf for the domain name using the existing GuardDesk CA."""
import datetime
import hashlib
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .endpoint_files import secure_directory
from .server_config import load
from .server_setup import server_name, tls_leaf, write
from .update_packages import plain


def read_pem(path, limit=65536):
    with plain(path).open('rb') as stream:
        data = stream.read(limit + 1)
    if not 0 < len(data) <= limit:
        raise ValueError('GuardDesk TLS 檔案大小不正確')
    return data


def prepare(config, hostname, output):
    name, alias = server_name(hostname)
    if not isinstance(alias, x509.DNSName) or '.' not in name:
        raise ValueError('請填 GuardDesk Server 的完整內網 DNS 名稱')
    settings = load(config)
    existing_path = plain(settings['cert'])
    tls = existing_path.parent
    public_ca = read_pem(tls / 'ca.pem')
    current = x509.load_pem_x509_certificate(read_pem(existing_path))
    ca = x509.load_pem_x509_certificate(public_ca)
    from .server import tls_context
    tls_context(settings['host'], existing_path, settings['key'])
    now = datetime.datetime.now(datetime.timezone.utc)
    try:
        current.verify_directly_issued_by(ca)
        ca.verify_directly_issued_by(ca)
        if (not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                or not ca.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign
                or not ca.not_valid_before_utc <= now < ca.not_valid_after_utc):
            raise ValueError('既有 GuardDesk CA 無有效的簽發權限')
        names = list(current.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    except (InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound) as exc:
        raise ValueError('現用 HTTPS 憑證或 CA 與 GuardDesk 私有 CA 套件不符') from exc
    ca_key = serialization.load_pem_private_key(read_pem(tls / 'ca.key'), password=None)
    if (not isinstance(ca_key, rsa.RSAPrivateKey) or not isinstance(ca.public_key(), rsa.RSAPublicKey)
            or ca_key.public_key().public_numbers() != ca.public_key().public_numbers()):
        raise ValueError('既有 GuardDesk CA 私鑰與公開 CA 不符')
    if alias not in names:
        names.append(alias)
    certificate, key = tls_leaf(ca, ca_key, names, now)
    output = plain(Path(output))
    secure_directory(output)
    cert_path, key_path = output / 'server.crt', output / 'server.key'
    write(key_path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    write(cert_path, certificate.public_bytes(serialization.Encoding.PEM) + public_ca)
    tls_context(settings['host'], cert_path, key_path)
    return {'hostname': name, 'certificate': str(cert_path), 'key': str(key_path),
            'ca_sha256': hashlib.sha256(public_ca).hexdigest(), 'activated': False}
