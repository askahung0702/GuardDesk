"""Stage independently approved public trust inputs for endpoint MSI authoring."""
import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'source'))
from guarddesk.mis_support import server_url
from guarddesk.serialization import canonical
from guarddesk.update_packages import key_id, plain


def read_public_file(path, limit):
    path = plain(path)
    if not path.is_file():
        raise ValueError('Expected a regular public input file')
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    if not 0 < len(data) <= limit:
        raise ValueError('Public input file is empty or too large')
    return data


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError('Duplicate field in enrollment trust')
    return fields


def check_center(value):
    server_url(value)
    parsed = urlsplit(value)
    if any(c in value for c in '%?#') or parsed.netloc.endswith(':'):
        raise ValueError('Expected the HTTPS origin of the management server')
    if parsed.netloc.startswith('['):
        if not re.fullmatch(r'\[[^\]]+\](?::[0-9]+)?', parsed.netloc):
            raise ValueError('Invalid IPv6 authority')
        ipaddress.IPv6Address(parsed.hostname)
    else:
        host = parsed.hostname.encode('idna').decode('ascii').removesuffix('.')
        if len(host) > 253 or not all(re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label)
                                     for label in host.split('.')):
            raise ValueError('Invalid management server hostname')


def check_ca(pem):
    # X.509 loaders can accept surrounding text. The MSI must contain only
    # the public certificate, preserving the bytes pinned by the endpoint.
    lines = pem.splitlines()
    if len(lines) < 3 or lines[0] != b'-----BEGIN CERTIFICATE-----' or lines[-1] != b'-----END CERTIFICATE-----':
        raise ValueError('Expected one public CA certificate')
    der = base64.b64decode(b''.join(lines[1:-1]), validate=True)
    cert = x509.load_pem_x509_certificate(pem)
    if cert.public_bytes(Encoding.DER) != der:
        raise ValueError('Unexpected data after the CA certificate')
    try:
        is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound as exc:
        raise ValueError('CA basic constraints are missing') from exc
    if not is_ca:
        raise ValueError('Enrollment certificate is not a CA')


def read_publisher_certificate(path, pin):
    return check_publisher_certificate(read_public_file(path, 65536), pin)


def check_publisher_certificate(der, pin):
    cert = x509.load_der_x509_certificate(der)
    if cert.public_bytes(Encoding.DER) != der or hashlib.sha256(der).hexdigest() != pin:
        raise ValueError('Publisher DER certificate differs from the approved SHA-256')
    try:
        purposes = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise ValueError('Publisher certificate must explicitly allow code signing') from exc
    if ExtendedKeyUsageOID.CODE_SIGNING not in purposes:
        raise ValueError('Publisher certificate does not allow code signing')
    try:
        if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError('Expected a publisher leaf certificate')
    except x509.ExtensionNotFound:
        pass  # End-entity certificates may omit basic constraints.
    return der


def check_enrollment_policy(raw, pem):
    policy = json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique_fields)
    if not isinstance(policy, dict) or set(policy) != {'server', 'update_key', 'ca_sha256'}:
        raise ValueError('Unexpected enrollment trust fields')
    check_center(policy['server'])
    public_key = policy['update_key']
    if not isinstance(public_key, str):
        raise ValueError('Invalid Ed25519 public key')
    key_id(public_key)
    if base64.b64encode(base64.b64decode(public_key)).decode('ascii') != public_key:
        raise ValueError('Expected a canonical Base64 Ed25519 public key')
    digest = hashlib.sha256(pem).hexdigest()
    if not isinstance(policy['ca_sha256'], str) or policy['ca_sha256'].lower() != digest:
        raise ValueError('CA file bytes differ from the independently pinned digest')
    policy['ca_sha256'] = digest
    return policy


def prepare(enrollment_trust, publisher_pin, ca_certificate, output, *, publisher_certificate=None):
    """Use a build-account-controlled output parent. Never replace an existing snapshot."""
    output = plain(output)
    if os.path.lexists(output):
        raise FileExistsError(output)
    pem = read_public_file(ca_certificate, 65536)
    check_ca(pem)
    pin = read_public_file(publisher_pin, 66)
    if not re.fullmatch(rb'[0-9a-fA-F]{64}(?:\r?\n)?', pin):
        raise ValueError('Invalid publisher certificate SHA-256')
    normalized_pin = pin.strip().lower()
    publisher_der = (read_publisher_certificate(publisher_certificate, normalized_pin.decode('ascii'))
                     if publisher_certificate is not None else None)
    policy = check_enrollment_policy(read_public_file(enrollment_trust, 4096), pem)
    with tempfile.TemporaryDirectory(dir=output.parent) as staging:
        snapshot = Path(staging) / 'snapshot'
        snapshot.mkdir()
        (snapshot / 'GuardDesk-CA.pem').write_bytes(pem)
        (snapshot / 'publisher.sha256').write_bytes(normalized_pin + b'\n')
        if publisher_der is not None:
            (snapshot / 'GuardDesk-Publisher.cer').write_bytes(publisher_der)
        (snapshot / 'enrollment-trust.json').write_bytes((canonical(policy) + '\n').encode('utf-8'))
        snapshot.rename(output)
    return output


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('enrollment_trust', type=Path, help='Independently approved enrollment-trust.json')
    parser.add_argument('publisher_pin', type=Path, help='Approved public code-signing certificate SHA-256')
    parser.add_argument('ca_certificate', type=Path, help='GuardDesk-CA.pem from the management server')
    parser.add_argument('output', type=Path, help='New directory in an existing controlled build directory')
    parser.add_argument('--publisher-certificate', type=Path, help='Public code-signing leaf certificate in DER format')
    args = parser.parse_args()
    prepare(args.enrollment_trust, args.publisher_pin, args.ca_certificate, args.output,
            publisher_certificate=args.publisher_certificate)
