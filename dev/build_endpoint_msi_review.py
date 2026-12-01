"""Retain a signed, non-installable MSI for inspecting its embedded public certificate.

This uses the same inert WiX component and synthetic center as the offline tests.
The signing input is rebuilt here and inspected before and after signing.
"""
import argparse
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dev.tests.test_endpoint_msi_authoring import EndpointMsiAuthoringTests
from internal_signing import InternalSigner
from prepare_msi_enrollment import prepare
from worktree import digest


def build(certificate, publisher, output):
    certificate = Path(certificate).resolve(strict=True)
    output = Path(output).resolve()
    if output.exists():
        raise FileExistsError(output)
    signer = InternalSigner(certificate, publisher)
    signer.check_account()
    case = EndpointMsiAuthoringTests('test_compiled_database_has_package_contract_and_cannot_install')
    try:
        case.setUp()
        pin = case.folder / 'approved-publisher.sha256'
        pin.write_text(signer.publisher, encoding='ascii')
        case.public_dir = prepare(case.folder / 'policy.json', pin, case.folder / 'ca.pem',
                                  case.folder / 'company-public', publisher_certificate=certificate)
        result = case.build()
        if result.returncode:
            raise ValueError('WiX build failed: ' + (result.stdout + result.stderr).decode(errors='replace'))
        case.verify_built(case.msi)
        with tempfile.TemporaryDirectory(dir=output.parent) as staging:
            package_dir = Path(staging) / 'verified'
            package_dir.mkdir()
            package = package_dir / 'GuardDesk-Agent-Review-Only-x64.msi'
            hashes = signer.sign_copy(case.msi, package, digest(case.msi))
            signer.verify_embedded_identity(package)
            signer.verify(package)
            case.verify_built(package)
            if digest(package) != hashes['signed_sha256']:
                raise ValueError('MSI bytes changed during final verification')
            receipt = {'artifact': package.name, 'purpose': 'offline_certificate_review',
                       'installable': False, 'contains_agent': False, 'enrollment': 'synthetic',
                       'bytes': package.stat().st_size, **hashes, 'publisher_der_sha256': signer.publisher,
                       'embedded_publisher_matches': True, 'timestamped': False}
            (package_dir / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
            package_dir.rename(output)
        return output / package.name
    finally:
        case.doCleanups()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--certificate', type=Path, required=True, help='public DER signer certificate')
    parser.add_argument('--publisher-sha256', required=True, help='independently approved DER SHA-256')
    parser.add_argument('--output', type=Path, required=True, help='new directory for the review artifact')
    args = parser.parse_args()
    print(build(args.certificate, args.publisher_sha256, args.output))
