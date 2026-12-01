"""Authenticode for newly built GuardDesk internal candidates. No trust-store writes."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

from worktree import digest

ROOT = Path(__file__).resolve().parents[1]
SIGNTOOL = Path(os.environ['ProgramFiles(x86)']) / 'Windows Kits/10/bin/10.0.26100.0/x64/signtool.exe'
TIMESTAMP_AUTHORITY = 'http://timestamp.digicert.com'
POWERSHELL = Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe'


def windows_powershell(command, **settings):
    # A parent pwsh 7 process can export an incompatible PSModulePath into Windows PowerShell 5.1.
    env = {key: value for key, value in os.environ.items() if key.upper() != 'PSMODULEPATH'}
    env.update(settings)
    result = subprocess.run([str(POWERSHELL), '-NoProfile', '-NonInteractive', '-Command', command],
                            env=env, capture_output=True, timeout=60)
    if result.returncode:
        detail = (result.stderr or result.stdout).decode(errors='replace').strip()
        raise ValueError('Windows signing check failed: ' + detail[:1200])
    return result.stdout


def require_verified_timestamp(path):
    result = subprocess.run([str(SIGNTOOL), 'verify', '/pa', '/all', '/tw', str(path)],
                            capture_output=True, timeout=90)
    if result.returncode:
        raise ValueError(f'{Path(path).name} signature or timestamp check failed (SignTool {result.returncode})')


class InternalSigner:
    def __init__(self, certificate, publisher, *, timestamp=False):
        self.certificate = Path(certificate).read_bytes()
        self.publisher = hashlib.sha256(self.certificate).hexdigest()
        if not re.fullmatch('[0-9a-fA-F]{64}', publisher) or self.publisher != publisher.lower():
            raise ValueError('Public certificate differs from the approved DER SHA-256')
        # SignTool selects the certificate by its SHA-1 store identifier. File digests use SHA-256.
        self.thumbprint = hashlib.sha1(self.certificate).hexdigest()
        self.timestamp = timestamp

    def check_account(self):
        """Read-only preflight. Full builds verify under the same Windows trust policy as the installer."""
        if not SIGNTOOL.is_file():
            raise ValueError('Windows SDK SignTool 10.0.26100.0 x64 required')
        check = """
        $ErrorActionPreference = 'Stop'
        $store = [System.Security.Cryptography.X509Certificates.X509Store]::new('My','CurrentUser')
        $store.Open('ReadOnly')
        $found = $store.Certificates.Find('FindByThumbprint',$env:GD_SIGN_CERT_ID,$false)
        $store.Close()
        if ($found.Count -ne 1 -or -not $found[0].HasPrivateKey) { throw 'No matching private key in build account' }
        $cert = $found[0]
        $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
        $chain.ChainPolicy.RevocationMode = 'Offline'
        [void]$chain.ChainPolicy.ApplicationPolicy.Add([System.Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
        if (-not $chain.Build($cert)) { throw ('Signing certificate chain: ' + ($chain.ChainStatus.Status -join ',')) }
        """
        windows_powershell(check, GD_SIGN_CERT_ID=self.thumbprint)

    def verify_embedded_identity(self, path):
        check = """
        $ErrorActionPreference = 'Stop'
        $sig = Get-AuthenticodeSignature -LiteralPath $env:GD_SIGN_OUTPUT
        if ($sig.SignatureType -ne 'Authenticode' -or -not $sig.SignerCertificate) { throw 'Missing embedded signer' }
        $sha = [System.Security.Cryptography.SHA256]::Create()
        [BitConverter]::ToString($sha.ComputeHash($sig.SignerCertificate.RawData)).Replace('-','')
        """
        pin = windows_powershell(check, GD_SIGN_OUTPUT=str(path))
        if pin.decode('ascii').strip().lower() != self.publisher:
            raise ValueError('Embedded certificate differs from the approved DER SHA-256')

    def sign_copy(self, source, target, expected):
        """Create a new output. Caller records the independent Windows trust decision."""
        source, target = Path(source), Path(target)
        if digest(source) != expected:
            raise ValueError('Unsigned build receipt mismatch: ' + source.name)
        with tempfile.TemporaryDirectory(dir=target.parent) as directory:
            staged = Path(directory) / target.name
            command = [str(SIGNTOOL), 'sign', '/s', 'My', '/sha1', self.thumbprint, '/fd', 'SHA256']
            if self.timestamp:
                command.extend(['/tr', TIMESTAMP_AUTHORITY, '/td', 'SHA256'])
            for attempt in range(3):
                with source.open('rb') as original, staged.open('xb') as copy:
                    shutil.copyfileobj(original, copy)
                if digest(staged) != expected:
                    raise ValueError('Signing input changed during copy: ' + source.name)
                try:
                    subprocess.run([*command, str(staged)], check=True, capture_output=True, timeout=120)
                    break
                except subprocess.CalledProcessError as exc:
                    diagnostic = (exc.stderr or b'') + (exc.stdout or b'')
                    if not self.timestamp or b'timestamp server' not in diagnostic.lower() or attempt == 2:
                        if diagnostic:
                            print(diagnostic.decode(errors='replace')[-2000:], file=sys.stderr, flush=True)
                        raise
                    print(f'Timestamp service unavailable for {source.name}; retrying with a fresh copy.', flush=True)
                    staged.unlink()
                    time.sleep(2 * (attempt + 1))
            signed = digest(staged)
            if signed == expected:
                raise ValueError('SignTool left the file unchanged: ' + source.name)
            # On Windows rename is exclusive when the destination exists.
            staged.rename(target)
        return {'unsigned_sha256': expected, 'signed_sha256': signed}

    def verify(self, path):
        from guarddesk.native_browser_identity import signed_publisher
        if signed_publisher(path, certificate_sha256=True) != self.publisher:
            raise ValueError('Unexpected Authenticode publisher: ' + str(path))
        if self.timestamp:
            require_verified_timestamp(path)

    def sign_build_file(self, path, expected):
        """Only a pinned, Windows-trusted copy may replace a new staging artifact."""
        path = Path(path)
        with tempfile.TemporaryDirectory(dir=path.parent) as directory:
            signed = Path(directory) / path.name
            record = self.sign_copy(path, signed, expected)
            self.verify(signed)
            if digest(path) != expected or digest(signed) != record['signed_sha256']:
                raise ValueError('Build file changed during signature verification: ' + path.name)
            signed.replace(path)
        return record

    def write_public_files(self, directory):
        with (directory / 'GuardDesk-Publisher.cer').open('xb') as stream:
            stream.write(self.certificate)
        with (directory / 'publisher.sha256').open('x', encoding='ascii') as stream:
            stream.write(self.publisher)


def sign_document_component(root, directory, signer):
    """Sign the current native collector only after matching source, tests and build receipt."""
    from guarddesk.native_browser_identity import IdentityError
    from native_inputs import plain
    root = Path(root).resolve(strict=True)
    stage = plain(root, root / 'runtime/remote-next-src')
    native = stage / 'guarddesk/windows/native'
    receipt = plain(stage, native / 'document-trace-build.json')
    build = json.loads(receipt.read_bytes())
    if build['build_exit_code'] != 0 or build['owned_completion_tests_passed'] is not True:
        raise ValueError('A passing native collector build is required')
    for name, key in [('document_trace.cpp', 'source_sha256'),
                      ('document_trace_owned_test.cpp', 'owned_test_source_sha256')]:
        if digest(root / 'source/native' / name) != build[key] or digest(stage / 'native' / name) != build[key]:
            raise ValueError('Collector source differs from its build: ' + name)
    directory = plain(root / 'runtime', directory)
    if directory.exists():
        raise FileExistsError(directory)
    dll = plain(stage, native / 'GuardDeskFileTrace.dll')
    with tempfile.TemporaryDirectory(dir=directory.parent) as temporary:
        output = Path(temporary) / 'candidate'
        output.mkdir()
        candidate = output / dll.name
        record = signer.sign_copy(dll, candidate, build['dll_sha256'])
        signer.verify_embedded_identity(candidate)
        signer.write_public_files(output)
        result = {'purpose': 'internal component signature verification', 'deployable': False,
                  'file': dll.name, **record, 'publisher_sha256': signer.publisher,
                  'thumbprint': signer.thumbprint, 'timestamped': False,
                  'source_sha256': build['source_sha256'], 'build_receipt_sha256': digest(receipt)}
        try:
            signer.verify(candidate)
            result['local_windows_trust'] = 'verified'
        except IdentityError as error:
            if error.native_code != 0x800B0109:  # This PC has not trusted the test root.
                raise
            result['local_windows_trust'] = 'untrusted_root'
        (output / 'signature.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
        output.rename(directory)
    return result


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='Sign a fresh internal collector for verification on a test PC')
    parser.add_argument('--certificate', required=True, type=Path)
    parser.add_argument('--publisher-sha256', required=True)
    parser.add_argument('--output', required=True, type=Path, help='New directory under trunk/runtime')
    args = parser.parse_args()
    sys.path.insert(0, str(ROOT / 'source'))
    signer = InternalSigner(args.certificate, args.publisher_sha256)
    print(json.dumps(sign_document_component(ROOT, args.output, signer), indent=2))
