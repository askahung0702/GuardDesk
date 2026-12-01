"""Prepare the native bootstrap's immutable resources from one approved, signed endpoint release."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'source'))
from guarddesk import update_packages as packages
from guarddesk.native_browser_identity import signed_publisher


def prepare(source, output, manifest_sha256, publisher):
    from guarddesk.endpoint_payload import METADATA
    source = packages.plain(source)
    if not all(re.fullmatch('[0-9a-f]{64}', value) for value in (manifest_sha256, publisher)):
        raise ValueError('Expected SHA-256 release manifest and publisher certificate')
    manifest = packages.plain(source / METADATA)
    with manifest.open('rb') as stream:
        raw = stream.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024 or hashlib.sha256(raw).hexdigest() != manifest_sha256:
        raise ValueError('Approved endpoint manifest mismatch')
    body = json.loads(raw)
    if set(body) != {'format','version','files'} or body['format'] != 1:
        raise ValueError('Invalid release manifest')
    version = body['version']
    packages.version(version)
    files = dict(body['files'])
    trial = 'GuardDeskInstaller.exe' in files
    child = 'GuardDeskInstaller.exe' if trial else 'GuardDesk.exe'
    required = {'GuardDesk.exe', 'GuardDeskAgent.exe', 'GuardDeskService.exe' if trial else '_internal/GuardDeskService.exe'}
    if not required <= files.keys() or METADATA in files or not len(files) < packages.MAX_FILES:
        raise ValueError('Incomplete privileged endpoint release')
    if '_internal/GuardDeskMIS.exe' in files:
        raise ValueError('Use the projected endpoint payload')
    files[METADATA] = manifest_sha256
    if len({name.casefold() for name in files}) != len(files):
        raise ValueError('Duplicate Windows file names')
    output.mkdir(parents=True, exist_ok=False)
    header = ['#pragma once', f'constexpr wchar_t release_version[] = L"{version}";',
              f'constexpr wchar_t release_profile[] = L"{"remote-trial" if trial else "standard"}";',
              f'constexpr wchar_t child_name[] = L"{child}";', f'constexpr char publisher_hex[] = "{publisher}";',
              'constexpr unsigned char publisher_digest[] = {' + ','.join(str(b) for b in bytes.fromhex(publisher)) + '};',
              'struct PayloadFile { const wchar_t* name; unsigned short id; unsigned long size; bool signed_image; };',
              'constexpr PayloadFile payload_files[] = {']
    resources = []
    total = 0
    for number, (name, digest) in enumerate(sorted(files.items()), 1):
        if not (trial and name in ('GuardDeskInstaller.exe','GuardDeskService.exe')):
            packages.safe_name(name)
        image = packages.plain(source / name)
        size = image.stat().st_size
        total += size
        if total > packages.MAX_TOTAL:
            raise ValueError('Payload exceeds limit')
        with image.open('rb') as stream:
            content = stream.read(size + 1)
        if len(content) != size or hashlib.sha256(content).hexdigest() != digest:
            raise ValueError('Payload digest mismatch: ' + name)
        # RC reads this snapshot, never a subsequently replaced input path.
        snapshot = output / (str(number) + image.suffix)
        snapshot.write_bytes(content)
        own_image = image.name.lower().startswith('guarddesk') and image.suffix.lower() in ('.exe','.dll')
        if own_image and signed_publisher(snapshot, certificate_sha256=True) != publisher:
            raise ValueError('Release publisher mismatch: ' + name)
        header.append(f'    {{L{json.dumps(name, ensure_ascii=False)}, {number}, {size}, {str(own_image).lower()}}},')
        if size:
            resources.append(f'{number} RCDATA "{snapshot.resolve().as_posix()}"')
    # The CMake entry requires both outputs. Failure above cannot produce a compilable new release.
    (output / 'payload.rc').write_text('#pragma code_page(65001)\n' + '\n'.join(resources) + '\n', encoding='utf-8')
    (output / 'payload.hpp').write_text('\n'.join([*header, '};', '']), encoding='utf-8')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='Projected GuardDesk directory with final signed binaries')
    parser.add_argument('output', type=Path, help='New, private build input directory')
    parser.add_argument('--manifest-sha256', required=True, help='Independently approved endpoint manifest digest')
    parser.add_argument('--publisher-sha256', required=True, help='Approved DER code-signing certificate digest')
    parser.add_argument('--signing-certificate', type=Path,
                        help='Also compile and sign the outer setup for offline internal testing (DER .cer)')
    parser.add_argument('--timestamp', action='store_true', help='Verify an RFC 3161 timestamp on the signed setup')
    args = parser.parse_args()
    if args.timestamp and not args.signing_certificate:
        parser.error('--timestamp requires --signing-certificate')
    signer = None
    if args.signing_certificate:
        from internal_signing import InternalSigner
        signer = InternalSigner(args.signing_certificate, args.publisher_sha256, timestamp=args.timestamp)
        signer.check_account()
    prepare(args.source, args.output, args.manifest_sha256.lower(), args.publisher_sha256.lower())
    if signer:
        from worktree import digest
        cmake = Path('C:/Program Files (x86)/Microsoft Visual Studio/2019/BuildTools/Common7/IDE/CommonExtensions/Microsoft/CMake/CMake/bin/cmake.exe')
        resources = args.output.resolve(strict=True)
        build = resources / 'build'
        subprocess.run([cmake, '-S', ROOT/'source/native/installer', '-B', build,
                        '-G', 'Visual Studio 16 2019', '-A', 'x64', '-DPAYLOAD_DIR=' + resources.as_posix()],
                       check=True, timeout=120)
        subprocess.run([cmake, '--build', build, '--config', 'Release'], check=True, timeout=600)
        setup = build / 'Release/GuardDeskSetup.exe'
        signature = signer.sign_build_file(setup, digest(setup))
        signer.write_public_files(resources)
        result = {'file': setup.relative_to(resources).as_posix(), **signature, 'publisher_sha256': signer.publisher,
                  'endpoint_manifest_sha256': args.manifest_sha256.lower(), 'timestamped': signer.timestamp, 'deployable': False}
        (resources / 'setup-signature.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
        print(json.dumps(result))
