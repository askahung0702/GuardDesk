"""Export the signed endpoint projection in the existing console import format."""
import argparse
import json
import os
import shutil
import tempfile
import zipfile
from pathlib import Path

from management_package import publish, scan, write
from worktree import contained, digest
from guarddesk import endpoint_payload, release_scope, update_packages

ROOT = Path(__file__).resolve().parents[1]


def export(receipt_path):
    receipt_path = contained(ROOT / 'runtime', receipt_path.resolve(strict=True))
    release = json.loads(receipt_path.read_bytes())
    if not (release['workflow'] == 'management-build-v1' and release['passed']
            and release['source_stable'] and release['signed'] and release['timestamped']
            and release['Defender']['passed'] and release['actual_zip_cases'] == 21):
        raise ValueError('A verified, signed and timestamped management ZIP is required')
    version = release['version']
    update_packages.version(version)
    source = contained(ROOT / 'dist', Path(release['package']))
    build_path = contained(ROOT / 'runtime', Path(release['build_receipt']))
    if digest(source) != release['package_sha256'] or digest(build_path) != release['build_receipt_sha256']:
        raise ValueError('Release ZIP or integrated build receipt changed')
    build = json.loads(build_path.read_bytes())
    if not build['passed'] or build['version'] != version or build['signatures']['publisher_sha256'] != release['publisher_sha256']:
        raise ValueError('Integrated build differs from the signed release')
    destination = source.with_name(source.name.replace('GuardDesk-Management-', 'GuardDesk-Agent-Dispatch-', 1))
    if destination == source or destination.exists() or destination.with_suffix('.zip.sha256').exists():
        raise ValueError('Dispatch output already exists or is invalid')
    run = Path(tempfile.mkdtemp(prefix='agent-dispatch-', dir=ROOT / 'runtime'))
    candidate = run / destination.name
    with zipfile.ZipFile(source) as original, zipfile.ZipFile(candidate, 'x', zipfile.ZIP_DEFLATED) as archive:
        metadata = endpoint_payload.METADATA
        files, overrides = endpoint_payload.project_manifest(original.read('GuardDesk/' + metadata))
        if files != build['endpoint_files']:
            raise ValueError('Endpoint projection differs from the tested build')
        for name in sorted(files):
            member = 'GuardDesk/' + update_packages.safe_name(name)
            if name in overrides:
                archive.writestr(member, overrides[name])
            else:
                with original.open(member) as stream, archive.open(member, 'w') as output:
                    shutil.copyfileobj(stream, output, 1024 * 1024)
        archive.writestr('MANIFEST-SHA256.json', json.dumps({'GuardDesk/'+k:v for k,v in files.items()}, sort_keys=True))
        archive.writestr('build-info.json', json.dumps({'GuardDesk':version}))
    # Run the console's real import reader offline. Its resulting files must
    # equal the signed cohort byte-for-byte, including the inner manifest.
    manifest, imported = update_packages.import_release(candidate, run)
    if manifest['version'] != version or manifest['files'] != files:
        raise ValueError('Imported package differs from verified endpoint files')
    with zipfile.ZipFile(imported) as archive:
        scope = release_scope.from_archive(archive, manifest)
        if scope['scope'] != 'endpoint':
            raise ValueError('Release is not an endpoint update')
    sha = digest(candidate)
    defender = scan(run, [candidate], os.environ.copy())
    publish(candidate, destination, sha)
    write(run / 'receipt.json', {'passed':True, 'version':version, 'source_receipt':str(receipt_path),
          'source_package_sha256':release['package_sha256'], 'imported_package_sha256':manifest['sha256'],
          'files':len(files), 'scope':scope, 'Defender':defender, 'artifact':str(destination), 'sha256':sha})
    imported.unlink()
    candidate.unlink()
    print(destination)
    print(sha)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('receipt', type=Path)
    export(parser.parse_args().receipt)
