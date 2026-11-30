"""Sign newly built owned files before freezing the release inventories."""
import hashlib
import json
from pathlib import Path

from worktree import digest


def signed_cohort(source, target, signer):
    from guarddesk.remote_components import REMOTE_FILES, COHORT_MANIFEST, cohort_manifest, read_cohort
    before = read_cohort(source)
    read_cohort(source, role='mis')
    folder = target / '_internal/remote'
    folder.mkdir(parents=True)
    records = {}
    for name in REMOTE_FILES:
        records[name] = signer.sign_copy(source / '_internal/remote' / name, folder / name, before['files'][name])
        signer.verify(folder / name)
    hashes = {name: record['signed_sha256'] for name, record in records.items()}
    identity = json.dumps({'private_wire': before['private_wire'], 'media_wire': before['media_wire'],
                           'files': hashes}, sort_keys=True, separators=(',', ':')).encode()
    after = cohort_manifest(hashes, build_id=hashlib.sha256(identity).hexdigest())
    (folder / COHORT_MANIFEST).write_text(json.dumps(after, sort_keys=True) + '\n', encoding='utf-8')
    read_cohort(target)
    read_cohort(target, role='mis')
    return after, records


def sign_product(application, signer, service_hash, frozen, cohort, mis_record):
    from guarddesk.endpoint_payload import METADATA, project
    from guarddesk.remote_components import ENDPOINT_REMOTE_FILES
    manifest = application / METADATA
    body = json.loads(manifest.read_bytes())
    inventory = body['files']
    actual = {p.relative_to(application).as_posix(): digest(p) for p in application.rglob('*') if p.is_file()}
    project(application, actual)
    trace_dir = '_internal/guarddesk/windows/native/'
    trace = trace_dir + 'GuardDeskFileTrace.dll'
    trace_info = trace_dir + 'document-trace-build.json'
    native_receipt = frozen / 'guarddesk/windows/native/document-trace-build.json'
    original = json.loads(native_receipt.read_bytes())
    if (inventory[trace_info] != digest(native_receipt) or inventory[trace] != original['dll_sha256']
            or inventory['_internal/GuardDeskService.exe'] != service_hash):
        raise ValueError('Packaged native component differs from its build receipt')
    already_signed = {'_internal/GuardDeskMIS.exe': mis_record['signed_sha256']}
    already_signed.update({'_internal/remote/' + name: cohort['files'][name] for name in ENDPOINT_REMOTE_FILES})
    for name, expected in already_signed.items():
        if inventory[name] != expected:
            raise ValueError('Previously signed file changed in packaging: ' + name)
        signer.verify(application / name)
    owned = {'GuardDesk.exe', 'GuardDeskAgent.exe', '_internal/GuardDeskRemote.exe',
             '_internal/GuardDeskService.exe', trace}
    images = {name for name in inventory if Path(name).name.lower().startswith('guarddesk')
              and Path(name).suffix.lower() in ('.exe', '.dll')}
    if images != owned | already_signed.keys():
        raise ValueError('Unreviewed GuardDesk PE inventory: ' + str(sorted(images ^ (owned | already_signed.keys()))))
    scripts = {name for name in inventory if name.startswith('_internal/guarddesk/windows/') and name.endswith('.ps1')}
    records = {}
    for name in sorted(owned | scripts):
        if name in scripts and inventory[name] != digest(frozen / name.removeprefix('_internal/')):
            raise ValueError('Packaged PowerShell script differs from source: ' + name)
        records[name] = signer.sign_build_file(application / name, inventory[name])
        inventory[name] = records[name]['signed_sha256']
    original.update(authenticode='signed_internal_test', unsigned_dll_sha256=original['dll_sha256'],
                    dll_sha256=inventory[trace], publisher_sha256=signer.publisher)
    (application / trace_info).write_text(json.dumps(original, indent=2), encoding='utf-8')
    inventory[trace_info] = digest(application / trace_info)
    manifest.write_text(json.dumps(body, sort_keys=True), encoding='utf-8')
    return records
