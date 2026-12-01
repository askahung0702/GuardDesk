from pathlib import Path
import json
import subprocess
from types import SimpleNamespace
import sys
import tempfile
import unittest
from unittest.mock import patch

DEV = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(DEV), str(DEV.parent / 'source')]
from internal_signing import InternalSigner, TIMESTAMP_AUTHORITY
from signed_management import signed_cohort, sign_product
from worktree import digest
from guarddesk.endpoint_payload import METADATA, project
from guarddesk.remote_components import ENDPOINT_REMOTE_FILES, REMOTE_FILES, COHORT_MANIFEST, cohort_manifest


class SigningTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        cert = self.root / 'publisher.cer'
        cert.write_bytes(b'public identity fixture')
        with self.assertRaisesRegex(ValueError, 'approved DER'):
            InternalSigner(cert, '0' * 64)
        self.signer = InternalSigner(cert, digest(cert))

    def fake_sign(self, args, **kwargs):
        self.assertEqual(args[1:-1], ['sign', '/s', 'My', '/sha1', self.signer.thumbprint, '/fd', 'SHA256'])
        with Path(args[-1]).open('ab') as stream:
            stream.write(b' signature fixture')

    def test_rejected_artifact_and_wrong_publisher_preserve_input(self):
        image = self.root / 'GuardDesk.exe'
        image.write_bytes(b'build')
        expected = digest(image)
        with patch('internal_signing.subprocess.run', side_effect=self.fake_sign) as sign:
            with self.assertRaisesRegex(ValueError, 'Unsigned build receipt'):
                self.signer.sign_build_file(image, 'f' * 64)
            sign.assert_not_called()
            with patch('guarddesk.native_browser_identity.signed_publisher', return_value='0'*64):
                with self.assertRaisesRegex(ValueError, 'Unexpected Authenticode'):
                    self.signer.sign_build_file(image, expected)
        self.assertEqual(digest(image), expected)

    def test_timestamp_must_verify_before_replacing_any_build_artifact(self):
        cert = self.root / 'publisher.cer'
        signer = InternalSigner(cert, digest(cert), timestamp=True)
        image = self.root / 'GuardDesk.exe'
        image.write_bytes(b'owned build fixture')
        expected = digest(image)

        def tool(args, **kwargs):
            if args[1]=='sign':
                self.assertEqual(args[-5:-1], ['/tr', TIMESTAMP_AUTHORITY, '/td', 'SHA256'])
                with Path(args[-1]).open('ab') as stream:
                    stream.write(b' signature and timestamp fixture')
            else:
                self.assertEqual(args[1:-1], ['verify', '/pa', '/all', '/tw'])
                return SimpleNamespace(returncode=2)

        with patch('internal_signing.subprocess.run', side_effect=tool), \
             patch('guarddesk.native_browser_identity.signed_publisher', return_value=signer.publisher):
            with self.assertRaisesRegex(ValueError, 'timestamp check failed'):
                signer.sign_build_file(image, expected)
        self.assertEqual(digest(image), expected)

    def test_transient_timestamp_retry_uses_pristine_bytes(self):
        cert = self.root / 'publisher.cer'
        signer = InternalSigner(cert, digest(cert), timestamp=True)
        original = self.root / 'unsigned.exe'
        target = self.root / 'signed.exe'
        payload = b'original bytes'
        original.write_bytes(payload)
        attempts = []

        def tool(args, **kwargs):
            stage = Path(args[-1])
            attempts.append(stage.read_bytes())
            stage.write_bytes(payload + b' signature')
            if len(attempts) == 1:
                raise subprocess.CalledProcessError(1, args, stderr=b'timestamp server unavailable')

        with patch('internal_signing.subprocess.run', side_effect=tool), patch('internal_signing.time.sleep'):
            signer.sign_copy(original, target, digest(original))
        self.assertEqual(attempts, [payload, payload])
        self.assertEqual(original.read_bytes(), payload)
        self.assertEqual(target.read_bytes(), payload + b' signature')

    def test_signed_cohort_and_projected_manifest_use_final_hashes(self):
        unsigned = self.root / 'unsigned'
        orig = unsigned / '_internal/remote'
        orig.mkdir(parents=True)
        for name in REMOTE_FILES:
            (orig / name).write_bytes(name.encode())
        original = {name: digest(orig/name) for name in REMOTE_FILES}
        (orig/COHORT_MANIFEST).write_text(json.dumps(cohort_manifest(original, build_id='a'*64)))
        signed = self.root / 'new'
        source = self.root / 'frozen'
        app = self.root / 'product'
        paths = ['GuardDesk.exe', 'GuardDeskAgent.exe', '_internal/GuardDeskRemote.exe',
                 '_internal/GuardDeskService.exe', '_internal/GuardDeskMIS.exe',
                 '_internal/guarddesk/windows/package-info.ps1',
                 '_internal/guarddesk/windows/native/GuardDeskFileTrace.dll', '_internal/third-party.dll']
        for name in paths:
            file = app / name
            file.parent.mkdir(exist_ok=True, parents=True)
            file.write_bytes(name.encode())
        script = source / 'guarddesk/windows/package-info.ps1'
        script.parent.mkdir(parents=True)
        script.write_bytes((app/paths[5]).read_bytes())
        trace = 'guarddesk/windows/native/document-trace-build.json'
        (source/trace).parent.mkdir(parents=True)
        native = {'dll_sha256': digest(app/paths[6]), 'source_sha256':'c'*64}
        (source/trace).write_text(json.dumps(native))
        (app/'_internal'/trace).write_bytes((source/trace).read_bytes())
        with patch('internal_signing.subprocess.run', side_effect=self.fake_sign), patch.object(self.signer, 'verify'):
            cohort, remote = signed_cohort(unsigned, signed, self.signer)
            (app/'_internal/remote').mkdir()
            for name in (*ENDPOINT_REMOTE_FILES, COHORT_MANIFEST):
                (app/'_internal/remote'/name).write_bytes((signed/'_internal/remote'/name).read_bytes())
            mis = self.signer.sign_build_file(app/paths[4], digest(app/paths[4]))
            files = {p.relative_to(app).as_posix(): digest(p) for p in app.rglob('*') if p.is_file()}
            (app/METADATA).write_text(json.dumps({'format': 1, 'version':'1.0.0','files':files}))
            records = sign_product(app, self.signer, files[paths[3]], source, cohort, mis)
        self.assertEqual(original, {name: digest(orig/name) for name in REMOTE_FILES})
        self.assertEqual({k:v['signed_sha256'] for k,v in remote.items()}, cohort['files'])
        final = {p.relative_to(app).as_posix(): digest(p) for p in app.rglob('*') if p.is_file()}
        projected, _ = project(app, final)
        self.assertNotIn(paths[4], projected)
        self.assertEqual(projected[paths[7]], files[paths[7]])
        self.assertEqual(json.loads((app/'_internal'/trace).read_bytes())['dll_sha256'], projected[paths[6]])
        for name, row in records.items():
            self.assertEqual(projected[name], row['signed_sha256'])
            self.assertNotEqual(row['unsigned_sha256'], row['signed_sha256'])
