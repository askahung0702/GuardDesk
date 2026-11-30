"""Compile a non-deployable resource fixture, inspect its PE as data. No UAC or installation."""
import ctypes
from ctypes import wintypes as w
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import prepare_install_bootstrap as builder

CMAKE = Path('C:/Program Files (x86)/Microsoft Visual Studio/2019/BuildTools/Common7/IDE/CommonExtensions/Microsoft/CMake/CMake/bin/cmake.exe')


class BootstrapBuildTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / 'package'
        self.output = self.root / 'inputs'
        self.pin = 'ab' * 32
        self.files = {'GuardDesk.exe': b'fixture console', 'GuardDeskAgent.exe': b'fixture agent',
                      '_internal/GuardDeskService.exe': b'fixture service', '_internal/empty': b''}
        for name, content in self.files.items():
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        metadata = json.dumps({'format':1, 'version':'1.0.0', 'files':{
            name: hashlib.sha256(content).hexdigest() for name, content in self.files.items()}}).encode()
        (self.source / '_internal/agent-release.json').write_bytes(metadata)
        self.manifest = hashlib.sha256(metadata).hexdigest()

    def prepare(self):
        builder.prepare(self.source, self.output, self.manifest, self.pin)

    def test_unsigned_payload_stops_before_compilable_resources(self):
        with self.assertRaises(OSError):
            self.prepare()
        self.assertFalse((self.output / 'payload.hpp').exists())

    def test_modified_metadata_and_mismatched_publisher_stop(self):
        with patch.object(builder, 'signed_publisher', return_value='cd' * 32), self.assertRaisesRegex(ValueError, 'publisher mismatch'):
            self.prepare()
        self.manifest = '01' * 32
        with self.assertRaisesRegex(ValueError, 'manifest mismatch'):
            self.prepare()

    def test_modified_dependency_stops_before_compilation(self):
        (self.source / '_internal/empty').write_bytes(b'changed')
        with patch.object(builder, 'signed_publisher', return_value=self.pin), self.assertRaisesRegex(ValueError, 'digest mismatch'):
            self.prepare()

    def test_release_compiler_embeds_exact_synthetic_bytes(self):
        with patch.object(builder, 'signed_publisher', return_value=self.pin) as verify:
            self.prepare()
        self.assertEqual(verify.call_count, 3)
        build = self.root / 'build'
        for args in (['-S', builder.ROOT/'source/native/installer', '-B', build, '-G', 'Visual Studio 16 2019',
                      '-A', 'x64', '-DPAYLOAD_DIR=' + self.output.as_posix()],
                     ['--build', build, '--config', 'Release']):
            result = subprocess.run([CMAKE, *args], capture_output=True, timeout=120)
            self.assertEqual(result.returncode, 0, (result.stdout + result.stderr).decode(errors='replace'))
        dll = ctypes.WinDLL('kernel32', use_last_error=True)
        dll.LoadLibraryExW.argtypes = [w.LPCWSTR, w.HANDLE, w.DWORD]
        dll.LoadLibraryExW.restype = w.HMODULE
        dll.FindResourceW.argtypes = [w.HMODULE, w.LPVOID, w.LPVOID]
        dll.FindResourceW.restype = w.HANDLE
        dll.LoadResource.argtypes = [w.HMODULE, w.HANDLE]
        dll.LoadResource.restype = w.HANDLE
        dll.LockResource.argtypes = [w.HANDLE]
        dll.LockResource.restype = w.LPVOID
        dll.SizeofResource.argtypes = [w.HMODULE, w.HANDLE]
        dll.FreeLibrary.argtypes = [w.HMODULE]
        module = dll.LoadLibraryExW(str(build/'Release/GuardDeskSetup.exe'), None, 0x22)
        self.assertTrue(module)
        try:
            for index, name in enumerate(sorted([*self.files, '_internal/agent-release.json']), 1):
                resource = dll.FindResourceW(module, index, 10)
                content = (self.source / name).read_bytes()
                if not content:
                    self.assertFalse(resource)
                    continue
                self.assertTrue(resource)
                self.assertEqual(dll.SizeofResource(module, resource), len(content))
                self.assertEqual(ctypes.string_at(dll.LockResource(dll.LoadResource(module, resource)), len(content)), content)
        finally:
            dll.FreeLibrary(module)


if __name__ == '__main__':
    unittest.main()
