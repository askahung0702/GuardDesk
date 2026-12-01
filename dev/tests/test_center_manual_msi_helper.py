"""Exercise the compiled package verifier with inert files, without calling ACL preparation."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
NAME = "GuardDesk-Endpoint.msi"
MEDIA = b"inert manual installer fixture"
CATALOG = "GuardDesk-Endpoint-Downloads.json"
GRANT_MEDIA = "GuardDesk-Endpoint-" + "a" * 64 + ".msi"
PROGRAM = {
    "GuardDesk.exe": b"not an executable",
    "_internal/agent-release.json": b"{}",
    "_internal/readme.txt": b"fixture",
}

PROBE = """
using System;
using System.Collections.Generic;
using System.Reflection;

internal static class VerifyOnly {
    static int Main(string[] args) {
        Console.OutputEncoding = new System.Text.UTF8Encoding(false);
        var flags = BindingFlags.NonPublic | BindingFlags.Static;
        var helper = typeof(CenterSourcePrepare);
        try {
            var manifest = helper.GetMethod("Expected", flags).Invoke(null, null);
            var paths = (List<string>)helper.GetMethod("Verify", flags)
                .Invoke(null, new object[] { args[0], manifest });
            foreach (string path in paths) Console.WriteLine(path);
            return 0;
        } catch (TargetInvocationException e) {
            Console.WriteLine(e.InnerException.Message);
            return 1;
        }
    }
}
"""


@unittest.skipUnless(os.name == "nt", "Windows management packaging helper")
class CenterManualMsiHelperTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        build_temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(build_temp.cleanup)
        build = Path(build_temp.name)
        lock = json.loads((ROOT / "dependencies/management-package.lock.json").read_text(encoding="utf-8"))
        manifest = build / "center-files.txt"
        manifest.write_text("".join(hashlib.sha256(data).hexdigest() + " " + name + "\n"
                                    for name, data in PROGRAM.items()), encoding="utf-8")
        probe = build / "VerifyOnly.cs"
        probe.write_text(PROBE, encoding="utf-8")
        cls.helpers = {}
        for label, pin in (("unbundled", None), ("bundled", hashlib.sha256(MEDIA).hexdigest()),
                           ("malformed", "not a sha256"), ("downloads", None)):
            executable = build / (label + ".exe")
            command = [lock["compiler"], "/nologo", "/target:exe", "/platform:x64", "/main:VerifyOnly",
                       "/out:" + str(executable), "/resource:" + str(manifest) + ",center-files"]
            if pin is not None:
                resource = build / (label + ".txt")
                resource.write_bytes(pin.encode("ascii"))
                command.append("/resource:" + str(resource) + ",manual-endpoint-msi-sha256")
            if label == "downloads":
                resource = build / "downloads.txt"
                resource.write_text("".join(hashlib.sha256(data).hexdigest() + " " + name + "\n"
                                            for name, data in ((CATALOG, b"[]"), (GRANT_MEDIA, MEDIA))), encoding="ascii")
                command.append("/resource:" + str(resource) + ",manual-endpoint-msi-downloads")
            command.extend([str(ROOT / "source/tools/center_source_prepare.cs"), str(probe)])
            subprocess.run(command, cwd=build, check=True, timeout=30)
            cls.helpers[label] = executable

    def setUp(self):
        package_temp = tempfile.TemporaryDirectory()
        self.addCleanup(package_temp.cleanup)
        self.root = Path(package_temp.name)
        for name, data in PROGRAM.items():
            path = self.root / "GuardDesk" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

    def verify(self, label, error=None):
        result = subprocess.run([self.helpers[label], self.root], capture_output=True, encoding="utf-8", timeout=10)
        self.assertEqual(result.returncode, int(error is not None), result.stdout + result.stderr)
        if error is not None:
            self.assertIn(error, result.stdout)
        return result.stdout.splitlines()

    def test_with_and_without_optional_media(self):
        self.verify("unbundled")
        media = self.root / NAME
        media.write_bytes(MEDIA)
        self.assertIn(str(media), self.verify("bundled"))
        self.verify("unbundled", "UNEXPECTED_PACKAGE_ROOT_ENTRY")

    def test_missing_changed_or_additional_media(self):
        self.verify("bundled", "MANUAL_MSI_MISSING")
        (self.root / NAME).write_bytes(b"different")
        self.verify("bundled", "MANUAL_MSI_HASH_MISMATCH")
        (self.root / NAME).write_bytes(MEDIA)
        (self.root / "Other.msi").write_bytes(MEDIA)
        self.verify("bundled", "UNEXPECTED_PACKAGE_ROOT_ENTRY")

    def test_invalid_embedded_digest_and_tampered_center(self):
        (self.root / NAME).write_bytes(MEDIA)
        self.verify("malformed", "MANUAL_MSI_MANIFEST_INVALID")
        (self.root / "GuardDesk/GuardDesk.exe").write_bytes(b"changed program")
        self.verify("bundled", "PROGRAM_HASH_MISMATCH")

    def test_download_catalog_and_each_msi_are_bound_to_the_preparation_helper(self):
        self.verify("downloads", "DOWNLOAD_MSI_MISSING")
        (self.root / CATALOG).write_bytes(b"[]")
        media = self.root / GRANT_MEDIA
        media.write_bytes(MEDIA)
        paths = self.verify("downloads")
        self.assertIn(str(media), paths)
        media.write_bytes(b"changed")
        self.verify("downloads", "DOWNLOAD_MSI_HASH_MISMATCH")
        media.write_bytes(MEDIA)
        (self.root / CATALOG).write_bytes(b"{}")
        self.verify("downloads", "DOWNLOAD_MSI_HASH_MISMATCH")
