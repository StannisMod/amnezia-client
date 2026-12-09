import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from stage_transfer import reconcile

from modules_roster import MODULES

PAYLOADS = ("gateway.pending", "request.pending", "runtime-context.pending")


class StageTransferTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.digest = "a" * 64
        self.manifest = {name: hashlib.sha256(name.encode()).hexdigest()
                         for name in list(MODULES) + list(PAYLOADS)}

    def stage(self, clean=False):
        return reconcile(self.digest, self.manifest, clean, self.root)

    def write(self, directory, name, content=None):
        path = Path(directory) / name
        path.write_bytes(name.encode() if content is None else content)
        path.chmod(0o600)
        return path

    def test_reuses_complete_files_and_removes_partial_files(self):
        first = self.stage()
        self.write(first["directory"], "health.py")
        partial = self.write(first["directory"], "gateway.pending", b"interrupted")
        again = self.stage()
        self.assertEqual(again["directory"], first["directory"])
        self.assertEqual(again["complete"], ["health.py"])
        self.assertFalse(partial.exists())
        self.write(first["directory"], "gateway.pending")
        self.assertEqual(self.stage()["complete"], ["gateway.pending", "health.py"])
        self.assertTrue(self.stage(clean=True)["cleaned"])
        self.assertFalse(Path(first["directory"]).exists())
        self.assertTrue(self.stage(clean=True)["cleaned"])

    def test_unexpected_file_prevents_any_deletion(self):
        directory = self.stage()["directory"]
        partial = self.write(directory, "health.py", b"partial")
        foreign = self.write(directory, "unknown")
        with self.assertRaises(ValueError):
            self.stage()
        self.assertTrue(partial.exists())
        self.assertTrue(foreign.exists())

    def test_old_transfer_cleanup_survives_added_modules(self):
        directory = self.stage()["directory"]
        self.write(directory, "gateway.pending", b"interrupted old transfer")
        del self.manifest["entry_user_material.py"]  # module added by a newer client
        # The roster is not duplicated server-side: shape-valid manifests of
        # any vintage stage; only cleanup still requires the core modules.
        self.stage()
        self.assertTrue(self.stage(clean=True)["cleaned"])
        self.assertFalse(Path(directory).exists())

    def test_cleanup_still_requires_the_core_modules(self):
        del self.manifest["host_job.py"]
        with self.assertRaises(ValueError):
            self.stage(clean=True)

    def test_unsafe_manifest_names_are_rejected_before_directory_creation(self):
        for name in ("../escape.py", "gateway.pendingx", "sub/dir.py", "CONSOLE.py"):
            with self.assertRaises(ValueError):
                reconcile(self.digest, {**self.manifest, name: "d" * 64}, root=self.root)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_symlink_hardlink_and_public_file_are_rejected(self):
        directory = self.stage()["directory"]
        target = self.root / "outside"
        target.write_bytes(b"private")
        target.chmod(0o600)
        path = Path(directory) / "health.py"
        for kind in ("symlink", "hardlink", "public"):
            if kind == "symlink":
                path.symlink_to(target)
            elif kind == "hardlink":
                os.link(target, path)
            else:
                path.write_bytes(b"public")
                path.chmod(0o644)
            with self.assertRaises(ValueError):
                self.stage(clean=True)
            path.unlink()
            self.assertEqual(target.read_bytes(), b"private")

    def test_symlink_directory_rejected(self):
        first = Path(self.stage()["directory"])
        first.rmdir()
        first.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            self.stage()

    def test_bad_digest_or_manifest_rejected_before_creation(self):
        for digest, manifest in (("../escape", self.manifest),
                                 (self.digest, {}), (self.digest, {**self.manifest, "health.py": "bad"})):
            with self.assertRaises(ValueError):
                reconcile(digest, manifest, root=self.root)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_other_request_never_shares_directory(self):
        first = self.stage()["directory"]
        second = reconcile("b" * 64, self.manifest, root=self.root)["directory"]
        self.assertNotEqual(first, second)

    def test_image_payload_uses_same_verified_worker_staging(self):
        del self.manifest["gateway.pending"]
        del self.manifest["request.pending"]
        first = self.stage()
        self.write(first["directory"], "runtime-context.pending")
        self.assertEqual(self.stage()["complete"], ["runtime-context.pending"])
        self.assertTrue(self.stage(clean=True)["cleaned"])

    def test_partial_payload_schema_is_rejected_before_directory_creation(self):
        del self.manifest["runtime-context.pending"]
        del self.manifest["request.pending"]
        with self.assertRaises(ValueError):
            self.stage()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_public_only_rollback_bootstrap_reuses_and_cleans_exact_manifest(self):
        for name in ("gateway.pending", "request.pending", "runtime-context.pending"):
            del self.manifest[name]
        first = self.stage()
        for name in self.manifest:
            self.write(first["directory"], name)
        paths = {name: (Path(first["directory"]) / name).stat().st_ino for name in self.manifest}
        again = self.stage()
        self.assertEqual(sorted(self.manifest), again["complete"])
        self.assertEqual(paths, {name: (Path(first["directory"]) / name).stat().st_ino
                                 for name in self.manifest})
        self.assertTrue(self.stage(clean=True)["cleaned"])
        self.assertFalse(Path(first["directory"]).exists())
        self.assertTrue(self.stage(clean=True)["cleaned"])

    def test_public_only_manifest_does_not_authorize_unknown_payload(self):
        for name in ("gateway.pending", "request.pending", "runtime-context.pending"):
            del self.manifest[name]
        self.manifest["foreign.pending"] = "e" * 64
        with self.assertRaises(ValueError):
            self.stage(clean=True)
        self.assertEqual(list(self.root.iterdir()), [])
