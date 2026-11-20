import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

REPOSITORY = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("runtime_package", REPOSITORY / "scripts/package-two-hop-runtime.py")
runtime_package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime_package)


class RuntimePackageTest(unittest.TestCase):
    def test_deterministic_public_source_context(self):
        first = runtime_package.package(REPOSITORY)
        self.assertEqual(first, runtime_package.package(REPOSITORY))
        self.assertLess(len(first), 2 * 1024 * 1024)
        with tarfile.open(fileobj=io.BytesIO(first), mode="r:gz") as archive:
            names = archive.getnames()
            self.assertIn("Dockerfile", names)
            self.assertIn("routing/go.sum", names)
            self.assertIn("routing/cmd/amnezia-two-hop-health/main_linux.go", names)
            self.assertIn("routing/cmd/amnezia-two-hop-bridge/main_linux.go", names)
            self.assertIn("two_hop/gateway_runtime.py", names)
            self.assertFalse(any("_test.go" in name or "pending" in name or "identity.json" in name
                                 or "/engine/" in name for name in names))
            for item in archive:
                self.assertTrue(item.isfile())
                self.assertEqual((item.uid, item.gid, item.mtime, item.mode), (0, 0, 0, 0o644))

    def test_missing_package_fails_instead_of_publishing_broken_context(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(ValueError):
                runtime_package.package(Path(temporary))
