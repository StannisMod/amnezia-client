import importlib.util
import os
from pathlib import Path
import tempfile
import time
import unittest

script = Path(__file__).resolve().parents[3] / "scripts/local-tests/refresh-source-mtimes.py"
spec = importlib.util.spec_from_file_location("source_mtimes", script)
source_mtimes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(source_mtimes)


class SourceMtimesTest(unittest.TestCase):
    def test_changed_bytes_with_preserved_old_mtime_invalidate_cache(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "source"
            root.mkdir()
            manifest = Path(temporary) / "manifest.json"
            source = root / "test.cpp"
            source.write_text("old source")
            os.utime(source, ns=(1, 1))
            self.assertEqual(source_mtimes.refresh(root, manifest), ["test.cpp"])
            source.write_text("new source with an additional Qt slot")
            os.utime(source, ns=(1, 1))
            before = time.time_ns()
            self.assertEqual(source_mtimes.refresh(root, manifest), ["test.cpp"])
            self.assertGreaterEqual(source.stat().st_mtime_ns, before)
            self.assertEqual(source_mtimes.refresh(root, manifest), [])

    def test_git_metadata_and_symlinks_are_not_mutated(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "source"
            root.mkdir()
            metadata = root / ".git"
            metadata.mkdir()
            index = metadata / "index"
            index.write_text("metadata")
            outside = Path(temporary) / "outside"
            outside.write_text("not build input")
            (root / "link").symlink_to(outside)
            os.utime(index, ns=(1, 1))
            os.utime(outside, ns=(1, 1))
            self.assertEqual(source_mtimes.refresh(root, Path(temporary) / "manifest.json"), [])
            self.assertEqual(index.stat().st_mtime_ns, 1)
            self.assertEqual(outside.stat().st_mtime_ns, 1)
