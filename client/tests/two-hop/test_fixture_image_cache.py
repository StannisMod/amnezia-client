import importlib.util
from pathlib import Path
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[3] / "scripts/local-tests/two-hop-image-cache-key.py"
SPEC = importlib.util.spec_from_file_location("fixture_image_cache", SCRIPT)
CACHE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CACHE)


class FixtureImageCacheTest(unittest.TestCase):
    def test_content_mode_link_and_dockerfile_invalidate(self):
        with tempfile.TemporaryDirectory() as directory:
            context = Path(directory)
            dockerfile = context / "Dockerfile"
            dockerfile.write_text("FROM scratch\nCOPY payload /payload\n")
            payload = context / "payload"
            payload.write_text("one")
            args = ["-t", "fixture", "-f", str(dockerfile), str(context)]
            key = CACHE.identity(args)
            self.assertEqual(key, CACHE.identity(args))
            payload.write_text("two")
            content_key = CACHE.identity(args)
            self.assertNotEqual(key, content_key)
            payload.chmod(0o700)
            mode_key = CACHE.identity(args)
            self.assertNotEqual(content_key, mode_key)
            (context / "link").symlink_to("payload")
            link_key = CACHE.identity(args)
            self.assertNotEqual(mode_key, link_key)
            dockerfile.write_text("FROM scratch\n")
            self.assertNotEqual(link_key, CACHE.identity(args))

    def test_unsupported_arguments_do_not_fast_reuse(self):
        self.assertEqual("", CACHE.identity(["--pull", "."]))
        self.assertEqual("", CACHE.identity(["-t", "fixture", "-f", "-", "-"]))
