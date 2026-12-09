"""Worker-roster consistency (single constant, no duplication).

The worker roster lives exactly once, in
client/server_scripts/two_hop/modules.json. The application embeds it and
reads it at runtime (twoHopWorkerBundle::packaged), the packaging step
selects the runtime-context members from it and emits the embedded resource
list, and the server-side scripts enforce only name shape plus digest
verification — the exact roster travels inside the client manifest over the
authenticated SSH channel. Before this consolidation the roster was
hand-copied into six places and dns_runtime.py was missed three times.

This test proves the acceptance paths end to end with real repository data:
the packaged runtime context passes image_job.validate_context, the
generated resource list covers the whole roster, and stage_transfer accepts
the real bundle manifest.
"""
import ast
import base64
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TEST_DIR = Path(__file__).resolve().parent
REPO_ROOT = TEST_DIR.parents[2]
SCRIPTS = REPO_ROOT / "client" / "server_scripts" / "two_hop"
MODULES_JSON = SCRIPTS / "modules.json"
PACKAGER = REPO_ROOT / "scripts" / "package-two-hop-runtime.py"
PREBUILT = SCRIPTS / "prebuilt-images.json"

MODULE_NAME = re.compile(r"^[a-z0-9_]+\.py$")
DYNAMIC_IMPORT = re.compile(r"__import__|importlib")


def local_imports(path):
    """Every imported top-level module name, including lazy imports."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module.split(".")[0])
    return names


def roster():
    return json.loads(MODULES_JSON.read_text(encoding="utf-8"))


class WorkerBundleConsistencyTest(unittest.TestCase):
    def test_roster_modules_exist_and_are_shape_safe(self):
        data = roster()
        self.assertEqual(data["version"], 1)
        for field in ("bundle", "delivery", "context"):
            names = data[field]
            self.assertTrue(names, f"empty roster field {field}")
            self.assertEqual(len(names), len(set(names)), f"duplicates in {field}")
            for name in names:
                self.assertRegex(name, MODULE_NAME)
                self.assertTrue((SCRIPTS / name).is_file(), f"missing roster module {name}")
        self.assertFalse(set(data["bundle"]) & set(data["delivery"]))
        self.assertFalse(set(data["context"]) & set(data["delivery"]))

    def test_roster_import_closure(self):
        # The staged workers directory contains exactly the "bundle" roster
        # and the runtime image carries exactly the "context" roster. A
        # roster member importing an unrostered local module crashes with
        # ModuleNotFoundError in production while this whole suite stays
        # green - exactly the entry_runtime incident, where host_runtime's
        # killed-listener recovery imported a context-only module from the
        # workers dir. Pin both closures statically, including lazy
        # (function-level) imports, and forbid dynamic imports that this
        # scan cannot see.
        data = roster()
        for field in ("bundle", "context"):
            members = set(data[field])
            for name in sorted(members):
                source = (SCRIPTS / name).read_text(encoding="utf-8")
                self.assertIsNone(DYNAMIC_IMPORT.search(source),
                                  f"{name} uses dynamic imports; extend this scan consciously")
                for imported in local_imports(SCRIPTS / name):
                    if (SCRIPTS / (imported + ".py")).is_file():
                        self.assertIn(imported + ".py", members,
                                      f"{name} imports unrostered module {imported}")

    def test_generated_resources_cover_the_roster(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "context.tar.gz"
            qrc = Path(temporary) / "two-hop.qrc"
            result = subprocess.run(
                [sys.executable, str(PACKAGER), "--repository", str(REPO_ROOT),
                 "--output", str(output), "--qrc", str(qrc),
                 "--prebuilt-images", str(PREBUILT)],
                capture_output=True, text=True, timeout=120)
            self.assertEqual(result.returncode, 0,
                             f"context packaging failed: {result.stderr.strip()}")
            text = qrc.read_text(encoding="utf-8")
            data = roster()
            expected = set(data["bundle"]) | set(data["delivery"]) \
                | {"modules.json", "runtime-context.tar.gz", "prebuilt-images.json"}
            for name in sorted(expected):
                self.assertIn(f'alias="{name}"', text, f"resource missing for {name}")
            self.assertEqual(text.count("<file "), len(expected))

    def test_packaged_context_passes_image_job_validation(self):
        # The runtime context embedded in the client must be accepted by the
        # server-side image_job validator; a malformed member fails every
        # fresh install at prepare-exit (two_hop_image_job_failed).
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "context.tar.gz"
            result = subprocess.run(
                [sys.executable, str(PACKAGER), "--repository", str(REPO_ROOT),
                 "--output", str(output)], capture_output=True, text=True, timeout=120)
            self.assertEqual(result.returncode, 0,
                             f"context packaging failed: {result.stderr.strip()}")
            sys.path.insert(0, str(SCRIPTS))
            try:
                import image_job
                image_job.validate_context(output.read_bytes())
            finally:
                sys.path.remove(str(SCRIPTS))
                sys.modules.pop("image_job", None)

    def test_transfer_accepts_real_bundle_manifest(self):
        data = roster()
        manifest = {name: hashlib.sha256((SCRIPTS / name).read_bytes()).hexdigest()
                    for name in data["bundle"]}
        encoded = base64.b64encode(json.dumps(manifest, separators=(",", ":")).encode()).decode()
        script = base64.b64encode((SCRIPTS / "stage_transfer.py").read_bytes()).decode()
        with tempfile.TemporaryDirectory() as temporary:
            result = subprocess.run(
                [sys.executable, "-I", "-c",
                 f"exec(__import__('base64').b64decode('{script}'))",
                 "--request-digest", "c" * 64, "--manifest-base64", encoded],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0,
                             f"staging rejected the real bundle manifest: {result.stderr.strip()}")
            receipt = json.loads(result.stdout)
            self.assertEqual(receipt["version"], 1)
            self.assertIn("directory", receipt)


if __name__ == "__main__":
    unittest.main()
