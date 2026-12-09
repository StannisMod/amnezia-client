"""Worker-bundle whitelist consistency.

The worker-module roster is defined once in
client/server_scripts/two_hop/modules.json and generated into every derived
site by scripts/sync-two-hop-modules.py: FILES in stage_transfer.py, MODULES
in bootstrap_workers.py, CONTEXT_WORKERS in image_job.py, WORKERS in
package-two-hop-runtime.py, the module list in twoHopWorkerBundle.cpp and
the two_hop block of serverScripts.qrc. A module added to one list and
missing from another is rejected on every server and blocks all fresh
two-hop installs; this exact mistake (dns_runtime.py) happened three times
before the roster was consolidated.

Beyond the static comparison, two acceptance paths are executed end to end
with real repository data: the fixed stage_transfer.py reconcile() runs with
the real bundle manifest, and image_job.validate_context() runs over the
actually packaged runtime context (the tarball the client embeds).
"""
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
BUNDLE_CPP = REPO_ROOT / "client" / "core" / "controllers" / "selfhosted" / "twoHopWorkerBundle.cpp"
MODULES_JSON = SCRIPTS / "modules.json"
SYNC = REPO_ROOT / "scripts" / "sync-two-hop-modules.py"
PACKAGER = REPO_ROOT / "scripts" / "package-two-hop-runtime.py"

PAYLOAD_NAMES = {"gateway.pending", "request.pending", "runtime-context.pending"}


def bundle_modules():
    text = BUNDLE_CPP.read_text(encoding="utf-8")
    match = re.search(r"QStringList modules \{(.*?)\}", text, re.S)
    assert match, "twoHopWorkerBundle.cpp module list not found"
    names = {part.strip().strip('"') for part in match.group(1).replace("\n", "").split(",")}
    return {name for name in names if name}


def modules_json():
    return json.loads(MODULES_JSON.read_text(encoding="utf-8"))


def script_names(script, pattern):
    text = (SCRIPTS / script).read_text(encoding="utf-8")
    match = re.search(pattern, text, re.S)
    assert match, f"{script} name list not found"
    names = {part.strip().strip('"') for part in match.group(1).replace("\n", "").split(",")}
    return {name for name in names if name}


class WorkerBundleConsistencyTest(unittest.TestCase):
    def test_module_rosters_are_synced(self):
        result = subprocess.run([sys.executable, str(SYNC), "--check"],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0,
                         f"derived module lists drifted from modules.json:\n{result.stdout}{result.stderr}")

    def test_bundle_equals_bootstrap_modules(self):
        self.assertEqual(bundle_modules(),
                         script_names("bootstrap_workers.py", r"MODULES = \((.*?)\)"))

    def test_bundle_equals_modules_json(self):
        self.assertEqual(bundle_modules(), set(modules_json()["bundle"]))

    def test_bundle_is_accepted_by_transfer_files(self):
        files = script_names("stage_transfer.py", r"FILES = \{(.*?)\}")
        self.assertLessEqual(bundle_modules(), files)
        # Anything extra in FILES must be a declared transfer payload.
        self.assertLessEqual(files - bundle_modules(), PAYLOAD_NAMES)

    def test_bundle_files_exist(self):
        for name in sorted(bundle_modules()):
            self.assertTrue((SCRIPTS / name).is_file(), f"missing worker module {name}")

    def test_context_whitelist_equals_modules_json(self):
        self.assertEqual(script_names("image_job.py", r"CONTEXT_WORKERS = \((.*?)\)"),
                         set(modules_json()["context"]))

    def test_transfer_accepts_real_bundle_manifest(self):
        modules = bundle_modules()
        manifest = {name: hashlib.sha256((SCRIPTS / name).read_bytes()).hexdigest()
                    for name in modules}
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

    def test_packaged_context_passes_image_job_validation(self):
        # The runtime context embedded in the client must be accepted by the
        # server-side image_job validator; a missing member in CONTEXT_WORKERS
        # fails every fresh install at prepare-exit (two_hop_image_job_failed).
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


if __name__ == "__main__":
    unittest.main()

