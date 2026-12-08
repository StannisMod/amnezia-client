"""Worker-bundle whitelist consistency.

The client-side worker bundle list (twoHopWorkerBundle.cpp) must stay in sync
with the server-side acceptance lists: FILES in stage_transfer.py (superset,
transfer payloads allowed) and MODULES in bootstrap_workers.py (exact match).
A module added to the bundle but missing from either whitelist is rejected on
every server at the very first staging command (two_hop_transfer_recovery_
failed) and blocks all fresh two-hop installs.

Beyond the static comparison, the fixed stage_transfer.py reconcile() is
executed with the real bundle manifest to prove the acceptance path end to
end. This regression was missed when dns_runtime.py joined the bundle.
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

PAYLOAD_NAMES = {"gateway.pending", "request.pending", "runtime-context.pending"}


def bundle_modules():
    text = BUNDLE_CPP.read_text(encoding="utf-8")
    match = re.search(r"QStringList modules \{(.*?)\}", text, re.S)
    assert match, "twoHopWorkerBundle.cpp module list not found"
    names = {part.strip().strip('"') for part in match.group(1).replace("\n", "").split(",")}
    return {name for name in names if name}


def script_names(script, pattern):
    text = (SCRIPTS / script).read_text(encoding="utf-8")
    match = re.search(pattern, text, re.S)
    assert match, f"{script} name list not found"
    names = {part.strip().strip('"') for part in match.group(1).replace("\n", "").split(",")}
    return {name for name in names if name}


class WorkerBundleConsistencyTest(unittest.TestCase):
    def test_bundle_equals_bootstrap_modules(self):
        self.assertEqual(bundle_modules(),
                         script_names("bootstrap_workers.py", r"MODULES = \((.*?)\)"))

    def test_bundle_is_accepted_by_transfer_files(self):
        files = script_names("stage_transfer.py", r"FILES = \{(.*?)\}")
        self.assertLessEqual(bundle_modules(), files)
        # Anything extra in FILES must be a declared transfer payload.
        self.assertLessEqual(files - bundle_modules(), PAYLOAD_NAMES)

    def test_bundle_files_exist(self):
        for name in sorted(bundle_modules()):
            self.assertTrue((SCRIPTS / name).is_file(), f"missing worker module {name}")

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


if __name__ == "__main__":
    unittest.main()
