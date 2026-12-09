#!/usr/bin/env python3
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[2] / "server_scripts/two_hop"
sys.path.insert(0, str(SCRIPTS))
from bootstrap_workers import install
from gateway_runtime import save_private
from modules_roster import MODULES

PAIR = "11223344-5566-7788-9900-aabbccddeeff"


@unittest.skipUnless(os.geteuid() == 0, "root bootstrap fixture runs in disposable container")
class BootstrapWorkersTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.staging = self.root / "staging"
        self.staging.mkdir(mode=0o700)
        self.destination = self.root / "installed"
        for name in MODULES:
            path = self.staging / name
            path.write_bytes((SCRIPTS / name).read_bytes())
            path.chmod(0o600)

    def tearDown(self):
        self.temporary.cleanup()

    def manifest(self):
        return json.dumps({name: hashlib.sha256((self.staging / name).read_bytes()).hexdigest()
                           for name in MODULES}, sort_keys=True, separators=(",", ":")).encode()

    def apply(self, raw=None, uid=0):
        return install(self.staging, uid, PAIR, raw or self.manifest(), self.destination)

    def test_complete_bundle_is_verified_private_versioned_and_retry_stable(self):
        receipt = self.apply()
        self.assertEqual(self.apply(), receipt)
        bundle = Path(receipt["workersDirectory"])
        self.assertEqual(bundle.name, hashlib.sha256(self.manifest()).hexdigest())
        for name in MODULES:
            self.assertEqual((bundle / name).read_bytes(), (self.staging / name).read_bytes())
            self.assertEqual((bundle / name).stat().st_mode & 0o777, 0o600)
        self.assertEqual(Path(receipt["stateDirectory"]).stat().st_mode & 0o777, 0o700)

    def test_new_worker_version_does_not_replace_previous_bundle_or_state(self):
        first = self.apply()
        state = Path(first["stateDirectory"])
        save_private(state / "identity-fixture.json", {"sentinel": "preserve"})
        source = self.staging / MODULES[0]
        source.write_bytes(source.read_bytes() + b"\n# fixture version\n")
        second = self.apply()
        self.assertNotEqual(first["bundleDigest"], second["bundleDigest"])
        self.assertTrue(Path(first["workersDirectory"]).is_dir())
        self.assertEqual(first["stateDirectory"], second["stateDirectory"])
        self.assertEqual(json.loads((state / "identity-fixture.json").read_bytes())["sentinel"], "preserve")

    def test_bad_digest_fails_before_any_privileged_state_is_created(self):
        raw = self.manifest()
        (self.staging / MODULES[-1]).write_bytes(b"changed-after-manifest")
        with self.assertRaises(ValueError):
            self.apply(raw)
        self.assertFalse(self.destination.exists())

    def test_foreign_file_owner_and_symlink_are_rejected(self):
        source = self.staging / MODULES[0]
        os.chown(source, 1000, 1000)
        with self.assertRaises(ValueError):
            self.apply()
        os.chown(source, 0, 0)
        source.unlink()
        source.symlink_to(SCRIPTS / MODULES[0])
        with self.assertRaises((OSError, ValueError)):
            self.apply()
        self.assertFalse(self.destination.exists())

    def test_extra_missing_duplicate_and_path_traversal_manifest_entries_rejected(self):
        manifest = json.loads(self.manifest())
        for changes in ({**manifest, "../escape.py": "0" * 64}, {},
                        {**manifest, MODULES[0]: "not-a-digest"}):
            with self.assertRaises(ValueError):
                self.apply(json.dumps(changes).encode())
        with self.assertRaises(ValueError):
            self.apply(b'{"client_config.py":"a","client_config.py":"b"}')
        self.assertFalse(self.destination.exists())

    def test_existing_root_worker_tampering_is_not_overwritten(self):
        receipt = self.apply()
        target = Path(receipt["workersDirectory"]) / MODULES[0]
        target.write_bytes(b"existing-unexpected-root-file")
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(target.read_bytes(), b"existing-unexpected-root-file")


if __name__ == "__main__":
    unittest.main()
