#!/usr/bin/env python3
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from gateway_runtime import save_private
from import_staged import import_file, read_private
from test_gateway_runtime import config, PAIR
from test_host_job import request


@unittest.skipUnless(os.geteuid() == 0, "privileged import tests run inside disposable container")
class PrivateImportTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.source_dir, self.state = root / "upload", root / "state"
        self.source_dir.mkdir(mode=0o700)
        self.state.mkdir(mode=0o700)
        self.source = self.source_dir / "payload.pending"
        save_private(self.source, config())

    def tearDown(self):
        self.temporary.cleanup()

    def apply(self, kind="gateway", uid=0, digest=None):
        digest = digest or hashlib.sha256(self.source.read_bytes()).hexdigest()
        return import_file(self.state, self.source, uid, PAIR, kind, digest)

    def test_verified_publication_is_private_and_identical_retry_is_idempotent(self):
        receipt = self.apply()
        self.assertEqual(self.apply(), receipt)
        destination = self.state / "gateway.json"
        self.assertEqual(destination.read_bytes(), self.source.read_bytes())
        self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
        self.assertEqual(set(receipt), {"version", "pairId", "kind", "sha256", "bytes"})
        self.assertNotIn("key", json.dumps(receipt))

    def test_fifo_is_rejected_without_waiting_for_a_writer(self):
        self.source.unlink()
        os.mkfifo(self.source, 0o600)
        with self.assertRaisesRegex(ValueError, "unsafe_staging_file"):
            read_private(self.source, 0, "0" * 64)

    def test_nonroot_ssh_user_source_is_imported_into_root_state(self):
        os.chown(self.source_dir, 1000, 1000)
        os.chown(self.source, 1000, 1000)
        self.apply(uid=1000)
        self.assertEqual((self.state / "gateway.json").stat().st_uid, 0)

    def test_changed_payload_never_overwrites_installed_secret(self):
        self.apply()
        original = (self.state / "gateway.json").read_bytes()
        value = config()
        value["mtu"] = 1400
        save_private(self.source, value)
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual((self.state / "gateway.json").read_bytes(), original)

    def test_digest_owner_permissions_and_symlinks_fail_without_publication(self):
        with self.assertRaises(ValueError):
            self.apply(digest="0" * 64)
        with self.assertRaises(ValueError):
            self.apply(uid=1000)
        os.chmod(self.source, 0o644)
        with self.assertRaises(ValueError):
            self.apply()
        os.chmod(self.source, 0o600)
        real = self.source_dir / "real"
        self.source.rename(real)
        self.source.symlink_to(real)
        with self.assertRaises(ValueError):
            self.apply()
        self.assertFalse((self.state / "gateway.json").exists())

    def test_pair_mismatch_and_exit_signing_material_are_rejected(self):
        for changes in ({"pairId": "a1223344-5566-7788-9900-aabbccddeeff"},
                        {"signingKey": "must-remain-on-exit"}):
            save_private(self.source, {**config(), **changes})
            with self.assertRaises(ValueError):
                self.apply()
            self.assertFalse((self.state / "gateway.json").exists())

    def test_host_request_is_separate_from_gateway_secret_file(self):
        save_private(self.source, request())
        self.apply(kind="request")
        self.assertTrue((self.state / "request.json").is_file())
        self.assertFalse((self.state / "gateway.json").exists())

    def test_existing_destination_symlink_and_hardlinked_source_are_not_adopted(self):
        destination = self.state / "gateway.json"
        destination.symlink_to(self.source)
        with self.assertRaises(ValueError):
            self.apply()
        destination.unlink()
        os.link(self.source, self.source_dir / "hardlink")
        with self.assertRaises(ValueError):
            self.apply()
        self.assertFalse(destination.exists())


if __name__ == "__main__":
    unittest.main()
