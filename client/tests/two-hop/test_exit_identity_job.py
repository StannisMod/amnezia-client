import base64
import json
import os
from pathlib import Path
import tempfile
import unittest
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))

from exit_identity_job import ExitIdentityJob
from gateway_runtime import private_json, save_private
from image_job import REQUEST_FIELDS, SOURCE_LABEL

PAIR = "11223344-5566-7788-9900-aabbccddeeff"
PIN = base64.b64encode(b"p" * 32).decode()


@unittest.skipUnless(os.geteuid() == 0, "private root state fixture")
class ExitIdentityJobTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.request = {"version": 1, "pairId": PAIR, "operationId": "a1223344-5566-7788-9900-aabbccddeeff",
                        "revision": "2", "role": "exit", "topologyDigest": "0" * 64,
                        "workerBundle": "c" * 64, "sourceDigest": "a" * 64,
                        "imageId": "sha256:" + "b" * 64}
        self.image_job()
        test = self
        class Docker:
            runs = 0
            fail = False
            pin = PIN
            source = test.request["sourceDigest"]
            def call(self, args):
                if args[:2] == ["image", "inspect"]:
                    return json.dumps([{"Id": test.request["imageId"],
                                        "Config": {"Labels": {SOURCE_LABEL: self.source}}}]).encode()
                self.runs += 1
                self.args = args
                stored = private_json(test.directory / "exit-identity-job.json")
                assert stored["request"] == test.request
                identity = test.directory / "exit-identity/identity.json"
                if not identity.exists():
                    save_private(identity, {"syntheticSecret": "PRIVATE-EXIT-ONLY"})
                if self.fail:
                    raise RuntimeError("lost_initialization_reply")
                return json.dumps({"version": 1, "pairId": PAIR, "publicKey": self.pin}).encode()
        self.docker = Docker()
        self.job = ExitIdentityJob(self.directory, self.docker)

    def image_job(self, **changes):
        image_request = {field: self.request[field] for field in REQUEST_FIELDS}
        save_private(self.directory / "image-job.json", {
            "request": image_request, "complete": True, "failed": False,
            "imageId": self.request["imageId"], **changes,
        })

    def test_pending_precedes_crypto_and_exact_retry_preserves_pin_without_secret_argv(self):
        first = self.job.run_once(self.request)
        self.assertEqual(first, self.job.run_once(self.request))
        self.assertEqual(first["publicKey"], PIN)
        self.assertNotIn("PRIVATE-EXIT-ONLY", json.dumps(first))
        self.assertNotIn("PRIVATE-EXIT-ONLY", str(self.docker.args))
        self.assertNotIn("signingKey", json.dumps(first))
        self.assertIn("--network", self.docker.args)
        self.assertIn("none", self.docker.args)
        self.assertIn("--cap-drop", self.docker.args)
        self.assertTrue(private_json(self.directory / "exit-identity-job.json")["complete"])

    def test_stopped_role_cannot_regenerate_identity_from_old_public_request(self):
        save_private(self.directory / "private-export-removal.json", {"version": 1, "pairId": PAIR})
        with self.assertRaisesRegex(ValueError, "private_inputs_already_stopped"):
            self.job.run_once(self.request)
        self.assertEqual(self.docker.runs, 0)
        self.assertFalse((self.directory / "exit-identity").exists())

    def test_lost_reply_leaves_pending_and_retry_does_not_replace_private_state(self):
        self.docker.fail = True
        with self.assertRaises(RuntimeError):
            self.job.run_once(self.request)
        self.assertFalse(private_json(self.directory / "exit-identity-job.json")["complete"])
        identity = self.directory / "exit-identity/identity.json"
        original = identity.read_bytes()
        self.docker.fail = False
        self.assertEqual(self.job.run_once(self.request)["publicKey"], PIN)
        self.assertEqual(identity.read_bytes(), original)

    def test_completed_missing_identity_is_not_regenerated(self):
        self.job.run_once(self.request)
        (self.directory / "exit-identity/identity.json").unlink()
        with self.assertRaises(ValueError):
            self.job.run_once(self.request)
        self.assertEqual(self.docker.runs, 1)

    def test_changed_pin_is_rejected_without_replacing_receipt(self):
        first = self.job.run_once(self.request)
        self.docker.pin = base64.b64encode(b"q" * 32).decode()
        with self.assertRaises(ValueError):
            self.job.run_once(self.request)
        self.assertEqual(private_json(self.directory / "exit-identity-job.json")["publicKey"], first["publicKey"])

    def test_unfinished_or_foreign_image_prevents_identity_effects(self):
        self.image_job(complete=False, imageId=None)
        with self.assertRaises(ValueError):
            self.job.run_once(self.request)
        self.assertFalse((self.directory / "exit-identity").exists())
        self.image_job()
        self.docker.source = "d" * 64
        with self.assertRaises(ValueError):
            self.job.run_once(self.request)
        self.assertFalse((self.directory / "exit-identity").exists())
        self.assertEqual(self.docker.runs, 0)

    def test_symlink_or_hardlink_identity_is_rejected_before_native_helper(self):
        directory = self.directory / "exit-identity"
        directory.mkdir(mode=0o700)
        target = self.directory / "other-private-file"
        save_private(target, {"sentinel": True})
        identity = directory / "identity.json"
        for kind in ("symlink", "hardlink"):
            if kind == "symlink":
                identity.symlink_to(target)
            else:
                os.link(target, identity)
            with self.assertRaises(ValueError):
                self.job.run_once(self.request)
            identity.unlink()
        self.assertEqual(self.docker.runs, 0)

    def test_conflicting_or_corrupt_journal_fails_closed(self):
        self.job.run_once(self.request)
        save_private(self.directory / "exit-identity-job.json", {"unexpected": True})
        with self.assertRaises(ValueError):
            self.job.run_once(self.request)
        self.assertEqual(self.docker.runs, 1)
