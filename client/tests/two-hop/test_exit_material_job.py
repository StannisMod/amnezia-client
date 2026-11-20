import base64
import json
import os
from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))

from exit_material_job import ExitMaterialJob, validate
from exit_protocol_data import initialize_wireguard
from gateway_runtime import private_json, save_private
from test_exit_protocol_data import spec


@unittest.skipUnless(os.geteuid() == 0, "private root state fixture")
class ExitMaterialJobTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.request = {
            "version": 1, "pairId": "11223344-5566-7788-9900-aabbccddeeff",
            "operationId": "a1223344-5566-7788-9900-aabbccddeeff", "revision": "2",
            "role": "exit", "topologyDigest": "0" * 64, "workerBundle": "c" * 64,
            "sourceDigest": "a" * 64, "imageId": "sha256:" + "b" * 64,
            "protocolSpec": spec(),
        }
        _, identity = validate(self.request)
        save_private(self.directory / "exit-identity-job.json",
                     {"request": identity, "complete": True, "publicKey": "public-pin"})
        self.identity = patch("exit_material_job.ExitIdentityJob.run_once", return_value={})
        self.recheck = self.identity.start()
        self.addCleanup(self.identity.stop)
        test = self

        class Docker:
            fail = False
            runs = 0

            def call(self, args):
                self.runs += 1
                self.args = args
                journal = private_json(test.directory / "exit-material-job.json")
                assert journal["request"] == test.request
                if self.fail:
                    raise RuntimeError("lost_container_reply")
                count = []

                def keys(arguments, data=None):
                    count.append(arguments)
                    return base64.b64encode(bytes([len(count)]) * 32) + b"\n"

                receipt = initialize_wireguard(test.directory / "exit-material",
                    test.request["protocolSpec"], validate(test.request)[0], keys)
                return json.dumps(receipt).encode()

        self.docker = Docker()
        self.job = ExitMaterialJob(self.directory, self.docker)

    def test_private_generation_public_receipt_and_stable_replay(self):
        receipt = self.job.run_once(self.request)
        self.assertTrue(receipt["complete"])
        self.assertNotIn("PrivateKey", json.dumps(receipt))
        self.assertEqual(self.job.run_once(self.request), receipt)
        self.assertEqual(self.recheck.call_count, 2)
        self.assertIn("--read-only", self.docker.args)
        self.assertIn("--cap-drop", self.docker.args)
        self.assertNotIn("PrivateKey", " ".join(self.docker.args))

    def test_lost_reply_is_pending_and_retryable(self):
        self.docker.fail = True
        with self.assertRaises(RuntimeError):
            self.job.run_once(self.request)
        self.assertFalse(private_json(self.directory / "exit-material-job.json")["complete"])
        self.docker.fail = False
        self.assertTrue(self.job.run_once(self.request)["complete"])

    def test_complete_key_loss_does_not_call_container(self):
        self.job.run_once(self.request)
        (self.directory / "exit-material/material.json").unlink()
        with self.assertRaises(ValueError):
            self.job.run_once(self.request)
        self.assertEqual(self.docker.runs, 1)

    def test_pending_identity_and_conflicting_spec_rejected(self):
        self.job.run_once(self.request)
        changed = {**self.request, "protocolSpec": {**spec(), "port": 51821}}
        with self.assertRaises(ValueError):
            self.job.run_once(changed)
        identity = private_json(self.directory / "exit-identity-job.json")
        identity["complete"] = False
        save_private(self.directory / "exit-identity-job.json", identity)
        with self.assertRaises(ValueError):
            self.job.run_once(self.request)

    def test_header_protection_key_cannot_enter_public_request(self):
        request = {**self.request, "protocolSpec": {
            **spec("amnezia-awg2"), "awg": {"HeaderProtectionKey": "private-option"},
        }}
        with self.assertRaises(ValueError):
            validate(request)
