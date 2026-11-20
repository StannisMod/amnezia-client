import base64
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from entry_material_job import EntryMaterialJob, validate
from exit_protocol_data import initialize_wireguard, private_record
from image_job import REQUEST_FIELDS, SOURCE_LABEL
from test_exit_protocol_data import spec


@unittest.skipUnless(os.geteuid() == 0, "private root material fixture")
class EntryMaterialJobTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.request = {
            "version": 1, "pairId": "11223344-5566-7788-9900-aabbccddeeff",
            "operationId": "a1223344-5566-7788-9900-aabbccddeeff", "revision": "3",
            "role": "entry", "topologyDigest": "0" * 64, "workerBundle": "c" * 64,
            "sourceDigest": "a" * 64, "imageId": "sha256:" + "b" * 64, "protocolSpec": spec(),
        }
        image = {field: self.request[field] for field in REQUEST_FIELDS}
        image.update(complete=True, failed=False, imageId=self.request["imageId"])
        status = patch("entry_material_job.ImageJob.status", return_value=image)
        status.start()
        self.addCleanup(status.stop)
        test = self

        class Docker:
            fail = False
            source = "a" * 64
            runs = 0

            def call(self, arguments):
                if arguments[:2] == ["image", "inspect"]:
                    return json.dumps([{"Id": test.request["imageId"],
                        "Config": {"Labels": {SOURCE_LABEL: self.source}}}]).encode()
                self.runs += 1
                self.arguments = arguments
                assert private_record(test.directory / "entry-material-job.json")["request"] == test.request
                if self.fail:
                    raise RuntimeError("lost_material_reply")
                count = []
                def key(*_args):
                    count.append(1)
                    return base64.b64encode(bytes([len(count)]) * 32) + b"\n"
                result = initialize_wireguard(test.directory / "entry-material",
                    test.request["protocolSpec"], validate(test.request)[0], key)
                return json.dumps(result).encode()
        self.docker = Docker()
        self.job = EntryMaterialJob(self.directory, self.docker)

    def test_pending_before_keys_stable_replay_no_profile_authority(self):
        receipt = self.job.run_once(self.request)
        self.assertTrue(receipt["complete"])
        before = (self.directory / "entry-material/material.json").read_bytes()
        self.assertEqual(self.job.run_once(self.request), receipt)
        self.assertEqual(before, (self.directory / "entry-material/material.json").read_bytes())
        self.assertNotIn("PrivateKey", json.dumps(receipt))
        self.assertIn("--network", self.docker.arguments)
        self.assertIn("--read-only", self.docker.arguments)
        with self.assertRaises(ValueError):
            self.job.export_client(self.request, 0)

    def test_lost_reply_pending_then_recovery(self):
        self.docker.fail = True
        with self.assertRaises(RuntimeError):
            self.job.run_once(self.request)
        self.assertFalse(private_record(self.directory / "entry-material-job.json")["complete"])
        self.docker.fail = False
        self.assertTrue(self.job.run_once(self.request)["complete"])

    def test_completed_key_loss_refuses_generation(self):
        self.job.run_once(self.request)
        runs = self.docker.runs
        (self.directory / "entry-material/material.json").unlink()
        with self.assertRaises(ValueError):
            self.job.run_once(self.request)
        self.assertEqual(self.docker.runs, runs)

    def test_source_change_and_role_change_refused(self):
        self.docker.source = "e" * 64
        with self.assertRaises(ValueError):
            self.job.run_once(self.request)
        self.assertEqual(self.docker.runs, 0)
        with self.assertRaises(ValueError):
            validate({**self.request, "role": "exit"})


if __name__ == "__main__":
    unittest.main()
