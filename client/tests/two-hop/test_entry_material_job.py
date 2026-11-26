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
from gateway_runtime import save_private
from openvpn_material import initialize as initialize_openvpn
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
            "sourceDigest": "a" * 64, "imageId": "sha256:" + "b" * 64,
            "protocolSpec": getattr(self, "protocol_spec", None) or spec(),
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
            lose_reply = False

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
                if test.request["protocolSpec"]["protocol"] == "amnezia-xray":
                    from xray_material import initialize as initialize_xray
                    assert any("from xray_material import initialize as initialize_protocol;" in arg
                               for arg in arguments)
                    result = initialize_xray(test.directory / "entry-material",
                        test.request["protocolSpec"], validate(test.request)[0])
                elif test.request["protocolSpec"]["protocol"] == "amnezia-ssxray":
                    from exit_protocol_data import initialize_shadowsocks
                    result = initialize_shadowsocks(test.directory / "entry-material",
                        test.request["protocolSpec"], validate(test.request)[0])
                elif test.request["protocolSpec"]["protocol"] == "amnezia-openvpn":
                    assert any("from openvpn_material import initialize as initialize_protocol;" in arg
                               for arg in arguments)
                    result = initialize_openvpn(test.directory / "entry-material",
                        test.request["protocolSpec"], validate(test.request)[0])
                else:
                    result = initialize_wireguard(test.directory / "entry-material",
                        test.request["protocolSpec"], validate(test.request)[0], key)
                if self.lose_reply:
                    raise RuntimeError("lost_material_reply_after_generation")
                return json.dumps(result).encode()
        self.docker = Docker()
        self.job = EntryMaterialJob(self.directory, self.docker)

    def test_generated_awg_header_secret_never_enters_public_request_or_receipt(self):
        self.request["protocolSpec"] = spec("amnezia-awg2") | {"headerProtection": True}
        receipt = self.job.run_once(self.request)
        before = (self.directory / "entry-material/material.json").read_bytes()
        record = private_record(self.directory / "entry-material/material.json")
        secret = next(line.split(" = ", 1)[1] for line in record["material"]["nativeProfile"].splitlines()
                      if line.startswith("HeaderProtectionKey = "))
        self.assertNotIn(secret, json.dumps(self.request))
        self.assertNotIn(secret, json.dumps(receipt))
        self.assertNotIn(secret, " ".join(self.docker.arguments))
        self.assertNotIn(secret, json.dumps(private_record(self.directory / "entry-material-job.json")))
        self.assertEqual(self.job.run_once(self.request), receipt)
        self.assertEqual(before, (self.directory / "entry-material/material.json").read_bytes())
        with self.assertRaises(ValueError):
            self.job.export_client(self.request, 0)

    def test_stopped_entry_cannot_regenerate_material_from_old_request(self):
        save_private(self.directory / "private-export-removal.json",
                     {"version": 1, "pairId": self.request["pairId"]})
        with self.assertRaisesRegex(ValueError, "private_inputs_already_stopped"):
            self.job.run_once(self.request)
        self.assertEqual(self.docker.runs, 0)
        self.assertFalse((self.directory / "entry-material").exists())

    def test_private_cleanup_lock_blocks_material_effects_without_changing_journal(self):
        from import_staged import begin_private_effect
        fd = begin_private_effect(self.directory)
        try:
            with self.assertRaises(BlockingIOError):
                self.job.run_once(self.request)
            self.assertEqual(self.docker.runs, 0)
            self.assertFalse((self.directory / "entry-material-job.json").exists())
        finally:
            os.close(fd)

    def test_xray_private_entry_replay_without_export_authority(self):
        from test_xray_material import spec as xray_spec
        self.request["protocolSpec"] = xray_spec()
        receipt = self.job.run_once(self.request)
        before = (self.directory / "entry-material/material.json").read_bytes()
        self.assertEqual(receipt, self.job.run_once(self.request))
        self.assertEqual(before, (self.directory / "entry-material/material.json").read_bytes())
        private = json.loads(private_record(self.directory / "entry-material/material.json")
                             ["material"]["serverConfig"])["inbounds"][0]["streamSettings"]["realitySettings"]["privateKey"]
        self.assertNotIn(private, json.dumps(receipt))
        self.assertNotIn(private, " ".join(self.docker.arguments))
        with self.assertRaises(ValueError):
            self.job.export_client(self.request, 0)

    def test_shadowsocks_private_entry_replay_without_export_authority(self):
        self.request["protocolSpec"] = {
            "protocol": "amnezia-ssxray", "endpoint": "192.0.2.2", "port": 443,
            "network": "10.201.0.0/24", "mtu": 1280, "transport": "tcp+udp"}
        receipt = self.job.run_once(self.request)
        before = (self.directory / "entry-material/material.json").read_bytes()
        self.assertEqual(receipt, self.job.run_once(self.request))
        self.assertEqual(before, (self.directory / "entry-material/material.json").read_bytes())
        self.assertIn("initialize_shadowsocks", " ".join(self.docker.arguments))
        password = json.loads(private_record(self.directory / "entry-material/material.json")["material"]["nativeProfile"])["outbounds"][0]["settings"]["servers"][0]["password"]
        self.assertNotIn(password, json.dumps(receipt))
        self.assertNotIn(password, " ".join(self.docker.arguments))
        with self.assertRaises(ValueError):
            self.job.export_client(self.request, 0)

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

    def test_openvpn_private_generation_lost_reply_replay_and_no_export(self):
        self.request["protocolSpec"] = {
            "protocol": "amnezia-openvpn", "endpoint": "192.0.2.100",
            "port": 1194, "network": "10.201.0.0/24", "mtu": 1280, "transport": "tcp",
        }
        self.docker.lose_reply = True
        with self.assertRaisesRegex(RuntimeError, "after_generation"):
            self.job.run_once(self.request)
        path = self.directory / "entry-material/material.json"
        before = path.read_bytes()
        self.assertFalse(private_record(self.directory / "entry-material-job.json")["complete"])
        self.docker.lose_reply = False
        with patch("openvpn_material.create", side_effect=AssertionError("regenerated identity")):
            receipt = self.job.run_once(self.request)
            self.assertEqual(self.job.run_once(self.request), receipt)
        self.assertTrue(receipt["complete"])
        self.assertEqual(path.read_bytes(), before)
        material = private_record(path)["material"]
        for secret in ("caPrivateKey", "nativeProfile", "serverConfig"):
            self.assertNotIn(material[secret], json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "requires_activation"):
            self.job.export_client(self.request, 0)
        path.unlink()
        runs = self.docker.runs
        with self.assertRaises(ValueError):
            self.job.run_once(self.request)
        self.assertEqual(self.docker.runs, runs)

    def test_openvpn_invalid_public_request_rejected(self):
        valid = {"protocol": "amnezia-openvpn", "endpoint": "192.0.2.100",
                 "port": 1194, "network": "10.201.0.0/24", "mtu": 1280, "transport": "udp"}
        for field, value in (("transport", "tcp\nplugin bad"), ("port", True),
                             ("network", "0.0.0.0/24"), ("caPrivateKey", "secret")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate({**self.request, "protocolSpec": {**valid, field: value}})


if __name__ == "__main__":
    unittest.main()
