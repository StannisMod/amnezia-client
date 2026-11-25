import base64
import json
import os
import pwd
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

                if test.request["protocolSpec"]["protocol"] == "amnezia-ssxray":
                    from exit_protocol_data import initialize_shadowsocks
                    receipt = initialize_shadowsocks(test.directory / "exit-material",
                        test.request["protocolSpec"], validate(test.request)[0])
                elif test.request["protocolSpec"]["protocol"] == "amnezia-openvpn":
                    from openvpn_material import initialize
                    receipt = initialize(test.directory / "exit-material",
                                         test.request["protocolSpec"], validate(test.request)[0])
                else:
                    receipt = initialize_wireguard(test.directory / "exit-material",
                        test.request["protocolSpec"], validate(test.request)[0], keys)
                return json.dumps(receipt).encode()

        self.docker = Docker()
        self.job = ExitMaterialJob(self.directory, self.docker)

    def test_shadowsocks_dispatch_private_receipt_and_replay(self):
        self.request["protocolSpec"] = {
            "protocol": "amnezia-ssxray", "endpoint": "192.0.2.2",
            "port": 443, "network": "10.200.0.0/24", "mtu": 1280, "transport": "tcp+udp"}
        receipt = self.job.run_once(self.request)
        self.assertEqual(receipt, self.job.run_once(self.request))
        self.assertIn("initialize_shadowsocks", " ".join(self.docker.args))
        record = private_json(self.directory / "exit-material/material.json")
        password = json.loads(record["material"]["nativeProfile"])["outbounds"][0]["settings"]["servers"][0]["password"]
        self.assertNotIn(password, json.dumps(receipt))
        self.assertNotIn(password, " ".join(self.docker.args))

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

    def export(self, uid=0):
        identity = self.directory / "exit-identity"
        identity.mkdir(mode=0o700, exist_ok=True)
        save_private(identity / "identity.json", {
            "adminKey": base64.b64encode(b"a" * 32).decode(),
            "signingKey": "EXIT-ONLY-SIGNING-KEY",
        })
        return self.job.export_client(self.request, uid, self.directory / "exports")

    def test_export_contains_only_service_client_and_admin_key(self):
        receipt = self.export()
        path = Path(receipt["path"])
        snapshot = json.loads(path.read_bytes())
        self.assertEqual(set(snapshot), {
            "version", "pairId", "requestDigest", "materialDigest", "protocol", "nativeProfile", "adminKey",
        })
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
        self.assertNotIn("PrivateKey", json.dumps(receipt))
        self.assertNotIn("adminKey", json.dumps(receipt))
        self.assertNotIn("signingKey", snapshot)
        self.assertNotIn("serverConfig", snapshot)
        self.assertEqual(self.export(), receipt)

    def test_openvpn_export_keeps_ca_and_server_identity_on_exit(self):
        self.request["protocolSpec"] = {
            "protocol": "amnezia-openvpn", "endpoint": "192.0.2.100", "port": 1194,
            "network": "10.200.0.0/24", "mtu": 1280, "transport": "tcp"}
        receipt = self.export()
        snapshot = json.loads(Path(receipt["path"]).read_bytes())
        material = private_json(self.directory / "exit-material/material.json")["material"]
        self.assertEqual(snapshot["protocol"], "amnezia-openvpn")
        self.assertIn("proto tcp4-client", snapshot["nativeProfile"])
        self.assertNotIn(material["caPrivateKey"], json.dumps(snapshot))
        self.assertNotIn(material["serverConfig"], json.dumps(snapshot))
        self.assertNotIn("signingKey", snapshot)
        self.assertEqual(self.export(), receipt)
        self.assertIn("from openvpn_material import initialize", self.docker.args[-3])

    def test_export_recovers_root_owned_partial_but_not_handed_off_snapshot(self):
        receipt = self.export()
        path = Path(receipt["path"])
        path.write_bytes(b"interrupted")
        self.assertEqual(self.export(), receipt)
        uid = pwd.getpwnam("nobody").pw_uid
        handed_off = self.export(uid)
        handed_path = Path(handed_off["path"])
        self.assertEqual(handed_path.stat().st_uid, uid)
        self.assertEqual(handed_path.parent.stat().st_uid, uid)
        self.assertEqual(self.export(uid), handed_off)
        handed_path.unlink()
        with self.assertRaises(ValueError):
            self.export(uid)

    def test_export_rejects_symlink_and_hardlinked_file(self):
        receipt = self.export()
        path = Path(receipt["path"])
        alias = self.directory / "alias"
        os.link(path, alias)
        with self.assertRaises(ValueError):
            self.export()
        path.unlink()
        path.symlink_to(alias)
        with self.assertRaises(OSError):
            self.export()

    def test_narrow_export_cleanup_and_reexport_use_same_material(self):
        receipt = self.export()
        path = Path(receipt["path"])
        material = (self.directory / "exit-material/material.json").read_bytes()
        root = self.directory / "exports"
        with self.assertRaises(ValueError):
            self.job.clean_export(self.request, 0, "0" * 64, root)
        self.assertTrue(path.exists())
        extra = path.parent / "unrelated"
        extra.write_bytes(b"user-data")
        with self.assertRaises(ValueError):
            self.job.clean_export(self.request, 0, receipt["sha256"], root)
        self.assertEqual(extra.read_bytes(), b"user-data")
        extra.unlink()
        cleaned = self.job.clean_export(self.request, 0, receipt["sha256"], root)
        self.assertTrue(cleaned["cleaned"])
        self.assertFalse(path.parent.exists())
        self.assertEqual(self.job.clean_export(self.request, 0, receipt["sha256"], root), cleaned)
        self.assertEqual(self.export(), receipt)
        self.assertEqual((self.directory / "exit-material/material.json").read_bytes(), material)
