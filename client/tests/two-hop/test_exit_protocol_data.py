import base64
import copy
import json
import os
from pathlib import Path
import tempfile
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))

from exit_protocol_data import (create_wireguard, initialize_wireguard, private_record, publish_record,
                                _validate_wireguard_material, validate_wireguard, protected_awg_parameters)


def spec(protocol="amnezia-wireguard"):
    return {"protocol": protocol, "endpoint": "192.0.2.100", "port": 51820,
            "network": "10.200.0.0/24", "mtu": 1420, "awg": {}}


class ExitProtocolDataTest(unittest.TestCase):
    def render(self, value):
        calls = []

        def run(arguments, data=None):
            calls.append((arguments, data))
            return base64.b64encode(bytes([len(calls)]) * 32) + b"\n"

        result = create_wireguard(value, run)
        self.assertEqual([item[0][1] for item in calls],
                         ["genkey", "pubkey", "genkey", "pubkey", "genpsk"])
        self.assertTrue(all(len(item[0]) == 2 for item in calls))
        self.assertTrue(all(item[1] is None or len(item[1]) == 45 for item in calls))
        return result

    def test_separate_keys_single_peer_psk_and_full_gateway_route(self):
        result = self.render(spec())
        self.assertEqual(result["serverAddress"], "10.200.0.1/24")
        self.assertIn("AllowedIPs = 10.200.0.2/32\n", result["serverConfig"])
        self.assertIn("Address = 10.200.0.2/32\n", result["nativeProfile"])
        self.assertIn("AllowedIPs = 0.0.0.0/0\n", result["nativeProfile"])
        self.assertIn("PresharedKey = ", result["nativeProfile"])
        self.assertNotIn("PostUp", result["serverConfig"])
        self.assertNotIn("Address =", result["serverConfig"])

    def test_awg_shared_parameters(self):
        for protocol in ("amnezia-awg", "amnezia-awg2"):
            value = spec(protocol)
            value["awg"] = {"Jc": "2", "H1": "1001"}
            result = self.render(value)
            for name, raw in value["awg"].items():
                for field in ("serverConfig", "nativeProfile"):
                    self.assertIn(f"{name} = {raw}\n", result[field])

    def test_generated_header_protection_is_private_shared_and_fresh(self):
        value = spec("amnezia-awg2")
        value["headerProtection"] = True
        value["awg"] = {"S1": "12", "S2": "68"}
        original = copy.deepcopy(value)
        results = [self.render(value), self.render(value)]
        keys = []
        for material in results:
            _validate_wireguard_material(value, material)
            fields = dict(line.split(" = ", 1) for line in material["nativeProfile"].splitlines()
                          if " = " in line)
            shared = fields["HeaderProtectionKey"]
            self.assertEqual(len(base64.b64decode(shared, validate=True)), 32)
            self.assertNotEqual(base64.b64decode(shared), bytes(32))
            self.assertIn("HeaderProtectionKey = " + shared + "\n", material["serverConfig"])
            self.assertEqual(fields["S2"], "69")  # 12+148 collides with 68+92.
            self.assertEqual(fields["S3"], "12")
            self.assertEqual(fields["S4"], "12")
            self.assertNotIn(shared, json.dumps(value))
            keys.append(shared)
        self.assertNotEqual(keys[0], keys[1])
        self.assertEqual(value, original)
        corrupted = copy.deepcopy(results[0])
        corrupted["serverConfig"] = corrupted["serverConfig"].replace(keys[0], keys[1])
        with self.assertRaises(ValueError):
            _validate_wireguard_material(value, corrupted)
        corrupted = copy.deepcopy(results[0])
        corrupted["nativeProfile"] = corrupted["nativeProfile"].replace(
            "HeaderProtectionKey = " + keys[0] + "\n", "")
        with self.assertRaises(ValueError):
            _validate_wireguard_material(value, corrupted)

    def test_header_protection_policy_types_and_padding(self):
        for protocol in ("amnezia-wireguard", "amnezia-awg"):
            value = spec(protocol)
            value["headerProtection"] = True
            with self.assertRaises(ValueError):
                validate_wireguard(value)
        for invalid in (None, 1, "true", {}, []):
            value = spec("amnezia-awg2")
            value["headerProtection"] = invalid
            with self.assertRaises(ValueError):
                validate_wireguard(value)
        shared = base64.b64encode(b"x" * 32).decode()
        for invalid in ("-1", "65535", "4294967296", "x"):
            with self.assertRaises(ValueError):
                protected_awg_parameters({"S1": invalid}, shared)
        with self.assertRaises(ValueError):
            protected_awg_parameters({}, base64.b64encode(bytes(32)).decode())
        with self.assertRaises(ValueError):
            protected_awg_parameters({"HeaderProtectionKey": shared}, shared)

    def test_generated_protection_replay_keeps_private_key_out_of_receipts(self):
        value = spec("amnezia-awg2")
        value["headerProtection"] = True
        calls = []

        def crypto(arguments, data=None):
            calls.append(arguments)
            return base64.b64encode(bytes([len(calls)]) * 32) + b"\n"

        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            receipt = initialize_wireguard(directory, value, "a" * 64, crypto)
            record = private_record(directory / "material.json")
            secret = next(line.split(" = ", 1)[1] for line in record["material"]["nativeProfile"].splitlines()
                          if line.startswith("HeaderProtectionKey = "))
            self.assertNotIn(secret, json.dumps(receipt))
            self.assertNotIn(secret, json.dumps(private_record(directory / "material-job.json")))
            replay = initialize_wireguard(directory, value, "a" * 64,
                                          lambda *args: self.fail("replay regenerated private material"))
            self.assertEqual(replay, receipt)
            self.assertEqual(private_record(directory / "material.json"), record)
            self.assertEqual((directory / "material.json").stat().st_mode & 0o777, 0o600)
            with self.assertRaises(ValueError):
                initialize_wireguard(directory, value, "b" * 64, crypto)

    def test_validation_precedes_key_generation(self):
        invalid = [
            {"protocol": "amnezia-openvpn"}, {"port": True}, {"port": 0},
            {"mtu": 9000}, {"network": "8.8.8.0/24"}, {"network": "10.200.0.1/24"},
            {"network": "10.200.0.0/31"}, {"endpoint": "10.200.0.4"},
            {"awg": {"Jc": "2"}}, {"extra": "field"},
        ]
        for change in invalid:
            value = spec()
            value.update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                create_wireguard(value, lambda *args: self.fail("generated before validation"))
        for bad in ("\nPostUp = command", "$SECRET", "x#comment", "", 2):
            value = spec("amnezia-awg2")
            value["awg"] = {"Jc": bad}
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                create_wireguard(value, lambda *args: self.fail("generated before validation"))
        value = spec("amnezia-awg2")
        value["awg"] = {name: "1" * 4096 for name in ("I1", "I2", "I3", "I4", "I5")}
        with self.assertRaises(ValueError):
            create_wireguard(value, lambda *args: self.fail("generated oversized material"))

    def test_bad_generated_key_rejected(self):
        value = copy.deepcopy(spec())
        with self.assertRaises(ValueError):
            create_wireguard(value, lambda *args: b"not-a-key\n")

    def initialize(self, directory):
        calls = []

        def run(arguments, data=None):
            journal = private_record(directory / "material-job.json")
            self.assertFalse(journal["complete"])
            calls.append(arguments)
            return base64.b64encode(bytes([len(calls)]) * 32) + b"\n"

        return initialize_wireguard(directory, spec(), "a" * 64, run)

    def test_persisted_before_crypto_stable_replay_and_public_receipt(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            receipt = self.initialize(directory)
            record = private_record(directory / "material.json")
            for path in directory.iterdir():
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(set(receipt), {"version", "binding", "complete", "materialDigest"})
            self.assertNotIn("PrivateKey", json.dumps(receipt))
            replay = initialize_wireguard(directory, spec(), "a" * 64,
                lambda *args: self.fail("regenerated completed keys"))
            self.assertEqual(receipt, replay)
            self.assertEqual(record, private_record(directory / "material.json"))
            # Simulate loss after private publication but before complete ack.
            journal = private_record(directory / "material-job.json")
            journal.update(complete=False, materialDigest=None)
            publish_record(directory / "material-job.json", journal)
            self.assertEqual(receipt, initialize_wireguard(directory, spec(), "a" * 64,
                lambda *args: self.fail("regenerated pending published keys")))

    def test_completed_key_loss_conflict_and_corruption_fail_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.initialize(directory)
            for changed in ("b" * 64,):
                with self.assertRaises(ValueError):
                    initialize_wireguard(directory, spec(), changed)
            changed = spec()
            changed["port"] += 1
            with self.assertRaises(ValueError):
                initialize_wireguard(directory, changed, "a" * 64)
            material = private_record(directory / "material.json")
            material["material"]["serverConfig"] += "# changed\n"
            publish_record(directory / "material.json", material)
            with self.assertRaises(ValueError):
                initialize_wireguard(directory, spec(), "a" * 64)
            (directory / "material.json").unlink()
            with self.assertRaises(ValueError):
                initialize_wireguard(directory, spec(), "a" * 64,
                    lambda *args: self.fail("regenerated lost completed keys"))

    def test_unsafe_material_file_and_orphan_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.initialize(directory)
            (directory / "material.json").chmod(0o644)
            with self.assertRaises(ValueError):
                initialize_wireguard(directory, spec(), "a" * 64)
            (directory / "material.json").chmod(0o600)
            (directory / "material-job.json").unlink()
            with self.assertRaises(ValueError):
                initialize_wireguard(directory, spec(), "a" * 64)

    def test_generation_failure_remains_pending_and_can_retry(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            with self.assertRaises(ValueError):
                initialize_wireguard(directory, spec(), "a" * 64, lambda *args: b"invalid")
            self.assertFalse(private_record(directory / "material-job.json")["complete"])
            self.assertFalse((directory / "material.json").exists())
            self.assertTrue(self.initialize(directory)["complete"])

    def test_hardlinked_and_symlinked_records_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.initialize(directory)
            path = directory / "material.json"
            alias = directory / "alias"
            os.link(path, alias)
            with self.assertRaises(ValueError):
                initialize_wireguard(directory, spec(), "a" * 64)
            path.unlink()
            path.symlink_to(alias)
            with self.assertRaises(OSError):
                initialize_wireguard(directory, spec(), "a" * 64)


if __name__ == "__main__":
    unittest.main()
