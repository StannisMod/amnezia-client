import copy
import base64
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
import xray_material as xray
from exit_protocol_data import private_record


def spec():
    return {"protocol": "amnezia-xray", "endpoint": "192.0.2.10", "port": 443,
            "network": "10.200.0.0/24", "mtu": 1280, "transport": "tcp",
            "serverName": "www.googletagmanager.com", "realityTarget": "www.googletagmanager.com"}


class XrayMaterialTest(unittest.TestCase):
    def test_x25519_rfc7748_public_key_vector(self):
        private = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        public = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        encode = lambda raw: base64.urlsafe_b64encode(raw).decode().rstrip("=")
        self.assertEqual(xray._public(encode(private)), encode(public))

    def test_replay_preserves_private_identity_and_binding(self):
        with tempfile.TemporaryDirectory() as directory:
            first = xray.initialize(directory, spec(), "a" * 64)
            record = private_record(Path(directory) / "material.json")
            self.assertEqual(xray.initialize(directory, spec(), "a" * 64), first)
            self.assertEqual(private_record(Path(directory) / "material.json"), record)
            with self.assertRaises(ValueError):
                xray.initialize(directory, spec(), "b" * 64)
            material = record["material"]
            server = json.loads(material["serverConfig"])
            private = server["inbounds"][0]["streamSettings"]["realitySettings"]["privateKey"]
            self.assertNotIn(private, material["nativeProfile"])
            self.assertNotIn("privateKey", material["nativeProfile"])
            self.assertEqual(set(material), {"serverConfig", "nativeProfile", "serverAddress", "mtu"})

    def test_noncanonical_names_and_transport_overrides_rejected(self):
        xray.validate(spec() | {"realityTarget": "93.184.216.34"})
        for change in ({"transport": "udp"}, {"serverName": "https://example.com"},
                       {"serverName": "*.example.com"}, {"realityTarget": "127.0.0.1"},
                       {"realityTarget": "example.com:8443"}, {"serverName": "UPPER.example"},
                       {"sockopt": {"mark": 1}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                xray.validate(spec() | change)

    def test_listener_client_key_and_route_mutations_rejected(self):
        material = xray.create(spec())
        xray.validate_material(spec(), material)
        for part in ("nativeProfile", "serverConfig"):
            value = json.loads(material[part])
            value["routing"] = {"rules": []}
            changed = copy.deepcopy(material)
            changed[part] = json.dumps(value)
            with self.assertRaises(ValueError):
                xray.validate_material(spec(), changed)
        changed = copy.deepcopy(material)
        native = json.loads(changed["nativeProfile"])
        native["outbounds"][0]["streamSettings"]["realitySettings"]["publicKey"] = "A" * 43
        changed["nativeProfile"] = xray.canonical(native).decode()
        with self.assertRaises(ValueError):
            xray.validate_material(spec(), changed)


if __name__ == "__main__":
    unittest.main()
