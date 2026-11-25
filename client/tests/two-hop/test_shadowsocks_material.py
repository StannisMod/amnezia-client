"""Private material/journal checks, not installed proxy/runtime acceptance."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts" / "two_hop"))
from exit_protocol_data import initialize_shadowsocks, private_record, validate_shadowsocks


class ShadowsocksMaterialTest(unittest.TestCase):
    def spec(self):
        return {"protocol": "amnezia-ssxray", "endpoint": "192.0.2.2",
                "port": 443, "network": "10.200.0.0/24", "mtu": 1280,
                "transport": "tcp+udp"}

    def test_private_replay_binding_and_no_secret_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            receipt = initialize_shadowsocks(directory, self.spec(), "a" * 64)
            record = private_record(Path(directory) / "material.json")
            password = json.loads(record["material"]["nativeProfile"])["outbounds"][0]["settings"]["servers"][0]["password"]
            self.assertNotIn(password, json.dumps(receipt))
            self.assertEqual(receipt, initialize_shadowsocks(directory, self.spec(), "a" * 64))
            self.assertEqual(os.stat(Path(directory) / "material.json").st_mode & 0o777, 0o600)
            with self.assertRaises(ValueError):
                initialize_shadowsocks(directory, self.spec(), "b" * 64)

    def test_rejects_ambiguous_or_noncanonical_public_input(self):
        for changes in ({"transport": "tcp"}, {"endpoint": "localhost"}, {"port": True},
                        {"network": "10.200.0.1/24"}, {"password": "public-secret"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate_shadowsocks(self.spec() | changes)


if __name__ == "__main__":
    unittest.main()
