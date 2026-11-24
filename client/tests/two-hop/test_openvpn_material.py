import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from exit_protocol_data import private_record
from openvpn_material import initialize, validate


class OpenVpnMaterialTest(unittest.TestCase):
    def spec(self):
        return {"protocol": "amnezia-openvpn", "endpoint": "192.0.2.100",
                "port": 1194, "network": "10.200.0.0/24", "mtu": 1280, "transport": "udp"}

    def test_real_identity_private_replay_and_binding(self):
        for transport in ("udp", "tcp"):
            with self.subTest(transport=transport), tempfile.TemporaryDirectory() as directory:
                spec = self.spec()
                spec["transport"] = transport
                receipt = initialize(directory, spec, "a" * 64)
                self.assertEqual(initialize(directory, spec, "a" * 64,
                                            lambda *_: self.fail("replay generated identity")), receipt)
                material = private_record(Path(directory) / "material.json")["material"]
                self.assertIn("remote-cert-tls server", material["nativeProfile"])
                self.assertIn("dev tun\ndev-type tun\ntun-mtu 1280\ndisable-dco\n",
                              material["nativeProfile"])
                self.assertIn("remote-cert-tls client", material["serverConfig"])
                self.assertIn("keepalive 2 10\n", material["serverConfig"])
                self.assertIn("ping 2\nping-restart 10\n", material["nativeProfile"])
                self.assertNotIn("duplicate-cn", material["serverConfig"])
                self.assertNotIn("max-clients 1", material["serverConfig"])
                self.assertIn("<tls-crypt>", material["nativeProfile"])
                self.assertNotIn(material["caPrivateKey"], material["nativeProfile"])
                self.assertNotIn("PRIVATE KEY", json.dumps(receipt))
                self.assertEqual(os.stat(Path(directory) / "material.json").st_mode & 0o777, 0o600)
                self.assertFalse(list(Path(directory).glob(".openvpn-*")))
                with self.assertRaises(ValueError):
                    initialize(directory, spec, "b" * 64)

    def test_invalid_inputs_fail_before_generation(self):
        for field, value in (("transport", "udp\nplugin bad"), ("port", True),
                             ("endpoint", "host.test"), ("network", "0.0.0.0/24"),
                             ("mtu", 1500), ("protocol", "amnezia-wireguard")):
            spec = copy.deepcopy(self.spec())
            spec[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate(spec)
