import base64
import copy
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))

from exit_protocol_data import canonical, create_wireguard
from exit_runtime import Spec, serve
from test_exit_protocol_data import spec as protocol_spec

PAIR = "11223344-5566-7788-9900-aabbccddeeff"


class ExitRuntimeTest(unittest.TestCase):
    def setUp(self):
        count = []
        def keys(*_):
            count.append(1)
            return base64.b64encode(bytes([len(count)]) * 32) + b"\n"
        spec = protocol_spec()
        self.material = {"version": 1, "binding": "a" * 64, "spec": spec,
                         "material": create_wireguard(spec, keys)}
        self.config = {
            "version": 1, "pairId": PAIR, "binding": "a" * 64,
            "materialDigest": hashlib.sha256(canonical(self.material)).hexdigest(),
            "publicKey": base64.b64encode(b"p" * 32).decode(), "wan": "eth0",
            "health": {"address": "172.30.255.1", "adminPort": 62000, "clientPort": 62001,
                       "resolvers": ["1.1.1.1"]},
        }

    def test_exact_peer_forwarding_private_health_and_ipv6_block(self):
        spec = Spec(self.config, self.material)
        policy = spec.policy()
        self.assertIn('iifname "exitwg" oifname "eth0" ip saddr 10.200.0.2 accept', policy)
        self.assertIn('iifname "exitwg" ip daddr 172.30.255.1', policy)
        self.assertIn("62000, 62001", policy)
        self.assertIn("meta nfproto ipv6 drop", policy)
        self.assertIn("169.254.0.0/16", policy)
        self.assertIn("masquerade", policy)
        self.assertNotIn("flush ruleset", policy)
        self.assertNotIn("PrivateKey", policy)

    def test_shadowsocks_bound_runtime_has_no_fabricated_tunnel(self):
        from exit_protocol_data import create_shadowsocks
        protocol = {"protocol": "amnezia-ssxray", "endpoint": "192.0.2.2",
                    "port": 443, "network": "10.200.0.0/24", "mtu": 1280,
                    "transport": "tcp+udp"}
        material = {"version": 1, "binding": "a" * 64, "spec": protocol,
                    "material": create_shadowsocks(protocol)}
        config = {**self.config, "materialDigest": hashlib.sha256(canonical(material)).hexdigest()}
        spec = Spec(config, material)
        self.assertTrue(spec.proxy)
        self.assertIsNone(spec.tunnel)
        self.assertEqual(spec.binary, "xray")
        import json
        rules = json.loads(spec.server_config())["outbounds"][0]["settings"]["finalRules"]
        self.assertEqual(rules, [
            {"action": "allow", "network": "tcp,udp", "ip": ["172.30.255.1/32"], "port": "62000,62001"},
            {"action": "allow", "network": "tcp,udp", "ip": ["1.1.1.1/32"], "port": "53"},
        ])
        from types import SimpleNamespace
        from exit_protocol_data import publish_bytes
        from exit_runtime import _serve
        def command(argv, *args, **kwargs):
            if "--initialize-identity" in argv:
                return SimpleNamespace(stdout=json.dumps({"publicKey": spec.pin}).encode())
            if argv[:3] == ["nft", "list", "table"]:
                return SimpleNamespace(returncode=1)
            if argv[:4] == ["ip", "-j", "-4", "addr"]:
                return SimpleNamespace(stdout=b"[]")
            if argv[:2] == ["nft", "-f"]:
                raise RuntimeError("reached_policy_after_restart_validation")
            return SimpleNamespace(returncode=0)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            identity = {"pairId": spec.pair, "adminKey": "fixture", "signingKey": "fixture"}
            publish_bytes(path / "server.conf", spec.server_config().encode())
            with patch.dict(os.environ, {"AMNEZIA_TWO_HOP_EXIT_NAMESPACE": spec.pair}), \
                    patch("exit_runtime.private_record", return_value=identity), \
                    patch("exit_runtime.signal.signal"), patch("exit_runtime.run", side_effect=command):
                with self.assertRaisesRegex(RuntimeError, "reached_policy_after_restart_validation"):
                    _serve(spec, path / "identity.json", path)
                publish_bytes(path / "server.conf", spec.data["serverConfig"].encode())
                with self.assertRaisesRegex(ValueError, "private_file_conflict"):
                    _serve(spec, path / "identity.json", path)
        policy = spec.policy()
        self.assertIn('iifname "eth0" meta l4proto { tcp, udp } th dport 443 accept', policy)
        self.assertIn("policy drop", policy)
        self.assertNotIn("masquerade", policy)
        self.assertNotIn("exitwg", policy)
        self.assertIn("169.254.0.0/16", policy)
        self.assertIn("meta nfproto ipv6 drop", policy)
        material["material"]["serverConfig"] += " "
        with self.assertRaises(ValueError):
            Spec(config, material)

    def test_modified_material_and_binding_rejected(self):
        value = copy.deepcopy(self.material)
        value["material"]["serverConfig"] += "# changed"
        with self.assertRaises(ValueError):
            Spec(self.config, value)
        config = {**self.config, "binding": "b" * 64}
        with self.assertRaises(ValueError):
            Spec(config, self.material)

    def test_openvpn_transport_policy_and_bound_material(self):
        from openvpn_material import initialize
        from exit_protocol_data import private_record
        for transport in ("udp", "tcp"):
            with self.subTest(transport=transport), tempfile.TemporaryDirectory() as directory:
                protocol = {"protocol": "amnezia-openvpn", "endpoint": "192.0.2.100",
                            "port": 1194, "network": "10.200.0.0/24", "mtu": 1280,
                            "transport": transport}
                receipt = initialize(directory, protocol, "a" * 64)
                material = private_record(Path(directory) / "material.json")
                config = {**self.config, "materialDigest": receipt["materialDigest"]}
                spec = Spec(config, material)
                self.assertEqual(spec.tunnel, "exitovpn")
                policy = spec.policy()
                self.assertIn(f"{transport} dport 1194 accept", policy)
                other = "tcp" if transport == "udp" else "udp"
                self.assertNotIn(f"{other} dport 1194 accept", policy)
                self.assertIn('iifname "exitovpn" oifname "eth0" ip saddr 10.200.0.2 accept', policy)
                self.assertIn("meta nfproto ipv6 drop", policy)
                material["material"]["mtu"] = 1420
                with self.assertRaises(ValueError):
                    Spec(config, material)

    def test_untrusted_network_and_health_options_rejected(self):
        for changes in (
            {"wan": "eth0;command"}, {"wan": "lo"}, {"publicKey": "invalid"},
            {"health": {**self.config["health"], "address": "10.200.0.1"}},
            {"health": {**self.config["health"], "adminPort": True}},
            {"health": {**self.config["health"], "clientPort": 51820}},
            {"health": {**self.config["health"], "resolvers": ["127.0.0.1"]}},
            {"extra": "field"},
        ):
            with self.subTest(changes=changes), self.assertRaises((ValueError, TypeError)):
                Spec({**self.config, **changes}, self.material)

    def test_namespace_marker_required_before_network_effects(self):
        spec = Spec(self.config, self.material)
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {"AMNEZIA_TWO_HOP_EXIT_NAMESPACE": "wrong"}):
                with patch("exit_runtime.run", side_effect=AssertionError("network effect")):
                    with self.assertRaises(ValueError):
                        serve(spec, Path(directory) / "identity.json", Path(directory))


if __name__ == "__main__":
    unittest.main()
