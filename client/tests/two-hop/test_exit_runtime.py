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

    def test_generated_protection_cannot_silently_start_unprotected(self):
        spec = protocol_spec("amnezia-awg2") | {"headerProtection": True}
        count = []
        def keys(*_):
            count.append(1)
            return base64.b64encode(bytes([len(count)]) * 32) + b"\n"
        material = {"version": 1, "binding": self.config["binding"], "spec": spec,
                    "material": create_wireguard(spec, keys)}
        material["materialDigest"] = hashlib.sha256(canonical(material["material"])).hexdigest()
        def config():
            return {**self.config, "materialDigest": hashlib.sha256(canonical(material)).hexdigest()}
        self.assertIn("HeaderProtectionKey = ", Spec(config(), material).data["serverConfig"])
        from entry_runtime import Spec as EntrySpec
        entry_config = {key: value for key, value in config().items()
                        if key in ("version", "pairId", "binding", "materialDigest")}
        self.assertIn("HeaderProtectionKey = ", EntrySpec(entry_config, material).data["serverConfig"])
        material["material"]["serverConfig"] = "\n".join(
            line for line in material["material"]["serverConfig"].splitlines()
            if not line.startswith("HeaderProtectionKey = ")) + "\n"
        material["materialDigest"] = hashlib.sha256(canonical(material["material"])).hexdigest()
        # Even coherent file/config digests cannot override the approved policy.
        with self.assertRaises(ValueError):
            Spec(config(), material)
        entry_config["materialDigest"] = config()["materialDigest"]
        with self.assertRaises(ValueError):
            EntrySpec(entry_config, material)

    def test_xray_reality_exit_uses_tcp_listener_and_bound_health_rules(self):
        import json
        from xray_material import create
        from test_xray_material import spec as xray_spec
        material = {"version": 1, "binding": self.config["binding"],
                    "spec": xray_spec(), "material": create(xray_spec())}
        config = {**self.config, "materialDigest": hashlib.sha256(canonical(material)).hexdigest()}
        spec = Spec(config, material)
        self.assertTrue(spec.proxy)
        self.assertIsNone(spec.tunnel)
        self.assertEqual(spec.transport, "tcp")
        self.assertIn('iifname "eth0" meta l4proto { tcp } th dport 443 accept', spec.policy())
        self.assertNotIn("masquerade", spec.policy())
        rendered = json.loads(spec.server_config())
        self.assertEqual(rendered["inbounds"][0]["streamSettings"]["security"], "reality")
        rules = rendered["outbounds"][0]["settings"]["finalRules"]
        self.assertEqual(rules[0]["ip"], ["172.30.255.1/32"])
        self.assertEqual(rules[0]["port"], "62000,62001")
        self.assertEqual(rules[1]["port"], "53")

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
            identity = {"pairId": spec.pair, "adminKey": base64.b64encode(b"a" * 32).decode(),
                        "signingKey": base64.b64encode(b"s" * 32).decode()}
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
