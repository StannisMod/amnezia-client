import copy
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from entry_runtime import Spec, serve
from exit_protocol_data import canonical
from exit_protocol_data import private_record
from openvpn_material import initialize
import test_exit_runtime as fixtures


class EntryRuntimeTest(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.ExitRuntimeTest()
        fixture.setUp()
        self.material = fixture.material
        self.material["materialDigest"] = hashlib.sha256(canonical(self.material["material"])).hexdigest()
        self.config = {key: value for key, value in fixture.config.items()
                       if key in ("version", "pairId", "binding", "materialDigest")}
        self.config["materialDigest"] = hashlib.sha256(canonical(self.material)).hexdigest()

    def test_shared_material_and_first_leg_interface(self):
        spec = Spec(self.config, self.material)
        self.assertEqual(spec.tunnel, "wg0")
        self.assertEqual(spec.binary, "wireguard-go")
        self.assertFalse(hasattr(spec, "policy"))  # only gateway owns firewall/admission

    def test_xray_reality_listener_uses_bound_proxy_rules_without_tunnel(self):
        import json
        from xray_material import create
        from test_xray_material import spec as xray_spec
        material = {"version": 1, "binding": self.config["binding"], "spec": xray_spec(),
                    "material": create(xray_spec())}
        material["materialDigest"] = hashlib.sha256(canonical(material["material"])).hexdigest()
        config = {**self.config, "materialDigest": hashlib.sha256(canonical(material)).hexdigest(),
                  "proxyTargets": {"address": "10.202.0.1", "adminPort": 18080,
                                   "clientPort": 18081, "resolvers": ["192.0.2.2"]}}
        spec = Spec(config, material)
        self.assertTrue(spec.proxy)
        self.assertIsNone(spec.tunnel)
        rendered = json.loads(spec.server_config())
        self.assertEqual(rendered["inbounds"][0]["streamSettings"]["security"], "reality")
        self.assertEqual(rendered["outbounds"][0]["settings"]["finalRules"][0]["ip"], ["10.202.0.1/32"])
        self.assertNotIn("sockopt", spec.server_config())

    def test_shadowsocks_has_no_tunnel_or_routing_bypass(self):
        from exit_protocol_data import initialize_shadowsocks
        from network_policy import plan
        with tempfile.TemporaryDirectory() as directory:
            receipt = initialize_shadowsocks(directory, {
                "protocol": "amnezia-ssxray", "endpoint": "192.0.2.2", "port": 443,
                "network": "10.201.0.0/24", "mtu": 1280, "transport": "tcp+udp",
            }, self.config["binding"])
            record = private_record(Path(directory) / "material.json")
            spec = Spec({**self.config, "materialDigest": receipt["materialDigest"]}, record)
            self.assertTrue(spec.proxy)
            self.assertIsNone(spec.tunnel)
            self.assertEqual(spec.binary, "xray")
            self.assertFalse(hasattr(spec, "policy"))
            self.assertNotIn("sockopt", spec.data["serverConfig"])
            self.assertNotIn("sendThrough", spec.data["serverConfig"])
            import json
            targets = {"address": "10.202.0.1", "adminPort": 18080,
                       "clientPort": 18081, "resolvers": ["192.0.2.2"]}
            bound = {**self.config, "materialDigest": receipt["materialDigest"], "proxyTargets": targets}
            spec = Spec(bound, record)
            rendered = json.loads(spec.server_config())
            rules = rendered["outbounds"][0]["settings"]["finalRules"]
            self.assertEqual(rules, [
                {"action": "allow", "network": "tcp,udp", "ip": ["10.202.0.1/32"], "port": "18080,18081"},
                {"action": "allow", "network": "tcp,udp", "ip": ["192.0.2.2/32"], "port": "53"},
            ])
            self.assertNotIn("finalRules", record["material"]["serverConfig"])
            for changed in ({"address": "0.0.0.0"}, {"clientPort": True},
                            {"resolvers": ["0.0.0.0/0"]}, {"wildcard": True}):
                with self.assertRaises((ValueError, RuntimeError)):
                    Spec({**bound, "proxyTargets": {**targets, **changed}}, record)
            policy = plan("eth0", "hop0", entry=spec.tunnel, ready=False)
            self.assertIn('oifname "hop0" oifname @transit accept', policy["nft"])
            self.assertNotIn("add element", policy["nft"])
            self.assertIn("blackhole", policy["closedRoute"])
            # Run listener startup/cleanup control flow. No native tunnel or
            # routing commands are permitted in the proxy listener process.
            state = Path(directory) / "listener"
            state.mkdir(mode=0o700)
            child = Mock()
            child.poll.return_value = None
            with patch.dict(os.environ, {
                "AMNEZIA_TWO_HOP_ENTRY_NAMESPACE": spec.pair,
                "AMNEZIA_TWO_HOP_ENTRY_INSTANCE": "a1223344-5566-7788-9900-aabbccddeeff",
            }), patch("entry_runtime.run", side_effect=AssertionError("listener network effect")), \
                    patch("entry_runtime.spawn_bound", return_value=child) as spawn, \
                    patch("entry_runtime.signal.signal"), \
                    patch("entry_runtime.time.sleep", side_effect=InterruptedError):
                with self.assertRaises(InterruptedError):
                    serve(spec, state)
                argv = spawn.call_args.args[0]
                self.assertEqual(argv[:4], ["xray", "run", "-format", "json"])
                self.assertNotIn("--mark", argv)
                child.terminate.assert_called_once()
                child.wait.assert_called_once()
            self.assertEqual(list(state.iterdir()), [])

    def test_changed_material_or_binding_and_unknown_fields_refused(self):
        for value in ({**self.config, "binding": "b" * 64},
                      {**self.config, "admit": True}, {**self.config, "binding": "bad"}):
            with self.assertRaises(ValueError):
                Spec(value, self.material)
        modified = copy.deepcopy(self.material)
        modified["material"]["serverConfig"] += "# modified"
        with self.assertRaises(ValueError):
            Spec(self.config, modified)

    def test_namespace_guard_precedes_native_effects(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {}, clear=True), patch("entry_runtime.run") as run:
                with self.assertRaises(ValueError):
                    serve(Spec(self.config, self.material), directory)
                run.assert_not_called()

    def test_openvpn_material_and_first_leg_interface(self):
        for transport in ("udp", "tcp"):
            with self.subTest(transport=transport), tempfile.TemporaryDirectory() as directory:
                receipt = initialize(directory, {
                    "protocol": "amnezia-openvpn", "endpoint": "192.0.2.100", "port": 1194,
                    "network": "10.201.0.0/24", "mtu": 1280, "transport": transport,
                }, self.config["binding"])
                record = private_record(Path(directory) / "material.json")
                spec = Spec({**self.config, "materialDigest": receipt["materialDigest"]}, record)
                self.assertEqual(spec.tunnel, "tun0")
                self.assertEqual(spec.binary, "openvpn")
                self.assertTrue(spec.openvpn)
                self.assertIsNone(spec.tool)
                self.assertFalse(hasattr(spec, "policy"))


if __name__ == "__main__":
    unittest.main()
