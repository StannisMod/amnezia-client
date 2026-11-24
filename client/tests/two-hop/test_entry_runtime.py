import copy
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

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
