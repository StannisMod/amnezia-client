import base64
import copy
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from entry_user_material import issue, render_server
from exit_protocol_data import create_wireguard
from test_exit_protocol_data import spec

USER = "b1223344-5566-4788-9900-aabbccddeeff"


class EntryUserMaterialTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.calls = []

    def crypto(self, args, data=None):
        self.calls.append((args, data))
        return base64.b64encode(bytes([len(self.calls)]) * 32) + b"\n"

    def test_wireguard_user_keeps_server_identity_and_private_awg_parameters(self):
        for protocol in ("amnezia-wireguard", "amnezia-awg2"):
            with self.subTest(protocol=protocol):
                self.calls.clear()
                value = spec(protocol)
                if protocol == "amnezia-awg2":
                    value["headerProtection"] = True
                base = create_wireguard(value, self.crypto)
                before = copy.deepcopy(base)
                user = issue(value, base, USER, self.directory, "10.200.0.3", self.crypto)
                self.assertEqual(base, before)
                self.assertIn("Address = 10.200.0.3/32\n", user["nativeProfile"])
                base_public = next(line for line in base["nativeProfile"].splitlines()
                                   if line.startswith("PublicKey = "))
                self.assertIn(base_public + "\n", user["nativeProfile"])
                self.assertNotEqual(user["nativeProfile"], base["nativeProfile"])
                if protocol == "amnezia-awg2":
                    shared = next(line for line in base["nativeProfile"].splitlines()
                                  if line.startswith("HeaderProtectionKey = "))
                    self.assertIn(shared + "\n", user["nativeProfile"])
                    self.assertNotIn(shared.split(" = ")[1], str(self.calls))
                rendered = render_server(value, base, [user["membership"]])
                self.assertTrue(rendered.startswith(base["serverConfig"]))
                self.assertIn("AllowedIPs = 10.200.0.3/32\n", rendered)
                self.assertEqual(render_server(value, base, []), base["serverConfig"])
                with self.assertRaises(ValueError):
                    render_server(value, base, [user["membership"], user["membership"]])
                self.assertEqual(base, before)
                self.assertTrue(all(len(args) == 2 for args, _ in self.calls))
                self.assertTrue(all(data is None or len(data) == 45 for _, data in self.calls))

    def test_reserved_or_outside_peer_address_rejected_before_keys(self):
        value = spec()
        base = create_wireguard(value, self.crypto)
        for address in ("10.200.0.0", "10.200.0.1", "10.200.0.2", "10.200.0.255", "10.201.0.3", "::1"):
            with self.subTest(address=address), self.assertRaises(ValueError):
                issue(value, base, USER, self.directory, address,
                      lambda *_: self.fail("invalid peer generated credentials"))

    def test_vless_management_id_is_not_the_authentication_identity(self):
        from test_xray_material import spec as xray_spec
        from xray_material import create
        value = xray_spec()
        base = create(value)
        before = copy.deepcopy(base)
        first = issue(value, base, USER, self.directory)
        second = issue(value, base, USER, self.directory)
        self.assertNotEqual(first["membership"]["id"], USER)
        self.assertNotEqual(first["membership"]["id"], second["membership"]["id"])
        native = json.loads(first["nativeProfile"])
        self.assertEqual(native["outbounds"][0]["settings"]["vnext"][0]["users"][0],
                         {"id": first["membership"]["id"], "encryption": "none", "flow": "xtls-rprx-vision"})
        config = json.loads(render_server(value, base, [first["membership"], second["membership"]]))
        self.assertEqual(len(config["inbounds"][0]["settings"]["clients"]), 3)
        self.assertEqual(base, before)
        revoked = json.loads(render_server(value, base, [second["membership"]]))
        self.assertNotIn(first["membership"]["id"], json.dumps(revoked))
        with self.assertRaises(ValueError):
            render_server(value, base, [first["membership"], first["membership"]])

    def test_openvpn_user_has_independent_certificate_from_original_ca(self):
        from openvpn_material import create
        from test_openvpn_material import OpenVpnMaterialTest
        from entry_user_material import _block
        from exit_protocol_data import command
        value = OpenVpnMaterialTest().spec()
        base = create(self.directory, value)
        before = copy.deepcopy(base)
        observed = []
        def crypto(args, data=None):
            observed.append(args)
            return command(args, data)
        user = issue(value, base, USER, self.directory, run=crypto)
        self.assertEqual(base, before)
        self.assertEqual(_block(user["nativeProfile"], "ca").group(1),
                         _block(base["nativeProfile"], "ca").group(1))
        self.assertEqual(_block(user["nativeProfile"], "tls-crypt").group(1),
                         _block(base["nativeProfile"], "tls-crypt").group(1))
        self.assertNotEqual(_block(user["nativeProfile"], "cert").group(1),
                            _block(base["nativeProfile"], "cert").group(1))
        self.assertNotEqual(_block(user["nativeProfile"], "key").group(1),
                            _block(base["nativeProfile"], "key").group(1))
        cert = _block(user["nativeProfile"], "cert").group(1).encode()
        details = command(["openssl", "x509", "-noout", "-serial", "-subject", "-ext", "extendedKeyUsage"], cert)
        self.assertIn(user["membership"]["serial"].upper().encode(), details.upper())
        self.assertIn(USER.encode(), details)
        self.assertIn(b"TLS Web Client Authentication", details)
        self.assertNotIn(base["caPrivateKey"], json.dumps(observed))
        self.assertEqual(list(self.directory.iterdir()), [])
        server = render_server(value, base, [], [user["membership"]], self.directory)
        crl = _block(server, "crl-verify").group(1)
        from exit_protocol_data import publish_bytes
        for name, data in (("ca.crt", _block(base["nativeProfile"], "ca").group(1)),
                           ("base.crt", _block(base["nativeProfile"], "cert").group(1)),
                           ("user.crt", _block(user["nativeProfile"], "cert").group(1)),
                           ("crl.pem", crl)):
            publish_bytes(self.directory / name, data.encode())
        def verify(name):
            return subprocess.run(["openssl", "verify", "-CAfile", str(self.directory / "ca.crt"),
                                   "-CRLfile", str(self.directory / "crl.pem"), "-crl_check",
                                   str(self.directory / name)], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=5)
        self.assertEqual(verify("base.crt").returncode, 0)
        rejected = verify("user.crt")
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn(b"certificate revoked", rejected.stderr)
        self.assertEqual(render_server(value, base, [user["membership"]]), base["serverConfig"])
        with self.assertRaises(ValueError):
            render_server(value, base, [user["membership"]], [user["membership"]], self.directory)

    def test_unsupported_shared_identity_does_not_fake_individual_revocation(self):
        with self.assertRaises(ValueError):
            issue({"protocol": "amnezia-ssxray"}, {}, USER, self.directory)
        with self.assertRaises(ValueError):
            issue(spec(), {}, "not-a-public-user-id", self.directory, "10.200.0.3")


if __name__ == "__main__":
    unittest.main()
