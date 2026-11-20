import base64
import copy
import unittest

from exit_protocol_data import create_wireguard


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

    def test_bad_generated_key_rejected(self):
        value = copy.deepcopy(spec())
        with self.assertRaises(ValueError):
            create_wireguard(value, lambda *args: b"not-a-key\n")


if __name__ == "__main__":
    unittest.main()
