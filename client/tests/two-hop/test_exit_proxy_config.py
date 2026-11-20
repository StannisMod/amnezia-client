#!/usr/bin/env python3
import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from exit_proxy_config import render

PAIR = "11223344-5566-7788-9900-aabbccddeeff"


class ExitProxyConfigTest(unittest.TestCase):
    def native(self):
        return {"inbounds": [{"protocol": "vless"}],
                "outbounds": [{"tag": "original", "protocol": "freedom"}],
                "routing": {"rules": [{"type": "field", "ip": ["geoip:private"],
                                       "outboundTag": "block"}]}}

    def test_exception_is_first_narrow_and_preserves_original_private_guard(self):
        original = self.native()
        snapshot = copy.deepcopy(original)
        config = render(original, PAIR, "172.30.255.1", 62000, 62001)
        self.assertEqual(original, snapshot)
        self.assertEqual(config["inbounds"], original["inbounds"])
        self.assertEqual(config["outbounds"][:-1], original["outbounds"])
        self.assertEqual(config["routing"]["rules"][1:], original["routing"]["rules"])
        rule = config["routing"]["rules"][0]
        self.assertEqual(rule["ip"], ["172.30.255.1/32"])
        self.assertEqual(rule["port"], "62000,62001")
        outbound = config["outbounds"][-1]
        self.assertEqual(rule["outboundTag"], outbound["tag"])
        self.assertEqual(outbound["settings"]["finalRules"][-1], {"action": "block"})

    def test_conflicting_identity_is_not_overwritten(self):
        rendered = render(self.native(), PAIR, "172.30.255.1", 62000, 62001)
        with self.assertRaises(ValueError):
            render(rendered, PAIR, "172.30.255.1", 62000, 62001)

    def test_nonprivate_or_noncanonical_health_endpoints_rejected(self):
        for host in ("127.0.0.1", "169.254.1.1", "192.0.2.1", "::1", "172.030.255.1"):
            with self.assertRaises(ValueError):
                render(self.native(), PAIR, host, 62000, 62001)
        for first, second in ((True, 62001), (0, 62001), (65536, 62001), (62000, 62000)):
            with self.assertRaises(ValueError):
                render(self.native(), PAIR, "172.30.255.1", first, second)

    def test_malformed_proxy_routing_does_not_gain_a_bypass(self):
        for native in ({}, {"inbounds": [], "outbounds": []},
                       {**self.native(), "routing": []},
                       {**self.native(), "routing": {"rules": [None]}}):
            with self.assertRaises(ValueError):
                render(native, PAIR, "172.30.255.1", 62000, 62001)


if __name__ == "__main__":
    unittest.main()
