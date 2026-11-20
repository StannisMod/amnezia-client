#!/usr/bin/env python3
import base64
import json
from pathlib import Path
import sys
import unittest

SCRIPTS = Path(__file__).resolve().parents[2] / "server_scripts/two_hop"
sys.path.insert(0, str(SCRIPTS))
from client_config import render, PROTOCOLS
from network_policy import plan, UPLINK_MARK

KEY = base64.b64encode(bytes(range(32))).decode()
WG = f"""[Interface]
Address = 10.8.0.2/32
DNS = 10.8.0.1
PrivateKey = {KEY}
[Peer]
PublicKey = {KEY}
PresharedKey = {KEY}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = exit.example.test:51820
PersistentKeepalive = 25
"""
OVPN = """client
dev tun
proto udp
remote exit.example.test 1194
redirect-gateway def1 bypass-dhcp
dhcp-option DNS 10.8.0.1
remote-cert-tls server
block-outside-dns
<ca>
SYNTHETIC CA
</ca>
<cert>
SYNTHETIC CERT
</cert>
<key>
SYNTHETIC KEY
</key>
"""


class ClientConfigTest(unittest.TestCase):
    def test_ip_clients_have_separate_interface_and_mark_without_route_hooks(self):
        for protocol in ("amnezia-wireguard", "amnezia-awg", "amnezia-awg2"):
            native = WG
            if protocol != "amnezia-wireguard":
                native = native.replace("[Peer]", "H1 = 123-456\nHeaderProtectionKey = " + KEY + "\n[Peer]")
            result = render(protocol, native, "192.0.2.100")
            self.assertEqual(result["interface"], "hop0")
            content = result["content"]
            self.assertIn("Table = off", content)
            self.assertIn("FwMark = " + UPLINK_MARK, content)
            self.assertIn("Endpoint = 192.0.2.100:51820", content)
            self.assertNotIn("DNS =", content)
            self.assertNotIn("::/0", content)
            if protocol != "amnezia-wireguard":
                self.assertIn("H1 = 123-456", content)
                self.assertIn("HeaderProtectionKey = " + KEY, content)

    def test_rejects_profile_hooks_and_ambiguous_identities(self):
        for native in (
                WG.replace("DNS =", "PostUp ="),
                WG + "\n[Peer]\nPublicKey = " + KEY,
                WG.replace("PrivateKey = " + KEY, "PrivateKey = bad"),
                WG.replace("Address = 10.8.0.2/32", "Address = ::2/128"),
                WG.replace("PersistentKeepalive = 25", "PersistentKeepalive = -1"),
                WG.replace("PublicKey =", "Address ="),
                WG.replace("DNS = 10.8.0.1", "DNS = 10.8.0.1\nDNS = 10.8.0.2"),
                WG.replace("Address = 10.8.0.2/32", "Address = 10.8.0.2/32\nH1 = 42")):
            with self.assertRaises(ValueError):
                render("amnezia-wireguard", native, "192.0.2.100")

    def test_openvpn_cannot_change_routes_dns_or_execute_scripts(self):
        result = render("amnezia-openvpn", OVPN, "192.0.2.100", 1380)
        content = result["content"]
        for required in ("remote 192.0.2.100 1194", "dev hop0", "tun-mtu 1380",
                         "route-noexec", "route-nopull", "mark 41472", "script-security 1",
                         "remote-cert-tls server", "<key>\nSYNTHETIC KEY\n</key>"):
            self.assertIn(required, content)
        for absent in ("DNS 10.8.0.1", "dev tun\n", "exit.example.test", "block-outside-dns"):
            self.assertNotIn(absent, content)
        for extra in ("up /tmp/script", "plugin /tmp/plugin", "config /tmp/extra",
                      "log /tmp/log", "management 0.0.0.0 1234", "script-security 2",
                      "<connection>\nremote other 1\n</connection>", "remote another 1234"):
            with self.assertRaises(ValueError):
                render("amnezia-openvpn", OVPN + "\n" + extra, "192.0.2.100")

    def test_proxy_retains_transport_and_crypto_but_has_no_direct_fallback(self):
        for protocol, wire_protocol, collection in (
                ("amnezia-xray", "vless", "vnext"),
                ("amnezia-ssxray", "shadowsocks", "servers")):
            source = {
                "inbounds": [{"listen": "0.0.0.0", "port": 1080}],
                "outbounds": [{
                    "protocol": wire_protocol,
                    "settings": {collection: [{"address": "exit.example.test", "port": 443,
                                               "password": "SYNTHETIC", "users": [{"id": "SYNTHETIC"}]}]},
                    "streamSettings": {"network": "xhttp", "security": "tls",
                                       "tlsSettings": {"serverName": "exit.example.test",
                                                       "pinnedPeerCertSha256": "SYNTHETIC"},
                                       "xhttpSettings": {"path": "/test"}}
                }],
                "routing": {"rules": [{"outboundTag": "direct"}]},
                "dns": {"servers": ["localhost"]},
            }
            result = render(protocol, json.dumps(source), "192.0.2.100")
            config = json.loads(result["content"])
            outbound = config["outbounds"][0]
            self.assertEqual(outbound["settings"][collection][0]["address"], "192.0.2.100")
            self.assertEqual(outbound["streamSettings"]["tlsSettings"],
                             source["outbounds"][0]["streamSettings"]["tlsSettings"])
            self.assertEqual(outbound["streamSettings"]["sockopt"]["mark"], 41472)
            self.assertEqual(config["inbounds"][0]["listen"], "127.0.0.1")
            self.assertTrue(config["inbounds"][0]["settings"]["udp"])
            self.assertEqual(config["inbounds"][0]["settings"]["ip"], "127.0.0.1")
            self.assertEqual(len(config["outbounds"]), 1)
            self.assertNotIn("routing", config)
            self.assertNotIn("dns", config)
            self.assertNotIn("SYNTHETIC", repr({k: v for k, v in result.items() if k != "content"}))

    def test_rejects_missing_or_detoured_proxy(self):
        for config in ({}, {"outbounds": []}, {"outbounds": [{"protocol": "freedom"}]},
                       {"outbounds": [{"protocol": "vless", "settings": {"vnext": []}}]},
                       {"outbounds": [{"protocol": "vless", "settings": {"vnext": [
                           {"address": "exit.test", "port": 443}]}, "proxySettings": {"tag": "other"}}]}):
            with self.assertRaises(ValueError):
                render("amnezia-xray", json.dumps(config), "192.0.2.100")

    def test_explicitly_excludes_ipsec_and_non_vpn_services(self):
        for protocol in ("amnezia-ipsec", "amnezia-dns", "amnezia-socks5proxy",
                         "amnezia-openvpn-cloak", "unknown"):
            with self.assertRaises(ValueError):
                render(protocol, WG, "192.0.2.100")
        self.assertEqual(len(PROTOCOLS), 6)

    def test_policy_rejects_interface_injection_and_unsafe_lease(self):
        for name in ("eth0;true", 'eth0" accept', "a" * 16, "../eth0", "eth0\n", "", "lo"):
            with self.assertRaises(ValueError):
                plan(name, "hop0")
        with self.assertRaises(ValueError):
            plan("eth0", "eth0")
        for lease in (0, 61, True, "10"):
            with self.assertRaises(ValueError):
                plan("eth0", "hop0", lease_seconds=lease)
        self.assertFalse(plan("eth0", "hop0")["ready"])
        self.assertIn("flags timeout", plan("eth0", "hop0", ready=True)["nft"])


if __name__ == "__main__":
    unittest.main()
