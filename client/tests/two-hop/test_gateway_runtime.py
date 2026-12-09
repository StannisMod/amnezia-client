#!/usr/bin/env python3
import base64
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from gateway_runtime import Gateway, Processes, Spec, private_json, save_private, take_lock
from status_rpc import query as query_status
from test_client_config import WG, OVPN

PAIR = "11223344-5566-7788-9900-aabbccddeeff"


def config(protocol="amnezia-awg2"):
    native = WG
    if protocol == "amnezia-openvpn":
        native = OVPN
    if protocol in ("amnezia-xray", "amnezia-ssxray"):
        kind, field = ("vless", "vnext") if protocol == "amnezia-xray" else ("shadowsocks", "servers")
        native = json.dumps({"outbounds": [{"protocol": kind, "settings": {
            field: [{"address": "exit.test", "port": 443, "users": [{"id": PAIR}], "password": "SYNTHETIC"}]
        }}]})
    return {
        "version": 1, "pairId": PAIR, "entryProtocol": "amnezia-awg2",
        "exitProtocol": protocol, "wan": "eth0", "nativeProfile": native,
        "endpoint": "192.0.2.100", "mtu": 1420, "bridgeAddress": "172.31.255.1/30",
        "health": {"address": "172.30.255.1", "port": 62000,
                   "key": base64.b64encode(bytes(range(32))).decode()},
    }


class FakeProcesses:
    def __init__(self, events):
        self.alive = False
        self.events = events

    def viable(self):
        return self.alive

    def start(self):
        self.events.append("start-client")
        self.alive = True

    def stop(self):
        self.events.append("stop-client")
        self.alive = False


class FakeAdmission:
    def __init__(self, events):
        self.events = events

    def close(self):
        self.events.append("closed")

    def refresh(self, check):
        admitted = check() is True
        self.events.append("admitted" if admitted else "closed")
        return admitted


class GatewayRuntimeTest(unittest.TestCase):
    def test_production_probe_publishes_only_bounded_diagnostic_codes(self):
        from health import path_diagnostic
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            events = []
            gateway = Gateway(Spec(config()), directory, FakeProcesses(events), FakeAdmission(events))
            gateway.status_server.start()
            self.addCleanup(gateway.status_server.stop)
            for reason in ("ready", "exit-readiness-failed", "transit-unconfirmed"):
                with self.subTest(reason=reason), patch("health.probe_result", return_value=reason):
                    healthy = gateway.check_health()
                    gateway.status(healthy, False)
                    status = query_status(directory / "status.sock", gateway.spec.health_key)
                    self.assertEqual(status["hopDiagnostic"], reason)
                    self.assertEqual(path_diagnostic(True, status, gateway.spec.pair_id,
                                                     gateway.instance_id, status["observedMonotonicMs"]), reason)
                    self.assertNotIn("healthKey", status)
                    self.assertNotIn("client", status)
            gateway.hop_diagnostic = "ready"
            gateway.status(False, False)  # A stopped gateway must not retain a ready diagnosis.
            self.assertEqual(query_status(directory / "status.sock", gateway.spec.health_key)["hopDiagnostic"],
                             "unknown")

    def test_startup_grace_does_not_hide_disappearance_of_live_interface(self):
        with tempfile.TemporaryDirectory() as temporary:
            processes = Processes(Spec(config()), Path(temporary))
            processes.started = True
            processes.start_deadline = float("inf")
            with patch.object(processes, "interface_exists", return_value=False):
                self.assertTrue(processes.viable())
            with patch.object(processes, "interface_exists", return_value=True):
                self.assertTrue(processes.viable())
            with patch.object(processes, "interface_exists", return_value=False):
                self.assertFalse(processes.viable())

    def test_duplicate_runtime_cannot_take_over_the_namespace(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            first = take_lock(directory)
            try:
                with self.assertRaises(RuntimeError):
                    take_lock(directory)
            finally:
                os.close(first)
            os.close(take_lock(directory))

    def test_independent_protocol_roles_without_ipsec(self):
        protocols = ("amnezia-awg", "amnezia-awg2", "amnezia-wireguard",
                     "amnezia-openvpn", "amnezia-xray", "amnezia-ssxray")
        for first in protocols:
            for second in protocols:
                value = config(second)
                value["entryProtocol"] = first
                spec = Spec(value)
                self.assertEqual(spec.protocol, second)
                self.assertEqual(spec.client["interface"], "hop0")
        for role in ("entryProtocol", "exitProtocol"):
            value = config()
            value[role] = "amnezia-ipsec"
            with self.assertRaises(ValueError):
                Spec(value)

    def test_strict_config_and_namespace_addresses(self):
        original = config()
        for field in original:
            value = copy.deepcopy(original)
            value.pop(field)
            with self.assertRaises(ValueError):
                Spec(value)
        for changes in ({"version": True}, {"pairId": "../other"}, {"wan": "hop0"},
                        {"endpoint": True}, {"bridgeAddress": "192.0.2.1/30"},
                        {"bridgeAddress": "172.31.255.1/32"}):
            with self.assertRaises((ValueError, TypeError)):
                Spec({**original, **changes})
        for host in ("127.0.0.1", "192.0.2.1", "169.254.1.1", "::1", "198.18.0.2"):
            value = copy.deepcopy(original)
            value["health"]["address"] = host
            with self.assertRaises(ValueError):
                Spec(value)

    def test_private_files_reject_links_public_permissions_and_duplicate_fields(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            file = directory / "config.json"
            save_private(file, config())
            self.assertEqual(private_json(file), config())
            os.chmod(file, 0o644)
            with self.assertRaises(ValueError):
                private_json(file)
            os.chmod(file, 0o600)
            link = directory / "link"
            link.symlink_to(file)
            with self.assertRaises(OSError):
                private_json(link)
            file.write_text('{"version":1,"version":2}')
            with self.assertRaises(ValueError):
                private_json(file)

    def test_health_alone_does_not_activate_public_admission(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            events = []
            gateway = Gateway(Spec(config()), directory, FakeProcesses(events), FakeAdmission(events), lambda: True)
            gateway.status_server.start()
            self.addCleanup(gateway.status_server.stop)
            self.assertFalse(gateway.step())
            self.assertEqual(events[:3], ["closed", "stop-client", "start-client"])
            self.assertEqual(events[-1], "closed")
            status = query_status(directory / "status.sock", gateway.spec.health_key)
            self.assertTrue(status["hopHealthy"])
            self.assertFalse(status["admitted"])
            save_private(directory / "control.json", {"version": 1, "pairId": PAIR, "admit": True})
            self.assertTrue(gateway.step())
            self.assertEqual(events[-1], "admitted")
            gateway.health_check = lambda: False
            self.assertFalse(gateway.step())
            self.assertEqual(events[-1], "closed")

    def test_crashed_adapter_is_closed_before_restart_and_invalid_control_stays_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            events = []
            processes = FakeProcesses(events)
            gateway = Gateway(Spec(config()), directory, processes, FakeAdmission(events), lambda: True)
            save_private(directory / "control.json", {"version": 1, "pairId": PAIR, "admit": True})
            self.assertTrue(gateway.step())
            processes.alive = False
            events.clear()
            self.assertTrue(gateway.step())
            self.assertEqual(events[:4], ["closed", "stop-client", "start-client", "closed"])
            for control in (
                    {"version": 1, "pairId": PAIR, "admit": "true"},
                    {"version": True, "pairId": PAIR, "admit": True},
                    {"version": 1, "pairId": "other", "admit": True},
                    {"version": 1, "pairId": PAIR, "admit": True, "direct": True}):
                save_private(directory / "control.json", control)
                self.assertFalse(gateway.step())

    def test_unknown_start_result_cleans_only_the_owned_client(self):
        with tempfile.TemporaryDirectory() as temporary:
            processes = Processes(Spec(config()), Path(temporary))
            commands = []
            def run(arguments, check=True):
                commands.append(arguments)
                if "up" in arguments:
                    raise RuntimeError("synthetic lost start result")
                return 1 if arguments[:3] == ["ip", "link", "show"] else 0
            with patch.object(processes, "command", side_effect=run):
                with self.assertRaises(RuntimeError):
                    processes.start()
            self.assertFalse(processes.started)
            self.assertTrue(any("down" in command for command in commands))
            self.assertEqual(os.stat(processes.profile).st_mode & 0o777, 0o600)
            self.assertFalse(any("PrivateKey" in " ".join(command) for command in commands))

    def test_shutdown_closes_admission_before_stopping_the_client(self):
        with tempfile.TemporaryDirectory() as temporary:
            events = []
            gateway = Gateway(Spec(config()), Path(temporary), FakeProcesses(events), FakeAdmission(events), lambda: True)
            gateway.stop_event.set()
            gateway.run()
            self.assertEqual(events, ["closed", "stop-client"])


if __name__ == "__main__":
    unittest.main()
