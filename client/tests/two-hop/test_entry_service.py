import os
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from exit_protocol_data import canonical, private_record, publish_record
from gateway_runtime import save_private
from host_service import EntryServiceJob
from openvpn_material import initialize
from test_host_job import request


@unittest.skipUnless(os.geteuid() == 0, "private root service fixture")
class EntryServiceTest(unittest.TestCase):
    def check_openvpn_activation_export(self, transport, protocol="amnezia-openvpn"):
        self.request["runtime"].update(entryProtocol=protocol, entryTransport=transport)
        self.job.install(self.request)
        self.job.tick(self.request)
        root = self.directory / "device-exports"
        material_directory = self.directory / "entry-material"
        material_directory.mkdir(mode=0o700)
        initialize_protocol = initialize
        if protocol == "amnezia-ssxray":
            from exit_protocol_data import initialize_shadowsocks
            initialize_protocol = initialize_shadowsocks
        receipt = initialize_protocol(material_directory, {
            "protocol": protocol, "endpoint": "192.0.2.100", "port": 1194,
            "network": "10.201.0.0/24", "mtu": 1280, "transport": transport,
        }, "a" * 64)
        material = private_record(material_directory / "material.json")
        self.runtime.listener_config = {"materialDigest": receipt["materialDigest"]}
        with self.assertRaisesRegex(ValueError, "not_activated"):
            self.job.export_device(self.request, 0, root)
        action = {key: self.request[key] for key in (
            "version", "pairId", "operationId", "workerBundle", "topologyDigest")}
        action.update(step="activate", revision="5", planDigest=self.job.validate_request(self.request))
        self.job.activate(self.request, action)
        self.job.tick(self.request)
        exported = self.job.export_device(self.request, 0, root)
        payload = private_record(Path(exported["path"]))
        self.assertEqual(payload["protocol"], protocol)
        self.assertEqual(payload["nativeProfile"], material["material"]["nativeProfile"])
        self.assertEqual(payload["requestDigest"], hashlib.sha256(canonical(action)).hexdigest())
        self.assertEqual(payload["planDigest"], self.job.validate_request(self.request))
        for name in ("serverConfig", "caPrivateKey"):
            if name in material["material"]:
                self.assertNotIn(material["material"][name], canonical(payload).decode())
        self.assertEqual(Path(exported["path"]).stat().st_mode & 0o777, 0o600)
        self.assertNotIn("nativeProfile", exported)
        self.assertEqual(self.job.export_device(self.request, 0, root), exported)
        self.runtime.healthy = False
        with self.assertRaisesRegex(ValueError, "not_currently_verified"):
            self.job.export_device(self.request, 0, root)
        with self.assertRaises(ValueError):
            self.job.clean_device_export(self.request, 0, "f" * 64, root)
        self.assertTrue(self.job.clean_device_export(self.request, 0, exported["sha256"], root)["cleaned"])

    def test_openvpn_udp_activation_bound_private_export(self):
        self.check_openvpn_activation_export("udp")

    def test_openvpn_tcp_activation_bound_private_export(self):
        self.check_openvpn_activation_export("tcp")

    def test_shadowsocks_activation_bound_private_export(self):
        self.check_openvpn_activation_export("tcp+udp", "amnezia-ssxray")

    def test_busy_verification_and_activation_remain_pending_without_effects(self):
        self.job.install(self.request)
        action = {key: self.request[key] for key in (
            "version", "pairId", "operationId", "workerBundle", "topologyDigest")}
        action.update(step="verify", revision="4", planDigest=self.job.validate_request(self.request))
        with patch("host_service.locked", side_effect=BlockingIOError):
            self.assertFalse(self.job.verify_closed(self.request, action)["complete"])
            activation = {**action, "step": "activate", "revision": "5"}
            self.assertFalse(self.job.activate(self.request, activation)["complete"])
            self.assertEqual(self.job.export_device(self.request, 0), {
                "version": 1, "pairId": self.request["pairId"], "busy": True,
                "planDigest": self.job.validate_request(self.request)})
            with self.assertRaises(ValueError):
                self.job.activate(self.request, {**activation, "planDigest": "0" * 64})
        self.assertFalse(self.job.service_path("-activation.json").exists())
        self.assertFalse(self.runtime.admitted)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        save_private(self.directory / "gateway.json", {})
        self.request = request()
        test = self
        class Manager:
            def __init__(self):
                self.directory = test.directory / "units"
                self.directory.mkdir(mode=0o700)
            def guard(self, *_args, **_kwargs):
                pass
            def reload(self):
                pass
            def enable(self, name):
                assert private_record(test.directory / "entry-service-control.json")["running"]
            def disable(self, name):
                assert not private_record(test.directory / "entry-service-control.json")["running"]
            def active(self, name):
                return True
        class Runtime:
            entry_name = "entry"
            removed = False
            closed = 0
            admitted = False
            healthy = True
            def owned(self, *_args):
                return None
            def listener_running(self, *_args):
                return False
            def reconcile_closed(self):
                assert private_record(test.directory / "entry-service-job.json")["request"] == test.request
                self.closed += 1
                return True
            def activation_ready(self, admitted):
                return self.healthy and self.admitted is admitted
            def reconcile(self, admit):
                assert private_record(test.directory / "entry-service-activation.json")["step"] == "activate"
                self.admitted = admit and self.healthy
                return self.admitted
            def remove(self):
                assert not private_record(test.directory / "entry-service-control.json")["running"]
                self.removed = True
        self.runtime = Runtime()
        self.job = EntryServiceJob(self.directory, Manager(), lambda *_args: self.runtime)

    def test_pending_before_effects_closed_reconciliation_and_no_resurrection(self):
        receipt = self.job.install(self.request)
        self.assertFalse(receipt["complete"])
        self.assertNotIn("admitted", receipt)
        self.assertTrue(self.job.tick(self.request))
        self.assertTrue(self.job.poll(self.request)["complete"])
        self.assertEqual(self.runtime.closed, 1)
        unit = self.job.unit(self.request).decode()
        self.assertIn("--serve --entry", unit)
        self.assertIn("PartOf=docker.service", unit)
        removal = {key: self.request[key] for key in (
            "version", "pairId", "operationId", "workerBundle", "topologyDigest")}
        removal.update(step="remove-entry", revision="7", planDigest=self.job.validate_request(self.request))
        with patch("host_service.locked", side_effect=BlockingIOError):
            pending = self.job.stop(self.request, removal)
            self.assertFalse(pending["complete"])
            self.assertEqual(pending["requestDigest"], hashlib.sha256(canonical(removal)).hexdigest())
            self.assertEqual(pending["step"], "remove-entry")
            self.assertTrue(self.job.control(self.request)["running"])
            self.assertFalse(self.runtime.removed)
            with self.assertRaises(ValueError):
                self.job.stop(self.request, {**removal, "planDigest": "0" * 64})
        self.assertTrue(self.job.stop(self.request, removal)["complete"])
        self.assertTrue(self.runtime.removed)
        self.assertFalse(self.job.tick(self.request))
        with self.assertRaises(ValueError):
            self.job.install(self.request)

    def test_activation_is_bound_durable_and_requires_current_verified_closed_path(self):
        self.job.install(self.request)
        self.job.tick(self.request)
        action = {key: self.request[key] for key in (
            "version", "pairId", "operationId", "workerBundle", "topologyDigest")}
        action.update(step="activate", revision="5", planDigest=self.job.validate_request(self.request))
        self.runtime.healthy = False
        with self.assertRaises(ValueError):
            self.job.activate(self.request, action)
        self.assertFalse(self.job.service_path("-activation.json").exists())
        self.runtime.healthy = True
        self.assertFalse(self.job.activate(self.request, action)["complete"])
        self.assertFalse(self.runtime.admitted)
        self.job.tick(self.request)
        self.assertTrue(self.job.activate(self.request, action)["complete"])
        self.runtime.healthy = False
        self.job.tick(self.request)
        self.assertFalse(self.runtime.admitted)
        with self.assertRaises(ValueError):
            self.job.activate(self.request, {**action, "revision": "6"})

    def test_closed_verification_is_current_and_never_activates(self):
        self.job.install(self.request)
        self.job.tick(self.request)
        action = {key: self.request[key] for key in (
            "version", "pairId", "operationId", "workerBundle", "topologyDigest")}
        action.update(step="verify", revision="4", planDigest=self.job.validate_request(self.request))
        self.assertTrue(self.job.verify_closed(self.request, action)["complete"])
        self.assertIsNone(self.job.activation(self.request))
        self.runtime.healthy = False
        self.assertFalse(self.job.verify_closed(self.request, action)["complete"])
        with self.assertRaises(ValueError):
            self.job.verify_closed(self.request, {**action, "revision": "5"})

    def test_device_export_requires_current_activation_and_cleanup_survives_key_loss(self):
        self.job.install(self.request)
        self.job.tick(self.request)
        root = self.directory / "device-exports"
        with self.assertRaises(ValueError):
            self.job.export_device(self.request, 0, root)
        action = {key: self.request[key] for key in (
            "version", "pairId", "operationId", "workerBundle", "topologyDigest")}
        action.update(step="activate", revision="5", planDigest=self.job.validate_request(self.request))
        self.job.activate(self.request, action)
        self.job.tick(self.request)
        material_directory = self.directory / "entry-material"
        material_directory.mkdir(mode=0o700)
        material = {"material": {"nativeProfile": "SYNTHETIC-PRIVATE-DEVICE-PROFILE",
                                 "serverConfig": "SYNTHETIC-SERVER-KEY"}}
        publish_record(material_directory / "material.json", material)
        self.runtime.listener_config = {"materialDigest": hashlib.sha256(canonical(material)).hexdigest()}
        receipt = self.job.export_device(self.request, 0, root)
        payload = private_record(Path(receipt["path"]))
        self.assertEqual(set(payload), {"version", "pairId", "requestDigest", "planDigest",
                                       "materialDigest", "protocol", "nativeProfile"})
        self.assertNotIn("SYNTHETIC-SERVER-KEY", canonical(payload).decode())
        self.assertNotIn("nativeProfile", receipt)
        self.assertEqual(receipt, self.job.export_device(self.request, 0, root))
        self.runtime.healthy = False
        with self.assertRaises(ValueError):
            self.job.export_device(self.request, 0, root)  # even existing snapshot is not authority
        (material_directory / "material.json").unlink()
        (self.directory / "gateway.json").unlink()
        with self.assertRaises(ValueError):
            self.job.clean_device_export(self.request, 0, "f" * 64, root)
        self.assertTrue(self.job.clean_device_export(self.request, 0, receipt["sha256"], root)["cleaned"])
        self.assertTrue(self.job.clean_device_export(self.request, 0, receipt["sha256"], root)["cleaned"])


if __name__ == "__main__":
    unittest.main()
