import os
import hashlib
import base64
import json
import uuid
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
    def test_diagnostic_receipt_is_public_and_nonce_bound(self):
        self.runtime.diagnostic = lambda: ("exit-readiness-failed", "b1223344-5566-4788-9900-aabbccddeeff")
        nonce = "a" * 32
        receipt = self.job.diagnose(self.request, nonce)
        self.assertEqual(receipt, {"version": 1, "pairId": self.request["pairId"],
                                  "planDigest": self.job.validate_request(self.request),
                                  "nonce": nonce, "code": "exit-readiness-failed",
                                  "instanceId": "b1223344-5566-4788-9900-aabbccddeeff"})
        for invalid in ("SECRET", "a" * 33, None):
            with self.assertRaisesRegex(ValueError, "invalid_diagnostic_nonce"):
                self.job.diagnose(self.request, invalid)

    def test_user_rpc_contention_is_pending_without_effects_or_profile_data(self):
        action = {"version": 1, "pairId": self.request["pairId"],
                  "planDigest": self.job.validate_request(self.request), "operationId": str(uuid.uuid4()),
                  "expectedRevision": "0", "action": "issue", "userId": str(uuid.uuid4()), "name": "fixture"}
        export = {key: action[key] for key in ("version", "pairId", "planDigest", "userId")}
        export.update(usersRevision="0", usersConfigDigest="a" * 64)
        before = set(self.directory.iterdir())
        with patch("host_service.locked", side_effect=BlockingIOError):
            for result in (self.job.list_users(self.request), self.job.manage_user(self.request, action),
                           self.job.export_user(self.request, export, 0)):
                self.assertEqual(result, {"version": 1, "pairId": self.request["pairId"],
                                         "planDigest": action["planDigest"], "busy": True})
        self.assertEqual(set(self.directory.iterdir()), before)

    def test_user_mutation_private_export_and_stopped_revocation_are_separate(self):
        from entry_users import EntryUsers
        from exit_protocol_data import create_wireguard
        from test_exit_protocol_data import spec
        value = spec()
        count = []
        def crypto(*_):
            count.append(1)
            return base64.b64encode(bytes([len(count)]) * 32) + b"\n"
        material = create_wireguard(value, crypto)
        binding = hashlib.sha256(canonical({"spec": value, "material": material})).hexdigest()
        users_dir = self.directory / "users"
        users_dir.mkdir(mode=0o700)
        owner = EntryUsers(users_dir, value, material, binding, crypto)
        self.runtime.users_owner = lambda: owner
        self.runtime.listener_config = {"materialDigest": "b" * 64}
        action = {"version": 1, "pairId": self.request["pairId"],
                  "planDigest": self.job.validate_request(self.request), "operationId": str(uuid.uuid4()),
                  "expectedRevision": "0", "action": "issue", "userId": str(uuid.uuid4()), "name": "fixture"}
        self.job.install(self.request)
        self.job.tick(self.request)
        with self.assertRaisesRegex(ValueError, "not_activated"):
            self.job.manage_user(self.request, action)
        activation = {key: self.request[key] for key in (
            "version", "pairId", "operationId", "workerBundle", "topologyDigest")}
        activation.update(step="activate", revision="5", planDigest=self.job.validate_request(self.request))
        self.job.activate(self.request, activation)
        self.job.tick(self.request)
        applied = ["0"]
        ready = self.runtime.activation_ready
        self.runtime.activation_ready = lambda admitted: ready(admitted) and owner.desired()["revision"] == applied[0]
        committed = self.job.manage_user(self.request, action)
        self.assertTrue(committed["committed"])
        self.assertFalse(committed["applied"])
        desired = owner.desired()
        export = {"version": 1, "pairId": self.request["pairId"], "planDigest": action["planDigest"],
                  "userId": action["userId"], "usersRevision": "1", "usersConfigDigest": desired["configDigest"]}
        root = self.directory / "user-exports"
        with self.assertRaisesRegex(ValueError, "not_currently_verified"):
            self.job.export_user(self.request, export, 0, root)
        applied[0] = "1"
        receipt = self.job.export_user(self.request, export, 0, root)
        snapshot = private_record(Path(receipt["path"]))
        profile = owner.private_profile(action["userId"], "1")
        self.assertEqual(snapshot["nativeProfile"], profile)
        self.assertNotIn("nativeProfile", receipt)
        for line in profile.splitlines():
            if line.startswith(("PrivateKey = ", "PresharedKey = ")):
                self.assertNotIn(line.split(" = ", 1)[1], json.dumps(committed))
                self.assertNotIn(line.split(" = ", 1)[1], json.dumps(self.job.list_users(self.request)))
        self.assertEqual(self.job.export_user(self.request, export, 0, root), receipt)
        self.assertEqual(self.job.inspect_user_export(self.request, export, 0, root), receipt)
        export_path = Path(receipt["path"])
        original_bytes = export_path.read_bytes()
        for unsafe in ("symlink", "fifo", "wrong-pair", "foreign-file"):
            with self.subTest(inspect=unsafe):
                export_path.unlink()
                foreign = export_path.parent / "foreign"
                if unsafe == "symlink":
                    export_path.symlink_to(self.directory / "entry-service.json")
                elif unsafe == "fifo":
                    os.mkfifo(export_path, 0o600)
                else:
                    publish_record(export_path, {**snapshot, "pairId": str(uuid.uuid4())}
                                   if unsafe == "wrong-pair" else snapshot)
                    if unsafe == "foreign-file":
                        foreign.write_bytes(b"preserve foreign fixture")
                with self.assertRaises((ValueError, OSError)):
                    self.job.inspect_user_export(self.request, export, 0, root)
                if foreign.exists():
                    self.assertEqual(foreign.read_bytes(), b"preserve foreign fixture")
                    foreign.unlink()
                export_path.unlink()
                export_path.write_bytes(original_bytes)
                export_path.chmod(0o600)
        self.runtime.healthy = False
        revoke = {**action, "operationId": str(uuid.uuid4()), "expectedRevision": "1", "action": "revoke"}
        self.assertTrue(self.job.manage_user(self.request, revoke)["committed"])
        with self.assertRaises(ValueError):
            self.job.export_user(self.request, export, 0, root)
        # A lost SSH export response can still recover its public receipt after
        # revocation, without issuing or returning stale private profile bytes.
        self.assertEqual(self.job.inspect_user_export(self.request, export, 0, root), receipt)
        # Revocation must not strand a private snapshot, but cleanup must remain
        # bound to the original bytes and must never return the revoked profile.
        with self.assertRaises(ValueError):
            self.job.clean_user_export(self.request, export, 0, "f" * 64, root)
        self.assertEqual(private_record(Path(receipt["path"])), snapshot)
        self.assertTrue(self.job.clean_user_export(self.request, export, 0, receipt["sha256"], root)["cleaned"])
        self.assertFalse(Path(receipt["path"]).parent.exists())
        missing = self.job.inspect_user_export(self.request, export, 0, root)
        self.assertTrue(missing["missing"])
        self.assertNotIn("nativeProfile", missing)
        self.assertTrue(self.job.clean_user_export(self.request, export, 0, receipt["sha256"], root)["cleaned"])
        with self.assertRaises(ValueError):
            self.job.manage_user(self.request, {**action, "planDigest": "0" * 64})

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
        if protocol == "amnezia-ssxray":
            from entry_users import EntryUsers
            users_directory = self.directory / "users"
            users_directory.mkdir(mode=0o700)
            binding = hashlib.sha256(canonical({"spec": material["spec"], "material": material["material"]})).hexdigest()
            owner = EntryUsers(users_directory, material["spec"], material["material"], binding)
            self.runtime.users_owner = lambda: owner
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
        owner = self.runtime.users_owner()
        original = owner.private_profile(owner.shared_id, "0")
        action = {"version": 1, "pairId": self.request["pairId"],
                  "planDigest": self.job.validate_request(self.request), "operationId": str(uuid.uuid4()),
                  "expectedRevision": "0", "action": "rotate-shared", "userId": owner.shared_id, "name": ""}
        rotated = self.job.manage_user(self.request, action)
        self.assertTrue(rotated["committed"])
        self.assertFalse(rotated["applied"])  # Helper left the fixture unhealthy.
        self.runtime.healthy = True
        exported = self.job.export_device(self.request, 0, self.directory / "device-exports")
        payload = private_record(Path(exported["path"]))
        self.assertNotEqual(payload["nativeProfile"], original)
        self.assertEqual(payload["nativeProfile"], owner.private_profile(owner.shared_id, "1"))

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
        disable = self.job.manager.disable
        def disable_while_mutation_is_blocked(name):
            action = {"version": 1, "pairId": self.request["pairId"],
                      "planDigest": self.job.validate_request(self.request), "operationId": str(uuid.uuid4()),
                      "expectedRevision": "0", "action": "issue", "userId": str(uuid.uuid4()), "name": "fixture"}
            self.assertTrue(self.job.manage_user(self.request, action)["busy"])
            self.assertFalse(self.job.control(self.request)["running"])
            disable(name)
        self.job.manager.disable = disable_while_mutation_is_blocked
        self.assertTrue(self.job.stop(self.request, removal)["complete"])
        self.assertTrue(self.runtime.removed)
        self.assertFalse((self.directory / "gateway.json").exists())
        self.assertTrue(self.job.stop(self.request, removal)["complete"])
        self.assertFalse(self.job.tick(self.request))
        with self.assertRaises(ValueError):
            self.job.install(self.request)
        # The removal seal remains authoritative even if an interrupted/foreign
        # cleanup removed the public control record: old requests cannot recreate
        # a running desired state from missing control.
        self.job.service_path("-control.json").unlink()
        with self.assertRaisesRegex(ValueError, "exit_service_already_stopped"):
            self.job.install(self.request)
        self.assertFalse(self.job.service_path("-control.json").exists())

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
