#!/usr/bin/env python3
import base64
import copy
import fcntl
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from gateway_runtime import save_private
from host_runtime import EntryRuntime, PAIR_LABEL, ROLE_LABEL
from status_fixture import ServedStatus

PAIR = "11223344-5566-7788-9900-aabbccddeeff"
IMAGE = "registry.test/amnezia@sha256:" + "a" * 64


class FakeDocker:
    def __init__(self):
        self.containers = {}
        self.commands = []
        self.namespaces = {}
        self.volume_labels = {PAIR_LABEL: PAIR, ROLE_LABEL: "entry-data"}

    def inspect(self, name):
        return copy.deepcopy(self.containers.get(name))

    def namespace(self, container):
        return self.namespaces[container["Id"]]

    def call(self, arguments):
        self.commands.append(arguments)
        if arguments[:2] == ["volume", "inspect"]:
            return json.dumps([{"Labels": self.volume_labels}]).encode()
        command = arguments[1]
        if command == "create":
            name = arguments[arguments.index("--name") + 1]
            role = "gateway" if name.endswith("-gateway") else "entry"
            self.add(name, role, False)
            if "--network" in arguments:
                self.containers[name]["HostConfig"]["NetworkMode"] = arguments[arguments.index("--network") + 1]
        elif command == "start":
            self.containers[arguments[-1]]["State"]["Running"] = True
        elif command == "stop":
            self.containers[arguments[-1]]["State"]["Running"] = False
        elif command == "rm":
            self.containers.pop(arguments[-1])
        return b""

    def add(self, name, role, running=True, namespace=1):
        self.containers[name] = {
            "Id": name + "-id", "State": {"Running": running, "Pid": 100},
            "Config": {"Labels": {PAIR_LABEL: PAIR, ROLE_LABEL: role}, "Image": IMAGE},
            "HostConfig": {"NetworkMode": "bridge"},
        }
        self.namespaces[name + "-id"] = namespace


@unittest.skipUnless(os.geteuid() == 0, "host runtime fixtures require root")
class HostRuntimeTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.docker = FakeDocker()
        self.runtime = EntryRuntime(PAIR, self.directory, IMAGE, IMAGE, "amnezia-wireguard",
                                    51820, docker=self.docker, clock=lambda: 100)
        # The in-memory status API is authenticated with the gateway health key.
        status_key = base64.b64encode(b"h" * 32).decode()
        save_private(self.directory / "gateway.json", {"version": 1, "pairId": PAIR,
                                                       "health": {"key": status_key}})
        self.status_api = ServedStatus(self, self.directory, base64.b64decode(status_key))

    def tearDown(self):
        self.temporary.cleanup()

    def status(self, **changes):
        self.status_api.publish({
            "version": 1, "pairId": PAIR, "instanceId": "fixture-instance",
            "observedMonotonicMs": 100000, "hopHealthy": True, "admitted": False, **changes,
        })

    def pair(self, gateway_running=True, same_namespace=True):
        self.docker.add(self.runtime.gateway_name, "gateway", gateway_running)
        self.docker.add(self.runtime.entry_name, "entry", namespace=1 if same_namespace else 2)
        self.docker.containers[self.runtime.entry_name]["HostConfig"]["NetworkMode"] = (
            "container:" + self.docker.containers[self.runtime.gateway_name]["Id"])

    def test_gateway_created_without_listener_or_public_admission(self):
        self.assertFalse(self.runtime.reconcile_closed())
        creates = [c for c in self.docker.commands if c[:2] == ["container", "create"]]
        self.assertEqual(len(creates), 1)
        self.assertIn(self.runtime.gateway_name, creates[0])
        self.assertNotIn(self.runtime.entry_name, creates[0])
        self.assertFalse(json.loads((self.directory / "control.json").read_text())["admit"])

    def test_concurrent_reconciler_cannot_mutate_docker_or_control(self):
        fd = os.open(self.directory / "host-runtime.lock", os.O_CREAT | os.O_WRONLY, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.runtime.reconcile_closed()
            self.assertEqual(self.docker.commands, [])
            self.assertFalse((self.directory / "control.json").exists())
        finally:
            os.close(fd)

    def test_stopped_owner_restarts_only_after_old_listener_removed(self):
        self.pair(gateway_running=False)
        self.status()
        self.assertFalse(self.runtime.reconcile_closed())
        self.assertEqual([c[1] for c in self.docker.commands], ["stop", "rm", "start"])
        self.assertFalse((self.directory / "status.json").exists())
        self.assertNotIn(self.runtime.entry_name, self.docker.containers)

    def test_same_owner_id_but_different_actual_namespace_is_recreated(self):
        self.pair(same_namespace=False)
        self.status()
        self.assertFalse(self.runtime.reconcile_closed())
        actions = [c[1] for c in self.docker.commands if c[0] == "container"]
        self.assertEqual(actions, ["stop", "rm", "create", "start"])
        create = next(c for c in self.docker.commands if c[:2] == ["container", "create"])
        self.assertNotIn("--publish", create)
        self.assertNotIn("--pid", create)
        self.assertNotIn("--privileged", create)

    def test_matching_running_listener_and_closed_health_is_idempotent(self):
        self.pair()
        self.status()
        self.assertTrue(self.runtime.reconcile_closed())
        self.assertTrue(self.runtime.reconcile_closed())
        self.assertEqual(self.docker.commands, [])

    def test_authorized_admission_waits_for_gateway_observation(self):
        self.pair()
        self.status()
        self.assertFalse(self.runtime.reconcile(True))
        self.assertTrue(json.loads((self.directory / "control.json").read_text())["admit"])
        self.status(admitted=True)
        self.assertTrue(self.runtime.reconcile(True))
        self.assertEqual(self.docker.commands, [])

    def test_admitted_recovery_closes_before_restart_or_unhealthy_stop(self):
        for gateway_running, healthy in ((False, True), (True, False)):
            self.pair(gateway_running=gateway_running)
            self.status(admitted=True, hopHealthy=healthy)
            self.assertFalse(self.runtime.reconcile(True))
            self.assertFalse(json.loads((self.directory / "control.json").read_text())["admit"])

    def test_listener_observation_required_before_opening(self):
        self.pair()
        self.status()
        self.runtime.listener_running = lambda _: False
        self.assertFalse(self.runtime.reconcile(True))
        self.assertFalse(json.loads((self.directory / "control.json").read_text())["admit"])

    def test_stale_wrong_pair_open_or_unhealthy_status_stops_listener(self):
        for changes in ({"observedMonotonicMs": 94000}, {"observedMonotonicMs": 100001},
                        {"pairId": "other"}, {"version": True}, {"instanceId": ""},
                        {"admitted": True}, {"hopHealthy": False}):
            self.pair()
            self.status(**changes)
            self.docker.commands.clear()
            self.assertFalse(self.runtime.reconcile_closed())
            self.assertEqual([c[1] for c in self.docker.commands], ["stop"])

    def test_foreign_containers_and_images_are_not_adopted(self):
        for role in ("gateway", "entry"):
            self.pair()
            name = getattr(self.runtime, role + "_name")
            self.docker.containers[name]["Config"]["Labels"][PAIR_LABEL] = "other"
            self.docker.commands.clear()
            with self.assertRaises(ValueError):
                self.runtime.reconcile_closed()
            self.assertEqual(self.docker.commands, [])
        self.pair(gateway_running=False)
        self.docker.containers[self.runtime.gateway_name]["Config"]["Image"] = "other"
        with self.assertRaises(ValueError):
            self.runtime.reconcile_closed()

    def test_foreign_data_volume_is_not_mounted(self):
        self.docker.add(self.runtime.gateway_name, "gateway")
        self.docker.volume_labels = {}
        self.status()
        with self.assertRaises(ValueError):
            self.runtime.reconcile_closed()
        self.assertFalse(any(c[:2] == ["container", "create"] for c in self.docker.commands))

    def test_unpinned_images_and_invalid_endpoint_rejected(self):
        for image in ("amnezia:latest", "a@sha256:bad", "--privileged"):
            with self.assertRaises(ValueError):
                EntryRuntime(PAIR, self.directory, image, IMAGE, "amnezia-wireguard", 51820)
        with self.assertRaises(ValueError):
            EntryRuntime(PAIR, self.directory, IMAGE, IMAGE, "amnezia-wireguard", 51820, "tcp")


if __name__ == "__main__":
    unittest.main()
