import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))

from exit_material_job import validate
from exit_protocol_data import canonical, initialize_wireguard
from gateway_runtime import save_private
from host_runtime import ExitRuntime
from status_fixture import ServedStatus
from test_exit_protocol_data import spec


@unittest.skipUnless(os.geteuid() == 0, "private root host runtime fixture")
class ExitHostRuntimeTest(unittest.TestCase):
    protocol = "amnezia-wireguard"

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.request = {
            "version": 1, "pairId": "11223344-5566-7788-9900-aabbccddeeff",
            "operationId": "a1223344-5566-7788-9900-aabbccddeeff", "revision": "2",
            "role": "exit", "topologyDigest": "0" * 64, "workerBundle": "c" * 64,
            "sourceDigest": "a" * 64, "imageId": "sha256:" + "b" * 64,
            "protocolSpec": spec(),
        }
        if self.protocol == "amnezia-ssxray":
            self.request["protocolSpec"] = {
                "protocol": self.protocol, "endpoint": "192.0.2.2", "port": 51820,
                "network": "10.200.0.0/24", "mtu": 1280, "transport": "tcp+udp"}
        binding, identity_request = validate(self.request)
        material = self.directory / "exit-material"
        material.mkdir(mode=0o700)
        count = []
        def keys(*_):
            count.append(1)
            return base64.b64encode(bytes([len(count)]) * 32) + b"\n"
        if self.protocol == "amnezia-ssxray":
            from exit_protocol_data import initialize_shadowsocks
            initialized = initialize_shadowsocks(material, self.request["protocolSpec"], binding)
        else:
            initialized = initialize_wireguard(material, spec(), binding, keys)
        identity = self.directory / "exit-identity"
        identity.mkdir(mode=0o700)
        save_private(identity / "identity.json", {"version": 1, "pairId": self.request["pairId"],
                     "adminKey": base64.b64encode(b"a" * 32).decode(),
                     "signingKey": base64.b64encode(b"s" * 64).decode()})
        pin = base64.b64encode(b"p" * 32).decode()
        save_private(self.directory / "exit-identity-job.json",
                     {"request": identity_request, "complete": True, "publicKey": pin})
        save_private(self.directory / "exit-material-job.json",
                     {"request": self.request, "complete": True,
                      "materialDigest": initialized["materialDigest"]})
        self.config = {
            "version": 1, "pairId": self.request["pairId"], "binding": binding,
            "materialDigest": initialized["materialDigest"], "publicKey": pin, "wan": "eth0",
            "health": {"address": "172.30.255.1", "adminPort": 62000, "clientPort": 62001,
                       "resolvers": ["1.1.1.1"]},
        }
        test = self

        class Docker:
            container = None
            generation = 0
            fail_start_reply = False
            source = test.request["sourceDigest"]
            def __init__(self):
                self.calls = []

            def inspect(self, name):
                return copy.deepcopy(self.container)

            def call(self, args):
                self.calls.append(args)
                if args[:2] == ["image", "inspect"]:
                    return json.dumps([{"Id": test.request["imageId"], "Config": {
                        "Labels": {"org.amnezia.two-hop.source": self.source}}}]).encode()
                if args[:2] == ["container", "create"]:
                    def values(flag):
                        return [args[index + 1] for index, value in enumerate(args) if value == flag]
                    labels = dict(raw.split("=", 1) for raw in values("--label"))
                    self.generation += 1
                    self.container = {
                        "Id": "container-" + str(self.generation), "State": {"Running": False},
                        "Config": {"Image": test.request["imageId"], "Entrypoint": ["python3"],
                                   "Cmd": test.runtime.command, "User": "0:0", "Labels": labels,
                                   "Env": values("--env")},
                        "HostConfig": {
                            "Privileged": False, "ReadonlyRootfs": True, "NetworkMode": "bridge",
                            "RestartPolicy": {"Name": "no"}, "CapDrop": values("--cap-drop"),
                            "CapAdd": values("--cap-add"), "SecurityOpt": values("--security-opt"),
                            "PidMode": "", "IpcMode": "private", "Memory": 512 * 1024**2,
                            "MemorySwap": 512 * 1024**2, "NanoCpus": 2000000000, "PidsLimit": 128,
                            "Sysctls": dict(raw.split("=", 1) for raw in values("--sysctl")),
                            "Tmpfs": dict(raw.split(":", 1) for raw in values("--tmpfs")),
                            "Devices": [{"PathOnHost": "/dev/net/tun", "PathInContainer": "/dev/net/tun",
                                         "CgroupPermissions": "rwm"}],
                            "PortBindings": {
                                raw.split(":")[1]: [{"HostIp": "", "HostPort": raw.split(":")[0]}]
                                for raw in values("--publish")},
                        },
                        "Mounts": [{"Type": "bind", "Source": source, "Destination": target,
                                    "RW": writable, "Propagation": "rprivate"}
                                   for target, (source, writable) in test.runtime.mounts.items()],
                    }
                elif args[:2] == ["container", "start"]:
                    self.container["State"]["Running"] = True
                    test.write_status()
                    if self.fail_start_reply:
                        raise RuntimeError("lost_start_reply")
                elif args[:2] == ["container", "stop"]:
                    self.container["State"]["Running"] = False
                elif args[:2] == ["container", "rm"]:
                    self.container = None
                else:
                    raise AssertionError("unexpected Docker operation")
                return b""

        self.docker = Docker()
        self.runtime = ExitRuntime(self.directory, self.request["imageId"], self.config, self.docker)
        # The exit runtime serves status over the authenticated in-memory API
        # with the identity adminKey staged above (b"a" * 32).
        self.status_api = ServedStatus(self, self.runtime.work, b"a" * 32)

    def write_status(self, **changes):
        value = {"version": 1, "pairId": self.config["pairId"], "binding": self.config["binding"],
                 "materialDigest": self.config["materialDigest"],
                 "instanceId": self.docker.container["Config"]["Labels"][ExitRuntime.INSTANCE_LABEL],
                 "processesRunning": True, "observedMonotonicMs": int(time.monotonic() * 1000),
                 "dnsEnabled": False, "dnsRunning": False}
        value.update(changes)
        self.status_api.publish(value)

    def test_create_reconcile_recreate_and_remove_preserve_keys(self):
        material = (self.directory / "exit-material/material.json").read_bytes()
        identity = (self.directory / "exit-identity/identity.json").read_bytes()
        self.assertFalse(self.runtime.reconcile_processes())
        self.assertTrue(self.runtime.reconcile_processes())
        old = self.docker.container["Config"]["Labels"][ExitRuntime.INSTANCE_LABEL]
        self.docker.container["State"]["Running"] = False
        self.assertFalse(self.runtime.reconcile_processes())
        self.assertTrue(self.runtime.reconcile_processes())
        self.assertNotEqual(old, self.docker.container["Config"]["Labels"][ExitRuntime.INSTANCE_LABEL])
        self.runtime.remove()
        self.assertIsNone(self.docker.container)
        self.assertEqual(material, (self.directory / "exit-material/material.json").read_bytes())
        self.assertEqual(identity, (self.directory / "exit-identity/identity.json").read_bytes())

    def test_stale_or_wrong_instance_is_not_process_acknowledgement(self):
        self.runtime.reconcile_processes()
        self.write_status(instanceId="wrong")
        self.assertFalse(self.runtime.reconcile_processes())
        self.write_status(observedMonotonicMs=0)
        self.assertFalse(self.runtime.reconcile_processes())
        self.assertEqual(self.docker.generation, 1)

    def test_foreign_or_mutated_container_is_never_removed(self):
        self.runtime.reconcile_processes()
        original = copy.deepcopy(self.docker.container)
        for field, changed in (("Privileged", True), ("NetworkMode", "host"),
                               ("ReadonlyRootfs", False), ("Memory", 0)):
            self.docker.container = copy.deepcopy(original)
            self.docker.container["HostConfig"][field] = changed
            calls = len(self.docker.calls)
            with self.assertRaises(ValueError):
                self.runtime.reconcile_processes()
            self.assertEqual(len(self.docker.calls), calls)

    def test_lost_start_reply_reconciles_without_duplicate_container(self):
        self.docker.fail_start_reply = True
        with self.assertRaises(RuntimeError):
            self.runtime.reconcile_processes()
        self.assertTrue(self.runtime.reconcile_processes())
        self.assertEqual(self.docker.generation, 1)

    def test_capability_prefix_normalization_preserves_exact_allowlist(self):
        self.runtime.reconcile_processes()
        self.docker.container["HostConfig"]["CapAdd"] = ["CAP_NET_ADMIN", "CAP_NET_BIND_SERVICE"]
        self.assertTrue(self.runtime.reconcile_processes())
        self.docker.container["HostConfig"]["CapAdd"].append("CAP_SYS_ADMIN")
        with self.assertRaises(ValueError):
            self.runtime.reconcile_processes()

    def test_wrong_image_source_refused_before_container_effects(self):
        self.docker.source = "f" * 64
        with self.assertRaises(ValueError):
            ExitRuntime(self.directory, self.request["imageId"], self.config, self.docker)
        self.assertFalse(any(call[:2] == ["container", "create"] for call in self.docker.calls))


class ShadowsocksExitHostRuntimeTest(ExitHostRuntimeTest):
    protocol = "amnezia-ssxray"

    def test_both_publications_required_and_no_extras_adopted(self):
        self.runtime.reconcile_processes()
        expected = {"51820/tcp", "51820/udp"}
        ports = self.docker.container["HostConfig"]["PortBindings"]
        self.assertEqual(set(ports), expected)
        for changed in ({"51820/tcp": ports["51820/tcp"]},
                        {**ports, "51821/udp": ports["51820/udp"]}):
            self.docker.container["HostConfig"]["PortBindings"] = changed
            with self.assertRaises(ValueError):
                self.runtime.owned()
