import copy
import hashlib
import os
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from exit_protocol_data import canonical, publish_record
from gateway_runtime import save_private
from host_runtime import MaterialEntryRuntime, PAIR_LABEL, ROLE_LABEL
import test_entry_material_job as material_fixture
from test_gateway_runtime import config


@unittest.skipUnless(os.geteuid() == 0, "private root host fixture")
class EntryHostRuntimeTest(unittest.TestCase):
    entry_protocol = "amnezia-wireguard"
    transport = "udp"

    def setUp(self):
        self.material = material_fixture.EntryMaterialJobTest()
        if self.entry_protocol in ("amnezia-openvpn", "amnezia-ssxray"):
            self.material.protocol_spec = {
                "protocol": self.entry_protocol, "endpoint": "192.0.2.100", "port": 1194,
                "network": "10.201.0.0/24", "mtu": 1280, "transport": self.transport,
            }
        self.material.setUp()
        self.addCleanup(self.material.doCleanups)
        self.material.job.run_once(self.material.request)
        self.directory = self.material.directory
        gateway = config("amnezia-wireguard")
        gateway["entryProtocol"] = self.entry_protocol
        save_private(self.directory / "gateway.json", gateway)
        material = self.material.request
        self.request = {field: material[field] for field in (
            "version", "pairId", "operationId", "revision", "workerBundle", "topologyDigest")}
        self.request.update(step="prepare-entry", gatewayDigest=hashlib.sha256(canonical(gateway)).hexdigest(),
            runtime={"gatewayImage": material["imageId"], "entryImage": material["imageId"],
                     "entryProtocol": self.entry_protocol, "entryPort": material["protocolSpec"]["port"],
                     "entryTransport": self.transport})
        self.owner = MaterialEntryRuntime(self.request, self.directory, self.material.docker, clock=lambda: 100)

    def test_constructor_has_no_publication_and_no_prestaged_volume(self):
        self.assertFalse(self.owner.listener_path.exists())
        self.assertFalse(self.owner.listener_work.exists())
        self.assertEqual(self.owner.listener_config["binding"],
                         self.material.job.run_once(self.material.request)["requestDigest"])
        commands = []
        self.owner.docker.call = lambda args: commands.append(args)
        self.owner.create_entry({"Id": "f" * 64})
        self.assertEqual(len(commands), 1)
        command = commands[0]
        self.assertIn("container:" + "f" * 64, command)
        self.assertIn("--read-only", command)
        self.assertIn("--cap-drop", command)
        self.assertFalse(any("type=volume" in item for item in command))
        self.assertIn("/opt/amnezia/two_hop/entry_runtime.py", command)

    def test_wrong_operation_and_current_source_refused(self):
        request = copy.deepcopy(self.request)
        request["revision"] = "4"
        with self.assertRaises(ValueError):
            MaterialEntryRuntime(request, self.directory, self.material.docker)
        self.material.docker.source = "f" * 64
        with self.assertRaises(ValueError):
            MaterialEntryRuntime(self.request, self.directory, self.material.docker)

    def test_gateway_mounts_exclude_host_material_and_journals(self):
        commands = []
        self.owner.docker.call = lambda args: commands.append(args)
        self.owner.close_control()
        self.owner.create_gateway()
        command = commands[0]
        self.assertIn("--read-only", command)
        self.assertIn("AMNEZIA_TWO_HOP_GATEWAY_INSTANCE", " ".join(command))
        transports = ("tcp", "udp") if self.transport == "tcp+udp" else (self.transport,)
        self.assertEqual({command[index + 1] for index, value in enumerate(command)
                          if value == "--publish"},
                         {f"{self.owner.port}:{self.owner.port}/{item}" for item in transports})
        self.assertEqual(len(self.owner.gateway_mounts), 2)
        self.assertEqual(self.owner.gateway_mounts["/etc/amnezia-gateway.json"],
                         (str(self.directory / "gateway.json"), False))
        self.assertEqual(self.owner.gateway_mounts["/run/amnezia-two-hop"],
                         (str(self.directory / "gateway-runtime-state"), True))
        self.assertNotIn(f"source={self.directory},", " ".join(command))
        self.assertNotIn("entry-material", " ".join(command))

    def gateway_container(self):
        return {"State": {"Running": True}, "Config": {
            "Image": self.owner.gateway_image, "Entrypoint": ["python3"], "User": "0:0",
            "Cmd": self.owner.gateway_command, "Labels": {
                PAIR_LABEL: self.owner.pair_id, ROLE_LABEL: "gateway",
                self.owner.GATEWAY_CONFIG_LABEL: self.owner.gateway_digest,
                self.owner.GATEWAY_INSTANCE_LABEL: self.request["operationId"]},
            "Env": ["AMNEZIA_TWO_HOP_NAMESPACE=" + self.owner.pair_id,
                    "AMNEZIA_TWO_HOP_GATEWAY_INSTANCE=" + self.request["operationId"]]},
            "HostConfig": {"Privileged": False, "ReadonlyRootfs": True, "CapDrop": ["ALL"],
                "CapAdd": ["CAP_NET_ADMIN", "CAP_NET_BIND_SERVICE"], "SecurityOpt": ["no-new-privileges"],
                "RestartPolicy": {"Name": "no"}, "PidMode": "", "IpcMode": "private",
                "Memory": 512 * 1024**2, "MemorySwap": 512 * 1024**2, "NanoCpus": 2000000000,
                "PidsLimit": 128, "NetworkMode": "bridge",
                "Sysctls": {"net.ipv4.ip_forward": "1", "net.ipv4.conf.all.rp_filter": "0"},
                 "PortBindings": {str(self.owner.port) + "/" + item:
                                   [{"HostIp": "", "HostPort": str(self.owner.port)}]
                                  for item in (("tcp", "udp") if self.transport == "tcp+udp"
                                               else (self.transport,))},
                "Devices": [{"PathOnHost": "/dev/net/tun", "PathInContainer": "/dev/net/tun",
                             "CgroupPermissions": "rwm"}],
                "Tmpfs": {"/run": "rw,nosuid,nodev,noexec,size=16m,mode=755",
                          "/tmp": "rw,nosuid,nodev,noexec,size=16m,mode=1777"}},
            "Mounts": [{"Destination": target, "Type": "bind", "Propagation": "rprivate", "Source": source,
                        "RW": writable} for target, (source, writable) in self.owner.gateway_mounts.items()]}

    def test_gateway_inspection_and_instance_bound_health(self):
        container = self.gateway_container()
        self.owner.docker.inspect = lambda _: container
        self.owner.owned(self.owner.gateway_name, "gateway")
        self.owner.close_control()
        status = {"version": 1, "pairId": self.owner.pair_id, "instanceId": self.request["operationId"],
                  "observedMonotonicMs": 100000, "adapterGeneration": 1, "hopHealthy": True, "admitted": False}
        publish_record(self.owner.gateway_state / "status.json", status)
        self.assertEqual(self.owner.status(), status)
        publish_record(self.owner.gateway_state / "status.json", {**status, "instanceId": self.owner.pair_id})
        self.assertIsNone(self.owner.status())
        for changes in ({"Privileged": True}, {"CapAdd": ["NET_ADMIN", "NET_BIND_SERVICE", "SYS_ADMIN"]},
                        {"ReadonlyRootfs": False}, {"NetworkMode": "host"}, {"Sysctls": {}}):
            container = self.gateway_container()
            container["HostConfig"].update(changes)
            with self.assertRaises(ValueError):
                self.owner.owned(self.owner.gateway_name, "gateway")
        container = self.gateway_container()
        container["Mounts"][0]["RW"] = True
        with self.assertRaises(ValueError):
            self.owner.owned(self.owner.gateway_name, "gateway")

    def test_removal_uses_public_binding_after_private_material_and_gateway_loss(self):
        self.owner.close_control()
        (self.directory / "entry-material/material.json").unlink()
        (self.directory / "gateway.json").unlink()
        removal = MaterialEntryRuntime.for_removal(self.request, self.directory, self.material.docker)
        for start in (lambda: removal.reconcile(False), removal.create_gateway,
                      lambda: removal.create_entry({"Id": "f" * 64})):
            with self.assertRaises(ValueError):
                start()
        container = self.gateway_container()
        actions = []
        self.material.docker.inspect = lambda name: container if name == removal.gateway_name else None
        def call(arguments):
            nonlocal container
            actions.append(arguments[1])
            if arguments[1] == "stop":
                container["State"]["Running"] = False
            if arguments[1] == "rm":
                container = None
        self.material.docker.call = call
        removal.remove()
        self.assertEqual(actions, ["stop", "rm"])
        self.assertIsNone(container)
        self.assertFalse((self.directory / "entry-material/material.json").exists())
        self.assertFalse((self.directory / "gateway.json").exists())
        removal.remove()

    def test_process_observation_is_fresh_and_instance_bound(self):
        self.owner.listener_work.mkdir(mode=0o700)
        instance = "a1223344-5566-7788-9900-aabbccddeeff"
        container = {"Config": {"Labels": {self.owner.INSTANCE_LABEL: instance}}}
        status = {**self.owner.listener_config, "processesRunning": True,
                  "instanceId": instance, "observedMonotonicMs": 100000}
        publish_record(self.owner.listener_work / "status.json", status)
        self.assertTrue(self.owner.listener_running(container))
        for changes in ({"observedMonotonicMs": 0}, {"instanceId": self.request["pairId"]},
                        {"binding": "f" * 64}, {"ready": True}):
            publish_record(self.owner.listener_work / "status.json", {**status, **changes})
            self.assertFalse(self.owner.listener_running(container))


class OpenVpnUdpEntryHostRuntimeTest(EntryHostRuntimeTest):
    entry_protocol = "amnezia-openvpn"

    def test_transport_mismatch_refused_before_runtime_effects(self):
        request = copy.deepcopy(self.request)
        request["runtime"]["entryTransport"] = "tcp" if self.transport == "udp" else "udp"
        for constructor in (MaterialEntryRuntime, MaterialEntryRuntime.for_removal):
            with self.assertRaises(ValueError):
                constructor(request, self.directory, self.material.docker)


class ShadowsocksEntryHostRuntimeTest(OpenVpnUdpEntryHostRuntimeTest):
    entry_protocol = "amnezia-ssxray"
    transport = "tcp+udp"


class OpenVpnTcpEntryHostRuntimeTest(OpenVpnUdpEntryHostRuntimeTest):
    transport = "tcp"


if __name__ == "__main__":
    unittest.main()
