import copy
import hashlib
import os
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from exit_protocol_data import canonical, publish_record
from gateway_runtime import save_private
from host_runtime import MaterialEntryRuntime
import test_entry_material_job as material_fixture
from test_gateway_runtime import config


@unittest.skipUnless(os.geteuid() == 0, "private root host fixture")
class EntryHostRuntimeTest(unittest.TestCase):
    def setUp(self):
        self.material = material_fixture.EntryMaterialJobTest()
        self.material.setUp()
        self.addCleanup(self.material.doCleanups)
        self.material.job.run_once(self.material.request)
        self.directory = self.material.directory
        gateway = config("amnezia-wireguard")
        gateway["entryProtocol"] = "amnezia-wireguard"
        save_private(self.directory / "gateway.json", gateway)
        material = self.material.request
        self.request = {field: material[field] for field in (
            "version", "pairId", "operationId", "revision", "workerBundle", "topologyDigest")}
        self.request.update(step="prepare-entry", gatewayDigest=hashlib.sha256(canonical(gateway)).hexdigest(),
            runtime={"gatewayImage": material["imageId"], "entryImage": material["imageId"],
                     "entryProtocol": "amnezia-wireguard", "entryPort": material["protocolSpec"]["port"],
                     "entryTransport": "udp"})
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


if __name__ == "__main__":
    unittest.main()
