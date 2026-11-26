import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
import uuid

from installer_stopped_replay_acceptance import PROGRAM


@unittest.skipUnless(os.geteuid() == 0 and Path("/.dockerenv").exists(), "isolated root replay fixture")
class StoppedReplayAcceptanceTest(unittest.TestCase):
    def test_actual_worker_clis_reject_sealed_role_without_docker_or_private_recreation(self):
        pair = str(uuid.uuid4())
        base = Path("/opt/amnezia/two-hop") / pair
        base.mkdir(mode=0o700, parents=True)
        self.addCleanup(shutil.rmtree, base)
        state = base / "state"
        state.mkdir(mode=0o700)
        workers = base / "workers" / ("c" * 64)
        workers.mkdir(mode=0o700, parents=True)
        source = Path(__file__).resolve().parents[2] / "server_scripts/two_hop"
        for path in source.glob("*.py"):
            shutil.copyfile(path, workers / path.name)
        def save(name, value):
            path = state / name
            path.write_text(json.dumps(value))
            path.chmod(0o600)
        save("private-export-removal.json", {"version": 1, "pairId": pair})
        # Credential cleanup deliberately preserves directories/public journals
        # and unknown files; emptiness is not the secret-erasure criterion.
        for name in ("entry-material", "entry-users", "entry-listener-state",
                     "exit-material", "exit-identity", "exit-runtime-state"):
            (state / name).mkdir(mode=0o700)
        for role in ("entry", "exit"):
            request = {"version": 1, "pairId": pair, "operationId": str(uuid.uuid4()), "revision": "2",
                       "role": role, "topologyDigest": "a" * 64, "workerBundle": "c" * 64,
                       "sourceDigest": "b" * 64, "imageId": "sha256:" + "d" * 64}
            if role == "exit":
                save("exit-identity-job.json", {"request": request})
            material = request | {"protocolSpec": {"protocol": "amnezia-wireguard", "endpoint": "192.0.2.100",
                         "port": 51820, "network": "10.201.0.0/24", "mtu": 1280, "awg": {}}}
            save(role + "-material-job.json", {"request": material})
            result = subprocess.run([sys.executable, "-I", "-c", PROGRAM, pair, role],
                                    capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertIn(("stopped " + role + " rejects").encode(), result.stdout)
