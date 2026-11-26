import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from exit_protocol_data import canonical, publish_record
from exit_material_job import ExitMaterialJob
from host_service import EntryServiceJob
from test_host_job import request


@unittest.skipUnless(os.geteuid() == 0 and Path("/.dockerenv").exists(),
                     "isolated root container CLI fixture")
class EntryUserCliTest(unittest.TestCase):
    def test_actual_cli_recovers_missing_export_receipt_without_private_material(self):
        value = request()
        value["pairId"] = str(uuid.uuid4())
        base = Path("/opt/amnezia/two-hop") / value["pairId"]
        base.mkdir(mode=0o700, parents=True)
        self.addCleanup(shutil.rmtree, base)
        state = base / "state"
        state.mkdir(mode=0o700)
        workers = base / "workers" / value["workerBundle"]
        workers.mkdir(mode=0o700, parents=True)
        source = Path(__file__).resolve().parents[2] / "server_scripts/two_hop"
        for module in source.glob("*.py"):
            shutil.copyfile(module, workers / module.name)
        digest = EntryServiceJob.validate_request(value)
        publish_record(state / "entry-service.json", value)
        publish_record(state / "entry-service-job.json",
                       {"request": value, "requestDigest": digest, "complete": True})
        action = {"version": 1, "pairId": value["pairId"], "planDigest": digest,
                  "userId": str(uuid.uuid4()), "usersRevision": "0", "usersConfigDigest": "a" * 64}
        raw = canonical(action)
        staged = state / "private-action.json"
        staged.write_bytes(raw)
        staged.chmod(0o600)
        action_digest = hashlib.sha256(raw).hexdigest()
        result = subprocess.run([sys.executable, "-B", "-E", "-s", str(workers / "host_service.py"),
                                 "--entry", "--inspect-user-export", "--state-dir", str(state), "--uid", "0",
                                 "--user-request", str(staged), "--user-request-sha256", action_digest],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=dict(os.environ, SUDO_UID="0"), timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(json.loads(result.stdout), {"version": 1, "pairId": value["pairId"],
                         "requestDigest": action_digest, "uid": 0, "missing": True})
        payload = canonical({"version": 1, "pairId": value["pairId"], "requestDigest": action_digest,
                             "planDigest": digest, "materialDigest": "a" * 64,
                             "protocol": "amnezia-wireguard", "nativeProfile": "private fixture"})
        root = Path("/var/lib/amnezia-two-hop-user-exports")
        receipt = ExitMaterialJob(state).publish_export(value, {
            "requestDigest": action_digest, "materialDigest": "a" * 64
        }, 0, payload, root, filename="device-profile.json")
        try:
            repeated = subprocess.run(result.args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      env=dict(os.environ, SUDO_UID="0"), timeout=15)
            self.assertEqual(repeated.returncode, 0, repeated.stderr.decode())
            self.assertEqual(json.loads(repeated.stdout), receipt)
            self.assertNotIn(b"private fixture", repeated.stdout)
        finally:
            ExitMaterialJob(state).clean_snapshot(value["pairId"], action_digest, 0, receipt["sha256"],
                                                  root, filename="device-profile.json")
