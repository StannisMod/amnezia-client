import ast
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid


def program():
    source = (Path(__file__).resolve().parents[2] /
              "core/controllers/selfhosted/twoHopSshWorker.cpp").read_text()
    body = source.split("TwoHopSshWorker::verifyUnpreparedRoleAbsentPersisted(", 1)[1]
    literals = re.search(r"const auto script = QStringLiteral\((.*?)\);\n", body, re.S).group(1)
    return "".join(ast.literal_eval(part) for part in re.findall(r'"(?:[^"\\]|\\.)*"', literals))


@unittest.skipUnless(os.geteuid() == 0 and Path("/.dockerenv").exists(), "isolated root absence fixture")
class UnpreparedAbsenceTest(unittest.TestCase):
    def setUp(self):
        self.pair = str(uuid.uuid4())
        self.base = Path("/opt/amnezia/two-hop") / self.pair
        self.base.mkdir(mode=0o700, parents=True)
        self.addCleanup(shutil.rmtree, self.base)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.bin = Path(temporary.name)
        self.tool("systemctl", "printf 'LoadState=not-found\\nActiveState=inactive\\n'\n")
        self.tool("docker", "exit 0\n")

    def tool(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o700)

    def run_probe(self, role="entry"):
        request = {"version": 1, "pairId": self.pair, "operationId": str(uuid.uuid4()), "revision": "7",
                   "step": "remove-" + role, "topologyDigest": "a" * 64, "check": "unprepared-role-absent"}
        raw = json.dumps(request, sort_keys=True, separators=(",", ":")).encode()
        code = "import base64;exec(base64.b64decode('" + base64.b64encode(program().encode()).decode() + "'))"
        self.assertNotIn("\n", code)
        result = subprocess.run([sys.executable, "-I", "-c", code, base64.b64encode(raw).decode()],
                                capture_output=True, env=dict(os.environ, PATH=str(self.bin)), timeout=7)
        return result, hashlib.sha256(raw).hexdigest()

    def test_actual_program_proves_absence_for_both_roles(self):
        for role in ("entry", "exit"):
            result, digest = self.run_probe(role)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            receipt = json.loads(result.stdout)
            self.assertTrue(receipt["absent"] and receipt["complete"])
            self.assertEqual(receipt["requestDigest"], digest)

    def test_private_state_or_service_or_any_container_prevents_absence(self):
        state = self.base / "state"
        state.mkdir(mode=0o700)
        private = state / "gateway.json"
        private.write_bytes(b"preserve private fixture")
        private.chmod(0o600)
        result, _ = self.run_probe()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(private.read_bytes(), b"preserve private fixture")
        private.unlink()
        self.tool("systemctl", "printf 'LoadState=loaded\\nActiveState=inactive\\n'\n")
        self.assertNotEqual(self.run_probe()[0].returncode, 0)
        self.tool("systemctl", "printf 'LoadState=not-found\\nActiveState=inactive\\n'\n")
        self.tool("docker", "printf 'fixture-owned-container\\n'\n")
        self.assertNotEqual(self.run_probe()[0].returncode, 0)
        self.tool("docker", "exit 1\n")
        self.assertNotEqual(self.run_probe()[0].returncode, 0)
