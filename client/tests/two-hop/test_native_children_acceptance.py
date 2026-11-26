import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

from installer_native_children_acceptance import GONE


class NativeChildObservationTest(unittest.TestCase):
    def check(self, pid, start):
        records = [{"pid": pid, "start": start, "exe": "/opt/AmneziaVPN/bin/openvpn"}]
        return subprocess.run([sys.executable, "-I", "-c", GONE, json.dumps(records)],
                              capture_output=True, timeout=3).returncode

    def test_live_exact_generation_is_not_mistaken_for_a_dead_child(self):
        start = Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()[19]
        self.assertNotEqual(self.check(os.getpid(), start), 0)
        self.assertEqual(self.check(os.getpid(), "different-generation"), 0)
        self.assertEqual(self.check(2147483647, start), 0)
