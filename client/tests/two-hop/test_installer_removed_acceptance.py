from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from installer_removed_acceptance import CHECK


class InstalledRemovalObserverTest(unittest.TestCase):
    def test_each_expected_generation_is_checked_and_private_remnants_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = CHECK.replace("/opt/amnezia/two-hop", str(root / "pairs")).replace(
                'pathlib.Path("/var/lib")', "pathlib.Path(" + repr(str(root / "exports")) + ")")
            states = []
            for suffix in ("1", "2"):
                pair = "11223344-5566-4788-9900-aabbccddee0" + suffix
                state = root / "pairs" / pair / "state"
                state.mkdir(parents=True)
                (state / "entry-service-control.json").write_text('{"running":false}')
                (state / "private-export-removal.json").write_text(
                    '{"version":1,"pairId":"' + pair + '"}')
                states.append(state)

            def execute(expected):
                with patch.object(sys, "argv", ["check", "entry", str(expected)]), patch.object(
                        subprocess, "check_output",
                        side_effect=lambda args: b"not-found" if args[0] == "systemctl" else b"") as calls:
                    exec(source, {})
                    return calls.call_count

            self.assertEqual(execute(2), 4)
            with self.assertRaises(AssertionError):
                execute(1)  # Do not silently accept unexpected extra generations.
            (states[0] / "entry-material").mkdir()
            (states[0] / "entry-material/material.json").write_text("synthetic private remnant")
            with self.assertRaises(AssertionError):
                execute(2)  # The retired SOURCE is checked, not only the target.
