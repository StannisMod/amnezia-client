import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from host_runtime import Docker


class DockerNamespaceTest(unittest.TestCase):
    def test_exact_container_self_observation_without_host_proc_access(self):
        docker = Docker()
        container = {"Id": "a" * 64, "State": {"Running": True}}
        with patch.object(docker, "call", return_value=b"[4,12345]\n") as call, \
                patch("host_runtime.os.stat", side_effect=PermissionError("host_proc_denied")):
            self.assertEqual(docker.namespace(container), (4, 12345))
        args = call.call_args[0][0]
        self.assertEqual(args[:7], ["exec", "--user", "0:0", "a" * 64, "python3", "-I", "-c"])
        self.assertIn("/proc/self/ns/net", args[7])

    def test_missing_container_and_invalid_kernel_observations_fail_closed(self):
        docker = Docker()
        with patch.object(docker, "call") as call:
            for container in ({"Id": "name;command", "State": {"Running": True}},
                              {"Id": "a" * 64, "State": {"Running": False}}):
                with self.assertRaises(ValueError):
                    docker.namespace(container)
            call.assert_not_called()
        for value in ([True, 1], [0, 0], [-1, 1], [1], {"dev": 1, "ino": 2}):
            with patch.object(docker, "call", return_value=json.dumps(value).encode()):
                with self.assertRaises(ValueError):
                    docker.namespace({"Id": "a" * 64, "State": {"Running": True}})


if __name__ == "__main__":
    unittest.main()
