import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[3] / "scripts/local-tests/two-hop-installer-ssh.sh"


class ColdBootstrapGuardTest(unittest.TestCase):
    def test_cold_mode_rejects_preseed_before_docker_effects(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root / "docker-called"
            docker = root / "docker"
            docker.write_text("#!/bin/sh\ntouch \"$DOCKER_CALLED\"\nexit 99\n")
            docker.chmod(0o700)
            env = dict(os.environ, PATH=str(root) + ":" + os.environ["PATH"],
                       DOCKER_CALLED=str(marker), AMNEZIA_TWO_HOP_INSTALL_COLD_BOOTSTRAP="1",
                       AMNEZIA_TWO_HOP_INSTALL_CACHED_BUILDKIT="0",
                       AMNEZIA_TWO_HOP_INSTALL_RUNTIME_CACHE="")
            for override in (
                {"AMNEZIA_TWO_HOP_INSTALL_CACHED_BUILDKIT": "1"},
                {"AMNEZIA_TWO_HOP_INSTALL_RUNTIME_CACHE": "amnezia-two-hop-public-cache-matrix-v1"},
                {"AMNEZIA_TWO_HOP_INSTALL_COLD_BOOTSTRAP": "unknown"},
            ):
                result = subprocess.run(["bash", str(SCRIPT)], env=dict(env, **override),
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 2)
                self.assertFalse(marker.exists())
