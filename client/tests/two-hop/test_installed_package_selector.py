import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[3] / "scripts/local-tests/two-hop-pending-installed-image.sh"


class InstalledPackageSelectorTest(unittest.TestCase):
    def test_directory_is_bound_before_docker_and_does_not_change_content_key(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "calls"
            docker = root / "docker"
            docker.write_text(
                "#!/usr/bin/env python3\n"
                "import json,os,sys\n"
                "with open(os.environ['DOCKER_CALLS'],'a') as f: f.write(json.dumps(sys.argv[1:])+'\\n')\n"
                "if sys.argv[1]=='run': print('a'*64)\n"
                "elif '--format' in sys.argv: print('sha256:'+'b'*64)\n"
            )
            docker.chmod(0o700)
            env = dict(os.environ, PATH=str(root) + ":" + os.environ["PATH"],
                       DOCKER_CALLS=str(log))
            images = []
            for subdir in ("pending-cancel-package", "domain-udp-package"):
                result = subprocess.run(
                    ["bash", str(SCRIPT)], env=dict(env, AMNEZIA_TWO_HOP_INSTALL_PACKAGE_SUBDIR=subdir),
                    capture_output=True, text=True, check=True)
                images.append(result.stdout)
                calls = [json.loads(line) for line in log.read_text().splitlines()]
                run = next(call for call in calls if call[0] == "run")
                self.assertIn("PACKAGE_DIRECTORY=" + subdir, run)
                self.assertIn("type=volume,source=amnezia-two-hop-full-build,target=/work,readonly", run)
                self.assertEqual(sum(call[0] == "run" for call in calls), 1)
                log.unlink()
            self.assertEqual(images[0], images[1])
            for invalid in ("../other", "/work/other", "bad;echo", "", "with space"):
                result = subprocess.run(
                    ["bash", str(SCRIPT)], env=dict(env, AMNEZIA_TWO_HOP_INSTALL_PACKAGE_SUBDIR=invalid),
                    capture_output=True, text=True)
                # Empty selects the documented default via shell's :- operator.
                if invalid == "":
                    self.assertEqual(result.returncode, 0)
                    log.unlink()
                else:
                    self.assertEqual(result.returncode, 2)
                    self.assertFalse(log.exists())
