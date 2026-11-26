"""Execute the actual Python programs embedded in the Qt SSH user worker."""
import ast
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


def program(function):
    source = (Path(__file__).resolve().parents[2] /
              "core/controllers/selfhosted/twoHopSshWorker.cpp").read_text()
    body = source.split("ErrorCode " + function + "(", 1)[1]
    literals = re.search(r"const auto script = QStringLiteral\((.*?)\);\n", body, re.S).group(1)
    return "".join(ast.literal_eval(literal) for literal in re.findall(r'"(?:[^"\\]|\\.)*"', literals))


class CppUserTransferTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.directory = self.root / "action"
        self.payload = '{"name":"Закрытая метка","action":"issue"}'.encode()
        self.digest = hashlib.sha256(self.payload).hexdigest()

    def stage(self, uid=None):
        return subprocess.run([sys.executable, "-I", "-c", program("stageUserAction"),
                               str(self.directory), str(os.geteuid() if uid is None else uid),
                               str(len(self.payload)), self.digest], capture_output=True, timeout=3)

    def clean(self):
        return subprocess.run([sys.executable, "-I", "-c", program("cleanStagedUserActionMetadata"),
                               str(self.directory / "request.json"), str(len(self.payload)), self.digest],
                              capture_output=True, timeout=3)

    def write(self, data=None):
        path = self.directory / "request.json"
        path.write_bytes(self.payload if data is None else data)
        path.chmod(0o600)
        return path

    def test_private_creation_identical_replay_and_exact_cleanup(self):
        result = self.stage()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), b"empty")
        self.assertEqual(self.directory.stat().st_mode & 0o777, 0o700)
        path = self.write()
        inode = path.stat().st_ino
        result = self.stage()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), b"present")
        self.assertEqual(path.stat().st_ino, inode)
        result = self.clean()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), b"cleaned")
        self.assertFalse(self.directory.exists())
        self.assertNotIn(self.payload, result.stdout + result.stderr)
        self.assertEqual(self.clean().returncode, 0)

    def test_cleanup_recovers_before_upload_and_preserves_partial_or_foreign_bytes(self):
        self.assertEqual(self.stage().returncode, 0)
        self.assertEqual(self.clean().returncode, 0)
        self.assertFalse(self.directory.exists())
        self.assertEqual(self.stage().returncode, 0)
        path = self.write(self.payload[:3])
        self.assertNotEqual(self.clean().returncode, 0)
        self.assertEqual(path.read_bytes(), self.payload[:3])

    def test_changed_file_rejected_without_overwrite_or_delete(self):
        self.assertEqual(self.stage().returncode, 0)
        path = self.write(b"x" * len(self.payload))
        self.assertNotEqual(self.stage().returncode, 0)
        self.assertNotEqual(self.clean().returncode, 0)
        self.assertEqual(path.read_bytes(), b"x" * len(self.payload))

    def test_fifo_and_symlink_are_rejected_without_blocking_or_following(self):
        self.assertEqual(self.stage().returncode, 0)
        path = self.directory / "request.json"
        os.mkfifo(path, 0o600)
        self.assertNotEqual(self.stage().returncode, 0)
        self.assertNotEqual(self.clean().returncode, 0)
        path.unlink()
        other = self.root / "unrelated"
        other.write_bytes(b"preserve")
        path.symlink_to(other)
        self.assertNotEqual(self.stage().returncode, 0)
        self.assertNotEqual(self.clean().returncode, 0)
        self.assertEqual(other.read_bytes(), b"preserve")

    def test_wrong_uid_and_foreign_directory_content_are_not_removed(self):
        self.assertNotEqual(self.stage(os.geteuid() + 1).returncode, 0)
        self.assertFalse(self.directory.exists())
        self.assertEqual(self.stage().returncode, 0)
        self.write()
        other = self.directory / "unrelated"
        other.write_bytes(b"preserve")
        self.assertNotEqual(self.clean().returncode, 0)
        self.assertEqual(other.read_bytes(), b"preserve")
        self.assertEqual((self.directory / "request.json").read_bytes(), self.payload)

    def test_hardlink_and_unsafe_directory_modes_are_preserved(self):
        self.assertEqual(self.stage().returncode, 0)
        path = self.write()
        alias = self.root / "alias"
        os.link(path, alias)
        self.assertNotEqual(self.clean().returncode, 0)
        self.assertEqual(path.read_bytes(), self.payload)
        self.assertEqual(alias.read_bytes(), self.payload)
        alias.unlink()
        self.directory.chmod(0o770)
        self.assertNotEqual(self.clean().returncode, 0)
        self.assertEqual(path.read_bytes(), self.payload)
        self.directory.chmod(0o700)
        self.assertEqual(self.clean().returncode, 0)

    @unittest.skipUnless(os.geteuid() == 0, "root reviewed-owner cleanup fixture")
    def test_root_cleanup_checks_recorded_owner_instead_of_adopting_current_uid(self):
        self.assertEqual(self.stage().returncode, 0)
        path = self.write()
        os.chown(path, 65534, 65534)
        os.chown(self.directory, 65534, 65534)
        self.assertNotEqual(self.clean().returncode, 0)
        self.assertEqual(path.read_bytes(), self.payload)
        result = subprocess.run([sys.executable, "-I", "-c", program("cleanStagedUserActionMetadata"),
                                 str(path), str(len(self.payload)), self.digest, "65534"],
                                capture_output=True, timeout=3)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertFalse(self.directory.exists())


if __name__ == "__main__":
    unittest.main()
