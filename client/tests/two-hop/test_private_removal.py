import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from host_service import erase_stopped_private_material


class PrivateRemovalTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.material = self.directory / "entry-material"
        self.material.mkdir(mode=0o700)
        self.secret = self.material / "material.json"
        self.write(self.secret)

    def tearDown(self):
        self.temporary.cleanup()

    def write(self, path):
        path.write_bytes(b"private fixture")
        path.chmod(0o600)

    def test_known_private_leaves_erased_public_and_foreign_files_preserved(self):
        self.write(self.directory / "gateway.json")
        self.write(self.directory / "request.json")
        self.write(self.material / "material-job.json")
        self.write(self.material / "unrelated")
        users = self.directory / "entry-users"
        users.mkdir(mode=0o700)
        self.write(users / "users.json")
        self.write(users / "users.lock")
        erase_stopped_private_material(self.directory, "entry")
        self.assertFalse(self.secret.exists())
        self.assertFalse((self.directory / "gateway.json").exists())
        self.assertFalse((self.directory / "request.json").exists())
        self.assertFalse((users / "users.json").exists())
        for path in (self.material / "material-job.json", self.material / "unrelated", users / "users.lock"):
            self.assertEqual(path.read_bytes(), b"private fixture")
        erase_stopped_private_material(self.directory, "entry")

    def test_unsafe_later_candidate_prevents_all_deletions(self):
        users = self.directory / "entry-users"
        users.mkdir(mode=0o700)
        path = users / "users.json"
        for kind in ("symlink", "fifo", "hardlink", "public"):
            with self.subTest(kind=kind):
                if kind == "symlink":
                    path.symlink_to(self.secret)
                elif kind == "fifo":
                    os.mkfifo(path, 0o600)
                elif kind == "hardlink":
                    os.link(self.secret, path)
                else:
                    self.write(path)
                    path.chmod(0o644)
                with self.assertRaisesRegex(ValueError, "unsafe_private_cleanup_file"):
                    erase_stopped_private_material(self.directory, "entry")
                self.assertTrue(self.secret.exists())
                path.unlink()

    def test_symlink_directory_not_followed(self):
        (self.directory / "entry-users").symlink_to(self.material, target_is_directory=True)
        with self.assertRaises(OSError):
            erase_stopped_private_material(self.directory, "entry")
        self.assertTrue(self.secret.exists())

    def test_exit_role_does_not_erase_entry_material(self):
        for name, leaves in {
            "exit-material": ("material.json",), "exit-identity": ("identity.json",),
            "exit-runtime-state": ("server.conf", "health.json"),
        }.items():
            root = self.directory / name
            root.mkdir(mode=0o700)
            for leaf in leaves:
                self.write(root / leaf)
        erase_stopped_private_material(self.directory, "exit")
        self.assertTrue(self.secret.exists())
        for path in ("exit-material/material.json", "exit-identity/identity.json",
                     "exit-runtime-state/server.conf", "exit-runtime-state/health.json"):
            self.assertFalse((self.directory / path).exists())

    def test_interrupted_private_writes_and_exact_crypto_scratch_are_erased(self):
        users = self.directory / "entry-users"
        users.mkdir(mode=0o700)
        scratch = users / ".entry-user-12345678"
        scratch.mkdir(mode=0o700)
        self.write(scratch / "ca.key")
        self.write(scratch / ".exit-material-12345678")
        (scratch / "client.crt").write_bytes(b"public fixture certificate")
        (scratch / "client.crt").chmod(0o644)
        self.write(self.directory / "gateway.pending")
        self.write(self.directory / ".import-12345678")
        self.write(self.material / ".exit-material-12345678")
        foreign = self.material / ".exit-material-not-ours"
        self.write(foreign)
        erase_stopped_private_material(self.directory, "entry")
        self.assertFalse(scratch.exists())
        self.assertFalse((self.directory / "gateway.pending").exists())
        self.assertFalse((self.directory / ".import-12345678").exists())
        self.assertFalse((self.material / ".exit-material-12345678").exists())
        self.assertTrue(foreign.exists())
        erase_stopped_private_material(self.directory, "entry")

    def test_foreign_file_in_reserved_scratch_blocks_cleanup_without_deletion(self):
        users = self.directory / "entry-users"
        users.mkdir(mode=0o700)
        scratch = users / ".entry-crl-12345678"
        scratch.mkdir(mode=0o700)
        self.write(scratch / "ca.key")
        self.write(scratch / "unrelated")
        with self.assertRaisesRegex(ValueError, "foreign_private_cleanup_scratch_file"):
            erase_stopped_private_material(self.directory, "entry")
        self.assertTrue(self.secret.exists())
        self.assertTrue((scratch / "ca.key").exists())
        self.assertTrue((scratch / "unrelated").exists())

    def test_exact_interrupted_import_alias_is_removed_but_external_hardlink_is_not(self):
        temporary = self.directory / ".import-12345678"
        self.write(temporary)
        destination = self.directory / "gateway.json"
        os.link(temporary, destination)
        external = self.directory / "unrelated"
        os.link(temporary, external)
        with self.assertRaisesRegex(ValueError, "unsafe_private_cleanup_file"):
            erase_stopped_private_material(self.directory, "entry")
        self.assertTrue(destination.exists())
        self.assertTrue(temporary.exists())
        self.assertTrue(self.secret.exists())
        external.unlink()
        erase_stopped_private_material(self.directory, "entry")
        self.assertFalse(destination.exists())
        self.assertFalse(temporary.exists())
        self.assertFalse(self.secret.exists())
