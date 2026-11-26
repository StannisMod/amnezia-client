import hashlib
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from gateway_runtime import private_json, save_private
from import_staged import clean_registered_private_inputs, remember_private_input


@unittest.skipUnless(os.geteuid() == 0, "root-owned private input receipt fixture")
class PrivateInputRemovalTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.pair = str(uuid.uuid4())
        digest = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        self.staging = Path("/var/tmp") / ("amnezia-two-hop-user-0-" + digest)
        self.staging.mkdir(mode=0o700)
        self.addCleanup(lambda: shutil.rmtree(self.staging) if self.staging.exists() else None)
        self.path = self.staging / "request.json"
        self.raw = b"private fixture bytes"
        self.path.write_bytes(self.raw)
        self.path.chmod(0o600)
        self.digest = hashlib.sha256(self.raw).hexdigest()

    def remember(self):
        fd = remember_private_input(self.directory, self.pair, self.path, 0, self.digest)
        os.close(fd)

    def test_durable_public_receipt_exact_cleanup_and_foreign_file_preservation(self):
        self.remember()
        index = private_json(self.directory / "private-input-receipts.json")
        self.assertEqual(index["pairId"], self.pair)
        self.assertEqual(len(index["inputs"]), 1)
        self.assertNotIn(self.raw.decode(), str(index))
        foreign = self.staging / "public-worker.py"
        foreign.write_bytes(b"preserve fixture module")
        self.path.write_bytes(b"changed bytes")
        with self.assertRaisesRegex(ValueError, "private_input_cleanup_conflict"):
            clean_registered_private_inputs(self.directory, self.pair)
        self.assertTrue(self.path.exists())
        self.assertEqual(private_json(self.directory / "private-input-receipts.json"), index)
        self.path.write_bytes(self.raw)
        clean_registered_private_inputs(self.directory, self.pair)
        self.assertFalse(self.path.exists())
        self.assertEqual(foreign.read_bytes(), b"preserve fixture module")
        self.assertEqual(private_json(self.directory / "private-input-receipts.json")["inputs"], {})
        clean_registered_private_inputs(self.directory, self.pair)

    def test_sealed_pair_rejects_late_input_without_leaving_private_bytes(self):
        save_private(self.directory / "private-export-removal.json", {"version": 1, "pairId": self.pair})
        with self.assertRaisesRegex(ValueError, "private_inputs_already_stopped"):
            self.remember()
        self.assertFalse(self.path.exists())
        self.assertFalse(self.staging.exists())
        self.assertEqual(private_json(self.directory / "private-input-receipts.json")["inputs"], {})

    def test_symlink_fifo_hardlink_wrong_uid_and_foreign_pair_never_deleted(self):
        self.remember()
        with self.assertRaises(ValueError):
            clean_registered_private_inputs(self.directory, str(uuid.uuid4()))
        for kind in ("symlink", "fifo", "hardlink", "wrong-uid"):
            with self.subTest(kind=kind):
                self.path.unlink()
                other = self.directory / "foreign"
                other.write_bytes(self.raw)
                other.chmod(0o600)
                if kind == "symlink":
                    self.path.symlink_to(other)
                elif kind == "fifo":
                    os.mkfifo(self.path, 0o600)
                elif kind == "hardlink":
                    os.link(other, self.path)
                else:
                    self.path.write_bytes(self.raw)
                    self.path.chmod(0o600)
                    os.chown(self.path, 65534, 65534)
                with self.assertRaises((ValueError, OSError)):
                    clean_registered_private_inputs(self.directory, self.pair)
                self.assertTrue(os.path.lexists(self.path))
                self.assertEqual(other.read_bytes(), self.raw)
        self.path.unlink()

    def test_removal_cannot_race_a_registered_input_effect(self):
        fd = remember_private_input(self.directory, self.pair, self.path, 0, self.digest)
        try:
            with self.assertRaises(BlockingIOError):
                clean_registered_private_inputs(self.directory, self.pair)
            self.assertEqual(self.path.read_bytes(), self.raw)
        finally:
            os.close(fd)
        clean_registered_private_inputs(self.directory, self.pair)
        self.assertFalse(self.path.exists())

    def test_missing_input_recovery_and_foreign_removal_seal(self):
        self.remember()
        self.path.unlink()
        self.staging.rmdir()
        clean_registered_private_inputs(self.directory, self.pair)
        self.assertEqual(private_json(self.directory / "private-input-receipts.json")["inputs"], {})
        self.staging.mkdir(mode=0o700)
        self.path.write_bytes(self.raw)
        self.path.chmod(0o600)
        save_private(self.directory / "private-export-removal.json",
                     {"version": 1, "pairId": str(uuid.uuid4())})
        with self.assertRaisesRegex(ValueError, "private_input_removal_pair_changed"):
            self.remember()
        self.assertEqual(self.path.read_bytes(), self.raw)
