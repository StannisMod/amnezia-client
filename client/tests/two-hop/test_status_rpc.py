#!/usr/bin/env python3
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
import status_rpc


class StatusRpcTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.key = b"k" * 32
        self.server = status_rpc.StatusServer(self.directory / status_rpc.SOCKET_NAME, self.key)
        self.server.start()
        self.addCleanup(self.server.stop)

    def record(self, **changes):
        return {"version": 1, "pairId": "p", "observedMonotonicMs": 1, **changes}

    def test_roundtrip_returns_published_record(self):
        record = self.record(processesRunning=True)
        self.server.publish(record)
        self.assertEqual(status_rpc.query(self.server.path, self.key), record)

    def test_unstarted_second_instance_cannot_delete_live_socket(self):
        # The entry runtime constructs its server before acquiring the flock;
        # a conflicting invocation stops its never-started server in finally.
        # That must never unlink the live owner's socket (review finding).
        self.server.publish(self.record(processesRunning=True))
        rival = status_rpc.StatusServer(self.server.path, self.key)
        rival.stop()
        self.assertTrue(self.server.path.exists())
        self.assertIsNotNone(status_rpc.query(self.server.path, self.key))
        # An owner whose socket was already replaced by a newer instance must
        # not delete the replacement either.
        replaced = status_rpc.StatusServer(self.server.path, self.key)
        replaced.start()
        try:
            replaced.publish(self.record(processesRunning=False))
            self.server.stop()  # stale owner: different inode at the path now
            self.assertTrue(self.server.path.exists())
            self.assertEqual(status_rpc.query(self.server.path, self.key)["processesRunning"], False)
        finally:
            replaced.stop()

    def test_wrong_key_is_rejected(self):
        self.server.publish(self.record())
        self.assertIsNone(status_rpc.query(self.server.path, b"x" * 32))

    def test_short_key_is_rejected_client_side(self):
        self.assertIsNone(status_rpc.query(self.server.path, b"short"))

    def test_stale_record_is_never_answered(self):
        now = {"t": time.monotonic()}
        server = status_rpc.StatusServer(self.directory / "stale.sock", self.key, clock=lambda: now["t"])
        server.start()
        self.addCleanup(server.stop)
        server.publish(self.record())
        now["t"] += 60  # The supervision loop died a minute ago.
        self.assertIsNone(status_rpc.query(server.path, self.key))

    def test_never_published_record_is_never_answered(self):
        self.assertIsNone(status_rpc.query(self.server.path, self.key))

    def test_missing_socket_fails_closed(self):
        self.assertIsNone(status_rpc.query(self.directory / "absent.sock", self.key))

    def test_regular_file_refuses_to_serve(self):
        path = self.directory / "planted.sock"
        path.write_bytes(b"not a socket")
        self.assertIsNone(status_rpc.query(path, self.key))
        with self.assertRaises(ValueError):
            status_rpc.StatusServer(path, self.key).start()

    def test_decode_key_validates_base64_shape(self):
        import base64
        self.assertEqual(status_rpc.decode_key(base64.b64encode(b"a" * 32).decode()), b"a" * 32)
        for bad in ("fixture", base64.b64encode(b"a" * 31).decode(), 7):
            with self.assertRaises(ValueError):
                status_rpc.decode_key(bad)

    def test_derive_key_is_domain_separated_from_public_digests(self):
        material = b"secret-material"
        derived = status_rpc.derive_key(material)
        import hashlib
        public = hashlib.sha256(material).digest()
        self.assertNotEqual(derived, public)
        self.assertEqual(len(derived), 32)

    def test_oversized_record_is_not_served(self):
        self.server.publish({"blob": "x" * 8192})
        self.assertIsNone(status_rpc.query(self.server.path, self.key))

    def test_sigkilled_owner_leaves_dangling_socket_that_fails_closed(self):
        # A SIGKILLed runtime cannot run finally: its socket file stays on
        # disk while no process accepts connections. Readers must get None,
        # never a stale record, and the file must still be replaceable.
        import signal
        import subprocess
        program = (
            "import sys; sys.path.insert(0, %r); import status_rpc, time\n"
            "server = status_rpc.StatusServer(%r, %r)\n"
            "server.start(); server.publish({'version': 1, 'alive': True})\n"
            "print('ready', flush=True)\n"
            "time.sleep(60)\n") % (str(status_rpc.__path__[0]) if hasattr(status_rpc, "__path__")
                                    else str(Path(status_rpc.__file__).parent),
                                   str(self.directory / "killed.sock"), self.key)
        child = subprocess.Popen([sys.executable, "-c", program],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            self.assertEqual(child.stdout.readline().strip(), b"ready")
            self.assertIsNotNone(status_rpc.query(self.directory / "killed.sock", self.key))
            child.send_signal(signal.SIGKILL)
            child.wait(timeout=10)
            # The socket file survives the kill...
            self.assertTrue((self.directory / "killed.sock").exists())
            # ...but answers nothing, exactly like a dead runtime.
            self.assertIsNone(status_rpc.query(self.directory / "killed.sock", self.key))
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)


if __name__ == "__main__":
    unittest.main()
