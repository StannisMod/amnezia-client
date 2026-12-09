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


if __name__ == "__main__":
    unittest.main()
