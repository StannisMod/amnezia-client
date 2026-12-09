"""Test fixture: serve status records over the real in-memory status API.

Replaces the old status.json file fixtures. The server enforces real-clock
freshness, so publish() immediately before asserting, exactly like a live
supervision loop would.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
import status_rpc


class ServedStatus:
    def __init__(self, test, directory, key):
        self.server = status_rpc.StatusServer(Path(directory) / status_rpc.SOCKET_NAME, key)
        self.server.start()
        test.addCleanup(self.server.stop)

    def publish(self, record):
        # A reconciled container removes the stale socket of the dead runtime
        # instance; a restarted runtime re-creates it. Model that here.
        if not self.server.path.exists():
            self.server.stop()
            self.server.start()
        self.server.publish(record)
        return record
