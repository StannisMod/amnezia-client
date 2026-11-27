import sys
from pathlib import Path
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
import health


class HealthDiagnosticsTest(unittest.TestCase):
    pair = "a1223344-5566-7788-9900-aabbccddeeff"
    key = b"k" * 32
    nonce = b"n" * 32

    def test_authenticated_negative_is_not_a_transit_timeout_or_ready(self):
        query = health.request(self.pair, self.key, self.nonce)
        negative = health.response(self.pair, self.key, query, False)
        self.assertIs(health.authenticated_state(self.pair, self.key, self.nonce, negative), False)
        self.assertFalse(health.accepted(self.pair, self.key, self.nonce, negative))
        self.assertIsNone(health.authenticated_state(self.pair, self.key, b"x" * 32, negative))
        self.assertIsNone(health.authenticated_state(self.pair, b"x" * 32, self.nonce, negative))
        for ready, expected in ((True, "ready"), (False, "exit-readiness-failed")):
            packet = health.response(self.pair, self.key, query, ready)
            with patch("health.secrets.token_bytes", return_value=self.nonce), \
                    patch("health.socket.socket") as socket:
                socket.return_value.__enter__.return_value.recv.return_value = packet
                self.assertEqual(health.probe_result(self.pair, self.key, "10.200.0.1", 18080), expected)
        with patch("health.socket.socket", side_effect=OSError("SECRET remote output")):
            self.assertEqual(health.probe_result(self.pair, self.key, "10.200.0.1", 18080),
                             "transit-unconfirmed")

    def test_diagnostics_reject_stale_foreign_and_untrusted_reason(self):
        status = {"pairId": self.pair, "instanceId": "fixture-instance",
                  "observedMonotonicMs": 10000, "hopHealthy": False,
                  "hopDiagnostic": "exit-readiness-failed"}
        def diagnosis(value=status, reachable=True):
            return health.path_diagnostic(reachable, value, self.pair, "fixture-instance", 10000)
        self.assertEqual(diagnosis(reachable=False), "entry-unreachable")
        self.assertEqual(diagnosis(), "exit-readiness-failed")
        self.assertEqual(diagnosis({**status, "observedMonotonicMs": 5000}), "stale")
        for changes in ({"observedMonotonicMs": 10001},
                        {"pairId": "foreign"}, {"instanceId": "old"}, {"hopHealthy": True},
                        {"hopDiagnostic": "SECRET remote tool output"}):
            with self.subTest(changes=changes):
                self.assertEqual(diagnosis({**status, **changes}), "unknown")
        self.assertEqual(diagnosis(None), "unknown")

    def test_timeout_is_bounded(self):
        with patch("health.socket.socket") as socket:
            for timeout in (0, -1, 2, float("nan"), float("inf"), True, "1"):
                with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                    health.probe_result(self.pair, self.key, "10.200.0.1", 18080, timeout)
            socket.assert_not_called()
