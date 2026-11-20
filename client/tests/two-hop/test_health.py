#!/usr/bin/env python3
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from health import Admission, ExitHealth, accepted, dns_answer, request, response

PAIR = str(uuid.uuid4())
KEY = bytes(range(32))
NONCE = bytes(reversed(range(32)))


class HealthTest(unittest.TestCase):
    def test_authentication_pair_binding_and_no_replay(self):
        packet = request(PAIR, KEY, NONCE)
        answer = response(PAIR, KEY, packet, True)
        self.assertTrue(accepted(PAIR, KEY, NONCE, answer))
        self.assertFalse(accepted(PAIR, KEY, bytes(32), answer))
        self.assertFalse(accepted(str(uuid.uuid4()), KEY, NONCE, answer))
        self.assertFalse(accepted(PAIR, bytes(32), NONCE, answer))
        self.assertFalse(accepted(PAIR, KEY, NONCE, answer + b"x"))
        self.assertFalse(accepted(PAIR, KEY, NONCE, answer[:-1] + bytes([answer[-1] ^ 1])))
        self.assertIsNone(response(PAIR, KEY, packet[:-1], True))
        self.assertIsNone(response(PAIR, bytes(32), packet, True))
        self.assertFalse(accepted(PAIR, KEY, NONCE, response(PAIR, KEY, packet, False)))

    def test_exit_status_is_closed_until_checked_and_expires_without_worker(self):
        health = ExitHealth(PAIR, KEY, lambda: True)
        packet = request(PAIR, KEY, NONCE)
        self.assertFalse(accepted(PAIR, KEY, NONCE, health.answer(packet)))
        with patch("health.time.monotonic", return_value=10.0):
            self.assertTrue(health.refresh())
            self.assertTrue(accepted(PAIR, KEY, NONCE, health.answer(packet)))
        with patch("health.time.monotonic", return_value=15.1):
            self.assertFalse(accepted(PAIR, KEY, NONCE, health.answer(packet)))
        health.check = lambda: False
        self.assertFalse(health.refresh())
        self.assertFalse(accepted(PAIR, KEY, NONCE, health.answer(packet)))

    def test_request_cannot_trigger_external_checks(self):
        def forbidden():
            raise AssertionError("network access in request handler")
        health = ExitHealth(PAIR, KEY, forbidden)
        self.assertIsNotNone(health.answer(request(PAIR, KEY, NONCE)))
        self.assertIsNone(health.answer(b"bad"))

    def test_admission_starts_closed_and_only_true_opens_it(self):
        installed = []
        admission = Admission("eth0", "hop0", "wg0", install=installed.append)
        self.assertFalse(installed[-1]["ready"])
        self.assertTrue(admission.refresh(lambda: True))
        self.assertTrue(installed[-1]["ready"])
        for answer in (False, None, "connected", 1):
            self.assertFalse(admission.refresh(lambda: answer))
            self.assertFalse(installed[-1]["ready"])
            self.assertFalse(admission.ready)
        def failed_probe():
            raise OSError("synthetic")
        self.assertFalse(admission.refresh(failed_probe))
        self.assertFalse(installed[-1]["ready"])

    def test_failed_policy_update_does_not_claim_readiness(self):
        admission = Admission("eth0", "hop0", install=lambda _: None)
        admission.refresh(lambda: True)
        def unavailable(_):
            raise OSError("synthetic")
        admission.install = unavailable
        with self.assertRaises(OSError):
            admission.refresh(lambda: True)
        self.assertFalse(admission.ready)

    def test_resolver_response_requires_matching_question_and_success(self):
        query = b"\x01\x02" + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + b"\x00\x00\x02\x00\x01"
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 2, 1, 60, 4) + b"\x01a\xc0\x0c"
        good = query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + query[12:] + answer
        self.assertTrue(dns_answer(query, good))
        for flags in (0x0100, 0x8183, 0x8380, 0x8980):
            bad = good[:2] + struct.pack("!H", flags) + good[4:]
            self.assertFalse(dns_answer(query, bad))
        self.assertFalse(dns_answer(query, good[:-25]))
        self.assertFalse(dns_answer(query, b"\x03\x04" + good[2:]))
        self.assertFalse(dns_answer(query, good[:-1]))
        self.assertFalse(dns_answer(query, good + b"trailing"))
        self.assertFalse(dns_answer(query, good[:17] + b"\xc0\x11" + good[19:]))


if __name__ == "__main__":
    unittest.main()
