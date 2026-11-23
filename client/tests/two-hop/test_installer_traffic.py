import subprocess
import unittest
from unittest.mock import patch

import installer_traffic_acceptance as fixture
from installer_dns_fixture import domain_answer


class InstallerTrafficWaitTest(unittest.TestCase):
    @staticmethod
    def reply(code=0, output=b""):
        return subprocess.CompletedProcess([], code, output, b"")

    def test_created_then_running_then_profile_is_not_stopped(self):
        with patch.object(fixture, "call", side_effect=[
            self.reply(1), self.reply(output=b"false\n"),
            self.reply(1), self.reply(output=b"true\n"),
            self.reply(),
        ]), patch.object(fixture.time, "sleep"):
            fixture.wait_for_profile("disposable-client")

    def test_disappearing_after_running_fails_promptly(self):
        with patch.object(fixture, "call", side_effect=[
            self.reply(1), self.reply(output=b"true\n"),
            self.reply(1), self.reply(1),
        ]), patch.object(fixture.time, "sleep"):
            with self.assertRaisesRegex(RuntimeError, "installer_client_stopped_before_profile"):
                fixture.wait_for_profile("disposable-client")


class InstallerDomainDnsTest(unittest.TestCase):
    @staticmethod
    def query(name, kind):
        return (b"\x12\x34\x01\0\0\1\0\0\0\0\0\0"
                + b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
                + b"\0" + kind.to_bytes(2, "big") + b"\0\1")

    def test_both_names_have_same_address_but_distinct_questions(self):
        for name in ("vpn.fixture.test", "direct.fixture.test"):
            query = self.query(name, 1)
            reply = domain_answer(query, lambda _: None)
            self.assertEqual(reply[:2], query[:2])
            self.assertEqual(reply[6:8], b"\0\1")
            self.assertEqual(reply[12:len(query)], query[12:])
            self.assertTrue(reply.endswith(b"\xc0\0\2\2"))

    def test_ipv6_is_empty_and_uncontrolled_names_use_fallback(self):
        self.assertEqual(domain_answer(self.query("vpn.fixture.test", 28), lambda _: None)[6:8], b"\0\0")
        self.assertEqual(domain_answer(self.query("other.test", 1), lambda _: b"fallback"), b"fallback")
