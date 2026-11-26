import socket
import struct
import unittest

from installer_dns_fixture import domain_answer


class InstallerDnsFixtureTest(unittest.TestCase):
    def test_plain_and_edns_queries_get_bounded_controlled_answer(self):
        question = b"\x03vpn\x07fixture\x04test\0" + struct.pack("!HH", 1, 1)
        for additional in (b"", b"\0\0\x29\x04\xd0\0\0\0\0\0\0"):
            query = b"\x12\x34\x01\0\0\1\0\0\0\0" + struct.pack(
                "!H", bool(additional)) + question + additional
            answer = domain_answer(query, lambda _: None)
            self.assertIsNotNone(answer)
            self.assertEqual(answer[12:12 + len(question)], question)
            self.assertEqual(answer[-4:], socket.inet_aton("192.0.2.2"))
            self.assertEqual(answer[10:12], b"\0\0")
            self.assertEqual(len(answer), 12 + len(question) + 16)

    def test_truncated_opt_is_not_answered(self):
        question = b"\x03vpn\x07fixture\x04test\0" + struct.pack("!HH", 1, 1)
        query = b"\x12\x34\x01\0\0\1\0\0\0\0\0\1" + question
        self.assertIsNone(domain_answer(query + b"\0\0\x29", lambda _: None))
