import os
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
import io
from unittest.mock import patch

from installer_large_flow import BLOCKED, CLIENT, SERVER


class InstallerLargeFlowTest(unittest.TestCase):
    def test_udp_integrity_diagnostics_distinguish_source_from_payload_without_data(self):
        for wrong_source, wrong_payload in ((True, False), (False, True), (True, True)):
            class Datagram:
                def __enter__(self): return self
                def __exit__(self, *_): pass
                def settimeout(self, value): self.deadline = value
                def connect(self, address): pass
                def sendall(self, packet): self.packet = packet
                def recv(self, size):
                    source = b"192.0.2.4" if wrong_source else b"192.0.2.3"
                    packet = b"x" * len(self.packet) if wrong_payload else self.packet
                    return source + b" " + packet
            output = io.StringIO()
            with patch("socket.socket", return_value=Datagram()), \
                    patch("os.urandom", return_value=b"private-sentinel"), \
                    patch.object(sys, "argv", ["probe", "192.0.2.2", "23002", "192.0.2.3", "udp", "16"]), \
                    redirect_stdout(output), redirect_stderr(output):
                with self.assertRaises(SystemExit) as exited:
                    exec(CLIENT, {})
            self.assertEqual(exited.exception.code, 76)
            self.assertEqual(output.getvalue(),
                             f"large_udp_mismatch source_match={not wrong_source} payload_match={not wrong_payload}\n")

    def test_udp_failures_have_fixed_categories_without_exception_or_payload_output(self):
        for failure, expected in ((TimeoutError("private diagnostic sentinel"), 77),
                                  (OSError("private diagnostic sentinel"), 78)):
            class Datagram:
                def __enter__(self): return self
                def __exit__(self, *_): pass
                def settimeout(self, value):
                    assert value == 10  # Diagnostic classification must not change the deadline.
                def connect(self, address): pass
                def sendall(self, packet):
                    assert len(packet) == 8192
                def recv(self, size): raise failure
            output = io.StringIO()
            with patch("socket.socket", return_value=Datagram()), \
                    patch.object(sys, "argv", ["probe", "192.0.2.2", "23002", "192.0.2.3", "udp", "8192"]), \
                    redirect_stdout(output), redirect_stderr(output):
                with self.assertRaises(SystemExit) as exited:
                    exec(CLIENT, {})
            self.assertEqual(exited.exception.code, expected)
            self.assertEqual(output.getvalue(), "")

    def test_real_tcp_and_udp_payloads_and_wrong_source_rejection(self):
        environment = dict(os.environ, AMNEZIA_LARGE_FLOW_PORT="0")
        server = subprocess.Popen([sys.executable, "-u", "-c", SERVER + "\nthreading.Event().wait()"],
                                  env=environment, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            port = server.stdout.readline().decode().strip()
            self.assertTrue(port.isdecimal())
            for transport, sizes in (("udp", (32, 1200, 4096, 8192)), ("tcp", (32, 1048576))):
                for size in sizes:
                    with self.subTest(transport=transport, size=size):
                        result = subprocess.run([sys.executable, "-c", CLIENT, "127.0.0.1", port,
                                                 "127.0.0.1", transport, str(size)],
                                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
                        self.assertEqual(result.returncode, 0)
            result = subprocess.run([sys.executable, "-c", CLIENT, "127.0.0.1", port,
                                     "192.0.2.99", "udp", "32"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
            self.assertNotEqual(result.returncode, 0)
            for transport in ("tcp", "udp"):
                # A usable listener of ANY origin must fail the zero-reply
                # negative probe; a source mismatch cannot masquerade as loss.
                result = subprocess.run([sys.executable, "-c", BLOCKED, "127.0.0.1", port, transport],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
                self.assertEqual(result.returncode, 74)
        finally:
            server.terminate()
            server.wait(timeout=10)
            server.stdout.close()
