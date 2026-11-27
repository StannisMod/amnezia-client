"""Exercise the actual installed-driver outage predicate on loopback sockets."""
import ast
from pathlib import Path
import socket
import subprocess
import sys
import threading
import unittest


class InstalledNoReplyTest(unittest.TestCase):
    def predicate(self, runner=None):
        source = Path(__file__).with_name("installer_traffic_acceptance.py").read_text()
        tree = ast.parse(source)
        parent = next(node for node in tree.body
                      if isinstance(node, ast.FunctionDef) and node.name == "app_acceptance")
        function = next(node for node in parent.body
                        if isinstance(node, ast.FunctionDef) and node.name == "no_reply")

        def call(args, check=False):
            self.assertFalse(check)
            self.assertEqual(args[:4], ["exec", "loopback-device", "python3", "-c"])
            return subprocess.run([sys.executable, *args[3:]], capture_output=True, timeout=5)

        namespace = {"client": "loopback-device", "call": runner or call}
        exec(compile(ast.Module(body=[function], type_ignores=[]), str(__file__), "exec"), namespace)
        return namespace["no_reply"]

    def test_any_tcp_or_udp_reply_rejects_blocked_claim(self):
        for transport, kind in (("tcp", socket.SOCK_STREAM), ("udp", socket.SOCK_DGRAM)):
            with self.subTest(transport=transport), socket.socket(socket.AF_INET, kind) as listener:
                listener.bind(("127.0.0.1", 0))
                listener.settimeout(5)
                if transport == "tcp":
                    listener.listen()
                errors = []

                def reply():
                    try:
                        if transport == "udp":
                            _, peer = listener.recvfrom(256)
                            listener.sendto(b"unexpected-entry-WAN-response", peer)
                        else:
                            with listener.accept()[0] as connection:
                                connection.settimeout(5)
                                connection.recv(256)
                                connection.sendall(b"unexpected-entry-WAN-response")
                    except Exception as error:
                        errors.append(error)

                worker = threading.Thread(target=reply, daemon=True)
                worker.start()
                self.assertFalse(self.predicate()(listener.getsockname()[1], transport, "127.0.0.1"))
                worker.join(timeout=6)
                self.assertFalse(worker.is_alive())
                self.assertEqual(errors, [])

    def test_refused_tcp_is_no_reply(self):
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            port = reserved.getsockname()[1]
            # Bound but not listening: no process can acquire this port.
            predicate = self.predicate()
            self.assertTrue(predicate(port, "tcp", "127.0.0.1"))
            self.assertEqual(predicate.reason, "socket_error")

    def test_silent_udp_is_no_reply(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
            silent.bind(("127.0.0.1", 0))
            predicate = self.predicate()
            self.assertTrue(predicate(silent.getsockname()[1], "udp", "127.0.0.1"))
            self.assertEqual(predicate.reason, "timeout")

    def test_failed_device_execution_is_not_blocking_evidence(self):
        def failure(args, check=False):
            return subprocess.CompletedProcess(args, 125)

        self.assertFalse(self.predicate(failure)(23000, "tcp", "127.0.0.1"))

    def test_untrusted_probe_output_is_not_diagnostic(self):
        def failure(args, check=False):
            return subprocess.CompletedProcess(args, 0, stdout=b"private diagnostic sentinel")
        predicate = self.predicate(failure)
        self.assertTrue(predicate(23000, "tcp", "127.0.0.1"))
        self.assertEqual(predicate.reason, "unknown")


if __name__ == "__main__":
    unittest.main()
