import hashlib
from pathlib import Path
import shlex
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import unittest


class RuntimeDownloadTest(unittest.TestCase):
    def download(self, resets, partial=False):
        source = (Path(__file__).resolve().parents[2] / "server_scripts/two_hop/Dockerfile.runtime").read_text()
        flags = shlex.split(source.split("RUN curl ", 1)[1].split("https://github.com", 1)[0].replace("\\\n", " "))
        self.assertIn("--retry-all-errors", flags)
        self.assertEqual(flags[flags.index("--retry") + 1], "2")
        self.assertIn("a9afe86349c7bd3e6cae60125e62a5ada09d102e1a2760623e77c24a84dbfb46  /source/xray.tar.gz", source)
        self.assertIn("git apply --check /source/xray-udp.patch && git apply /source/xray-udp.patch", source)
        payload = b"controlled pinned archive fixture"
        attempts = []
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                            "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                            "-keyout", str(root / "key"), "-out", str(root / "cert")],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(root / "cert", root / "key")
            listener = socket.socket()
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(0.2)
            stop = threading.Event()
            def serve():
                while not stop.is_set():
                    try:
                        connection, _ = listener.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        return
                    attempts.append(1)
                    if len(attempts) <= resets and not partial:
                        # Reset during TLS negotiation, reproducing the class
                        # of curl(35)/(56) registry-path transport failures.
                        connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                        connection.close()
                        continue
                    try:
                        with context.wrap_socket(connection, server_side=True) as tls:
                            tls.recv(8192)
                            header = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(payload)).encode()
                            header += b"\r\nConnection: close\r\n\r\n"
                            body = payload[:8] if len(attempts) <= resets else payload
                            tls.sendall(header + body)
                    except OSError:
                        connection.close()
            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            output = root / "archive"
            try:
                result = subprocess.run(["curl", *flags, "--noproxy", "*", "--cacert", str(root / "cert"),
                                         f"https://localhost:{listener.getsockname()[1]}/archive", "-o", str(output)],
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
                return result.returncode, len(attempts), output.read_bytes() if output.exists() else None, payload
            finally:
                stop.set()
                listener.close()
                thread.join(timeout=1)

    def test_tls_reset_retries_exactly_three_attempts_and_keeps_verified_payload(self):
        code, attempts, actual, expected = self.download(2)
        self.assertEqual(code, 0)
        self.assertEqual(attempts, 3)
        self.assertEqual(hashlib.sha256(actual).digest(), hashlib.sha256(expected).digest())

    def test_persistent_tls_reset_is_bounded_and_leaves_no_archive(self):
        code, attempts, actual, _ = self.download(3)
        self.assertNotEqual(code, 0)
        self.assertEqual(attempts, 3)
        self.assertIsNone(actual)

    def test_partial_archive_is_replaced_not_appended_on_retry(self):
        code, attempts, actual, expected = self.download(2, partial=True)
        self.assertEqual(code, 0)
        self.assertEqual(attempts, 3)
        self.assertEqual(actual, expected)

    def test_permanently_partial_archive_is_removed(self):
        code, attempts, actual, _ = self.download(3, partial=True)
        self.assertNotEqual(code, 0)
        self.assertEqual(attempts, 3)
        self.assertIsNone(actual)


if __name__ == "__main__":
    unittest.main()
