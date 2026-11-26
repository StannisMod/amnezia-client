#!/usr/bin/env python3
"""Concurrent TLS1.3+h2 Reality target inside disposable fixture containers."""
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading


def serve(directory, address="0.0.0.0", port=443):
    directory = Path(directory)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-days", "1", "-subj", "/CN=reality.fixture.test",
                    "-keyout", str(directory / "target.key"), "-out", str(directory / "target.crt")],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(directory / "target.crt", directory / "target.key")
    context.set_alpn_protocols(["h2"])
    listener = socket.socket()
    listener.bind((address, port))
    listener.listen()
    def connection_handler(connection):
        try:
            with context.wrap_socket(connection, server_side=True) as tls:
                tls.settimeout(5)
                while tls.recv(4096):
                    pass
        except OSError:
            connection.close()
    def accept():
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=connection_handler, args=(connection,), daemon=True).start()
    threading.Thread(target=accept, daemon=True).start()
    return listener


if __name__ == "__main__":
    assert os.environ.get("AMNEZIA_DISPOSABLE_NETWORK_TEST") == "1" and Path("/.dockerenv").exists()
    with tempfile.TemporaryDirectory() as directory:
        listener = serve(directory)
        try:
            print("Reality fixture target ready", flush=True)
            threading.Event().wait()
        finally:
            listener.close()
