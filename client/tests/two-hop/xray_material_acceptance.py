#!/usr/bin/env python3
"""Isolated generated Reality material interoperability, not installed acceptance."""
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from exit_protocol_data import canonical
from exit_runtime import Spec
from xray_material import create
from installer_reality_fixture import serve as serve_target


def read_exact(connection, size):
    result = b""
    while len(result) < size:
        value = connection.recv(size - len(result))
        if not value:
            raise ConnectionError("closed SOCKS session")
        result += value
    return result


def socks_command(command, target, port):
    connection = socket.create_connection(("127.0.0.1", 10820), timeout=2)
    connection.settimeout(2)
    connection.sendall(b"\x05\x01\x00")
    assert read_exact(connection, 2) == b"\x05\x00"
    connection.sendall(bytes((5, command, 0, 1)) + socket.inet_aton(target) + port.to_bytes(2, "big"))
    header = read_exact(connection, 4)
    assert header[:2] == b"\x05\x00" and header[3] == 1
    address, bound_port = socket.inet_ntoa(read_exact(connection, 4)), int.from_bytes(read_exact(connection, 2), "big")
    return connection, address, bound_port


def probe(transport, port=18081):
    nonce = os.urandom(16)
    if transport == "tcp":
        connection, _, _ = socks_command(1, "10.202.0.1", port)
        with connection:
            connection.sendall(nonce)
            assert read_exact(connection, len(nonce)) == nonce
    else:
        control, address, bound_port = socks_command(3, "0.0.0.0", 0)
        with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as connection:
            connection.settimeout(2)
            header = b"\x00\x00\x00\x01" + socket.inet_aton("10.202.0.1") + port.to_bytes(2, "big")
            connection.sendto(header + nonce, ("127.0.0.1" if address == "0.0.0.0" else address, bound_port))
            response, _ = connection.recvfrom(1024)
            assert response == header + nonce


def main():
    assert os.environ.get("AMNEZIA_DISPOSABLE_NETWORK_TEST") == "1" and Path("/.dockerenv").exists()
    assert {name for _, name in socket.if_nameindex()} == {"lo"}, "network-none container required"
    children, listeners = [], []
    target_name = "reality.fixture.test"
    try:
        for address in ("192.0.2.10", "10.202.0.1", "93.184.216.34"):
            subprocess.run(["ip", "addr", "add", address + "/32", "dev", "lo"], check=True)
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        with open("/etc/hosts", "a") as hosts:
            hosts.write("\n127.0.0.1 " + target_name + "\n")
        def echo_tcp(listener):
            while True:
                try:
                    connection, _ = listener.accept()
                except OSError:
                    return
                def echo(connection):
                    with connection:
                        try:
                            while data := connection.recv(4096):
                                connection.sendall(data)
                        except OSError:
                            pass
                threading.Thread(target=echo, args=(connection,), daemon=True).start()
        def echo_udp(listener):
            while True:
                try:
                    data, peer = listener.recvfrom(4096)
                    listener.sendto(data, peer)
                except OSError:
                    return
        for port in (18081, 18082):
            for kind, function in ((socket.SOCK_STREAM, echo_tcp), (socket.SOCK_DGRAM, echo_udp)):
                listener = socket.socket(socket.AF_INET, kind)
                listener.bind(("10.202.0.1", port))
                if kind == socket.SOCK_STREAM:
                    listener.listen()
                listeners.append(listener)
                threading.Thread(target=function, args=(listener,), daemon=True).start()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            listeners.append(serve_target(root))
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.set_alpn_protocols(["h2"])
            with socket.create_connection(("127.0.0.1", 443), timeout=2) as connection:
                with context.wrap_socket(connection, server_hostname=target_name) as tls:
                    assert tls.version() == "TLSv1.3" and tls.selected_alpn_protocol() == "h2"
            protocol = {"protocol": "amnezia-xray", "endpoint": "192.0.2.10", "port": 4443,
                        "network": "10.200.0.0/24", "mtu": 1280, "transport": "tcp",
                        "serverName": target_name, "realityTarget": (
                            "93.184.216.34" if os.environ.get("AMNEZIA_REALITY_MATERIAL_NUMERIC_TARGET_TEST") == "1"
                            else target_name)}
            material = {"version": 1, "binding": "a" * 64, "spec": protocol, "material": create(protocol)}
            spec = Spec({"version": 1, "pairId": "11223344-5566-4788-9900-aabbccddeeff",
                         "binding": material["binding"], "materialDigest": hashlib.sha256(canonical(material)).hexdigest(),
                         "publicKey": "cHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHA=", "wan": "eth0",
                         "health": {"address": "10.202.0.1", "adminPort": 18080, "clientPort": 18081,
                                    "resolvers": ["192.0.2.2"]}}, material)
            (root / "server.json").write_text(spec.server_config())
            client = json.loads(material["material"]["nativeProfile"])
            client["inbounds"] = [{"listen": "127.0.0.1", "port": 10820, "protocol": "socks",
                                   "settings": {"auth": "noauth", "udp": True}}]
            def launch(name, config):
                path = root / name
                if os.environ.get("AMNEZIA_TWO_HOP_MATERIAL_DEBUG") == "1":
                    config["log"] = {"loglevel": "debug"}
                path.write_text(json.dumps(config))
                path.chmod(0o600)
                log = open(root / (name + ".log"), "w")
                os.chmod(log.name, 0o600)
                process = subprocess.Popen(["xray", "run", "-config", str(path)],
                    stdout=log, stderr=subprocess.STDOUT)
                log.close()
                children.append(process)
                return process
            launch("server.json", json.loads(spec.server_config()))
            client_process = launch("client.json", client)
            time.sleep(0.5)
            assert all(process.poll() is None for process in children)
            for transport in ("tcp", "udp"):
                try:
                    probe(transport)
                except (OSError, AssertionError):
                    if os.environ.get("AMNEZIA_TWO_HOP_MATERIAL_DEBUG") == "1":
                        subprocess.run(["ss", "-nt"], check=False)
                        server = json.loads(material["material"]["serverConfig"])["inbounds"][0]
                        reality = server["streamSettings"]["realitySettings"]
                        secrets = [reality["privateKey"], *reality["shortIds"], server["settings"]["clients"][0]["id"]]
                        for path in root.glob("*.log"):
                            text = path.read_text()
                            for secret in secrets:
                                text = text.replace(secret, "[redacted]")
                            print(path.name + ":\n" + text[-8192:], file=sys.stderr)
                    raise
                try:
                    probe(transport, 18082)
                except (OSError, AssertionError):
                    pass
                else:
                    raise AssertionError("unbound private target was allowed")
            client_process.terminate()
            client_process.wait(timeout=5)
            identity = client["outbounds"][0]["settings"]["vnext"][0]["users"][0]["id"]
            client["outbounds"][0]["settings"]["vnext"][0]["users"][0]["id"] = str(uuid.uuid4())
            wrong_client = launch("wrong-client.json", client)
            time.sleep(0.5)
            try:
                probe("tcp")
            except (OSError, AssertionError):
                pass
            else:
                raise AssertionError("incorrect VLESS identity was accepted")
            wrong_client.terminate()
            wrong_client.wait(timeout=5)
            client["outbounds"][0]["settings"]["vnext"][0]["users"][0]["id"] = identity
            restored = launch("restored-client.json", client)
            time.sleep(0.5)
            assert restored.poll() is None
            for transport in ("tcp", "udp"):
                probe(transport)
            print("PASS: generated VLESS/Reality TCP/UDP, exact private health port and wrong-client rejection (isolated, not installed/Internet)")
    finally:
        for process in children:
            if process.poll() is None:
                process.terminate()
        for process in children:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        for listener in listeners:
            listener.close()


if __name__ == "__main__":
    main()
