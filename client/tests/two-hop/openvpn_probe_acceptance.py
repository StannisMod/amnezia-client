#!/usr/bin/env python3
"""Real owned OpenVPN probe and a deliberately reachable DIRECT decoy.

Runs only in a disposable privileged network/PID fixture, not on the host.
This tests the production IPC source, not the complete installed app lifecycle.
"""
import base64
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import threading
import json
import select

SCRIPTS = Path("/src/client/server_scripts/two_hop")
sys.path.insert(0, str(SCRIPTS))


def run(*argv):
    return subprocess.run(argv, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

def native_helper_lifecycle(client_config, root, processes):
    helper = os.environ.get("AMNEZIA_NATIVE_TUN_HELPER")
    if not helper:
        return
    for owner_loss in (False, True):
        client = subprocess.Popen(["ip", "netns", "exec", "client",
            "/work/build/service/server/openvpn", "--config", str(client_config)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        processes.append(client)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            links = run("ip", "-n", "client", "-j", "addr", "show").stdout
            if any(row.get("ifname") == "probe0" and row.get("addr_info") for row in json.loads(links)):
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("native helper owner TUN unavailable")
        cache = root / "native-helper-cache"
        command = ["ip", "netns", "exec", "client", helper, "--cache-dir", str(cache)]
        child = subprocess.Popen([*command, "--no-system-dns", "--native-owner-pid", str(client.pid)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        processes.append(child)
        child.stdin.write(json.dumps({"protocol": "openvpn", "dns1": "10.202.0.1",
            "sing_box_routing": {"version": 2, "default": "direct", "rules": [
                {"kind": "cidr", "value": "10.202.0.1/32", "action": "vpn",
                 "network": "udp", "ports": "18082"}]}}).encode() + b"\n")
        child.stdin.flush()
        buffered = b""
        def event(kind):
            nonlocal buffered
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                while b"\n" in buffered:
                    line, buffered = buffered.split(b"\n", 1)
                    row = json.loads(line)
                    if row.get("type") == kind:
                        return row
                    if row.get("type") == "error":
                        raise RuntimeError("native helper startup/lifecycle error")
                if select.select([child.stdout], [], [], 0.1)[0]:
                    chunk = os.read(child.stdout.fileno(), 65536)
                    if not chunk:
                        raise RuntimeError("native helper unexpected EOF")
                    buffered += chunk
            raise RuntimeError("native helper event deadline")
        event("ready")
        status = event("status")
        assert status["connected"] is True and status["lastHandshakeMs"] == 0
        if owner_loss:
            client.terminate()
            client.wait(timeout=5)
            assert event("error")["message"] == "routing statistics unavailable"
        else:
            child.stdin.write(b"stop\n")
            child.stdin.flush()
        child.wait(timeout=5)
        assert child.returncode == 0
        links = json.loads(run("ip", "-n", "client", "-j", "link", "show").stdout)
        assert not any(row["ifname"] == "amnrouting0" for row in links)
        rules = json.loads(run("ip", "-n", "client", "-j", "rule", "show").stdout)
        assert any(str(row.get("table")) == "20313" for row in rules) == owner_loss
        run(*command, "--recover")
        rules = json.loads(run("ip", "-n", "client", "-j", "rule", "show").stdout)
        assert not any(str(row.get("table")) == "20313" for row in rules)
        if not owner_loss:
            client.terminate()
            client.wait(timeout=5)
    print("PASS: native helper service-sibling readiness, counters, stop, owner loss and explicit recovery", flush=True)


def signer(key):
    def udp_echo():
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("10.202.0.1", 18082))
        while True:
            data, peer = udp.recvfrom(1024)
            udp.sendto(data + (b"|" + peer[0].encode() if data.startswith(b"AMZF") else b""), peer)
    def direct_udp():
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("10.202.0.1", 18083))
        while True:
            data, peer = udp.recvfrom(1024)
            udp.sendto(data + b"|" + peer[0].encode(), peer)
    def tcp_echo(port):
        tcp = socket.socket()
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp.bind(("0.0.0.0", port))
        tcp.listen()
        while True:
            connection, peer = tcp.accept()
            with connection:
                connection.settimeout(2)
                data = b""
                while len(data) < 36:
                    chunk = connection.recv(36 - len(data))
                    if not chunk:
                        break
                    data += chunk
                connection.sendall(data + b"|" + peer[0].encode())
    threading.Thread(target=udp_echo, daemon=True).start()
    threading.Thread(target=direct_udp, daemon=True).start()
    for port in (18084, 18085):
        threading.Thread(target=tcp_echo, args=(port,), daemon=True).start()
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", 18081))
    listener.listen()
    while True:
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(2)
            packet = b""
            while len(packet) < 36:
                chunk = connection.recv(36 - len(packet))
                if not chunk:
                    break
                packet += chunk
            if len(packet) != 36 or packet[:4] != b"AMZC":
                continue
            message = (b"amnezia-two-hop-client-health-v1\0"
                       b"11223344-5566-7788-9900-aabbccddeeff\0" + packet[4:] + b"\1")
            with tempfile.TemporaryDirectory(dir=Path(key).parent) as scratch:
                source = Path(scratch) / "message"
                source.write_bytes(message)
                signature = run("openssl", "pkeyutl", "-sign", "-inkey", key,
                                "-rawin", "-in", str(source)).stdout
                connection.sendall(packet + b"\1" + signature)


def main():
    assert os.environ.get("AMNEZIA_DISPOSABLE_NETWORK_TEST") == "1"
    assert os.geteuid() == 0
    if len(sys.argv) == 3 and sys.argv[1] == "--signer":
        signer(sys.argv[2])
        return
    from openvpn_material import initialize
    from exit_protocol_data import private_record
    processes = []
    with tempfile.TemporaryDirectory(prefix="probe-", dir="/opt") as temporary:
        root = Path(temporary)
        try:
            for role in ("client", "server"):
                run("ip", "netns", "add", role)
                run("ip", "-n", role, "link", "set", "lo", "up")
            run("ip", "link", "add", "probe-client", "type", "veth", "peer", "name", "probe-server")
            for role, suffix in (("client", "2"), ("server", "100")):
                run("ip", "link", "set", "probe-" + role, "netns", role)
                run("ip", "-n", role, "link", "set", "probe-" + role, "name", "eth0")
                run("ip", "-n", role, "addr", "add", "192.0.2." + suffix + "/24", "dev", "eth0")
                run("ip", "-n", role, "link", "set", "eth0", "up")
            run("ip", "-n", "server", "addr", "add", "10.202.0.1/32", "dev", "lo")
            key = root / "signing.key"
            run("openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key))
            public = run("openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER").stdout[-32:]
            for transport in ("udp", "tcp"):
                material_dir = root / transport
                material_dir.mkdir(mode=0o700)
                initialize(material_dir, {
                    "protocol": "amnezia-openvpn", "endpoint": "192.0.2.100", "port": 1194,
                    "network": "10.201.0.0/24", "mtu": 1280, "transport": transport,
                }, "a" * 64)
                material = private_record(material_dir / "material.json")["material"]
                server_config = material_dir / "server.conf"
                server_config.write_text(material["serverConfig"])
                server_config.chmod(0o600)
                client_config = material_dir / "client.conf"
                client_config.write_text(material["nativeProfile"]
                                         + "\ndev probe0\ndev-type tun\nverb 0\n"
                                         "route 10.202.0.1 255.255.255.255 10.201.0.1\n")
                client_config.chmod(0o600)
                server = subprocess.Popen(["ip", "netns", "exec", "server",
                    "/work/build/service/server/openvpn", "--config", str(server_config)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                health = subprocess.Popen(["ip", "netns", "exec", "server",
                    sys.executable, __file__, "--signer", str(key)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                processes.extend((server, health))
                time.sleep(0.3)
                assert server.poll() is None and health.poll() is None
                driver = root / "test_openvpn_tunnel_probe"
                if not driver.exists():
                    import shutil
                    shutil.copy2("/work/build/client/tests/test_openvpn_tunnel_probe", driver)
                    (root / "openvpn").symlink_to("/work/build/service/server/openvpn")
                environment = {**os.environ, "AMNEZIA_OPENVPN_PROBE_TEST_CONFIG": str(client_config),
                               "AMNEZIA_OPENVPN_PROBE_TEST_PIN": base64.b64encode(public).decode()}
                native_test = os.environ.get("AMNEZIA_NATIVE_TUN_TEST_BINARY")
                if native_test:
                    with client_config.open("a") as stream:
                        stream.write("mark 1073741824\n")
                    client = subprocess.Popen(["ip", "netns", "exec", "client",
                        "/work/build/service/server/openvpn", "--config", str(client_config)],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    processes.append(client)
                    subprocess.run(["ip", "netns", "exec", "client", native_test,
                        "-test.run=^TestRealOwnedTUNSocketProvider$", "-test.v"],
                        env={**environment, "AMNEZIA_NATIVE_TUN_TEST_PID": str(client.pid)},
                        check=True, timeout=30)
                    client.wait(timeout=5)
                    run("ip", "-n", "client", "route", "del", "10.202.0.1/32")
                    native_helper_lifecycle(client_config, root, processes)
                    for child in (server, health):
                        child.terminate()
                        child.wait(timeout=5)
                    print("PASS: real", transport, "Linux owner-bound TCP/UDP socket provider", flush=True)
                    continue
                # pkill in the production process launcher cannot see the
                # independently owned server. No helper replaces the real client.
                subprocess.run(["ip", "netns", "exec", "client", "unshare", "--mount", "--pid",
                    "--fork", "--mount-proc", str(driver), "realOwnedTunnelAndNoDirectFallback"],
                    env=environment, check=True, timeout=40)
                run("ip", "-n", "client", "route", "del", "10.202.0.1/32")
                for child in (server, health):
                    child.terminate()
                    child.wait(timeout=5)
                print("PASS: real", transport, "owned OpenVPN signed probe and DIRECT-decoy rejection", flush=True)
        finally:
            for child in processes:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)
            for role in ("client", "server"):
                subprocess.run(["ip", "netns", "del", role], check=False,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
