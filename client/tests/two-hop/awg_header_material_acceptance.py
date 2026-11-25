#!/usr/bin/env python3
"""Real generated AWG3 protected peers; isolated, not installed/Internet evidence."""
import base64
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from exit_protocol_data import create_wireguard, _validate_wireguard_material


def run(args, data=None):
    result = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
    if result.returncode:
        raise RuntimeError("protected_awg_fixture_command_failed")
    return result.stdout


def main():
    assert os.environ.get("AMNEZIA_DISPOSABLE_NETWORK_TEST") == "1"
    assert Path("/.dockerenv").exists() and os.geteuid() == 0
    assert {name for _, name in socket.if_nameindex()} == {"lo"}
    children = []
    namespaces = []

    def ns(role, args, data=None):
        return run(["ip", "netns", "exec", role, *args], data)

    def launch(role, args):
        child = subprocess.Popen(["ip", "netns", "exec", role, *args],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        children.append(child)
        return child

    def stop(child):
        child.terminate()
        try:
            child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=3)

    def start_device(config):
        child = launch("device", ["amneziawg-go", "-f", "awgd"])
        deadline = time.monotonic() + 5
        while True:
            ready = subprocess.run(["ip", "-n", "device", "link", "show", "awgd"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
            if ready:
                break
            assert child.poll() is None and time.monotonic() < deadline, "device_tun_not_ready"
            time.sleep(0.05)
        ns("device", ["awg", "setconf", "awgd", "/dev/stdin"], config.encode())
        run(["ip", "-n", "device", "addr", "add", "10.200.0.2/32", "dev", "awgd"])
        run(["ip", "-n", "device", "link", "set", "awgd", "up"])
        run(["ip", "-n", "device", "route", "replace", "10.200.0.1/32", "dev", "awgd"])
        return child

    def remove_device(child):
        stop(child)
        if subprocess.run(["ip", "-n", "device", "link", "show", "awgd"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            run(["ip", "-n", "device", "link", "del", "awgd"])

    def probe(expected, transport="udp", size=32):
        code = """import os,socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM if sys.argv[1]=="udp" else socket.SOCK_STREAM)
s.settimeout(2);message=os.urandom(int(sys.argv[2]))
try:
 s.connect(("10.200.0.1",23000));s.sendall(message);reply=s.recv(65535)
 if sys.argv[1]=="tcp":
  while len(reply)<len(message):
   block=s.recv(65535)
   if not block:break
   reply+=block
except OSError:sys.exit(2)
sys.exit(0 if reply==message else 3)
"""
        result = subprocess.run(["ip", "netns", "exec", "device", "python3", "-c", code, transport, str(size)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4)
        assert (result.returncode == 0) == expected, "protected_awg_wrong_path_outcome"

    try:
        for name in ("server", "device"):
            run(["ip", "netns", "add", name])
            namespaces.append(name)
            run(["ip", "-n", name, "link", "set", "lo", "up"])
        run(["ip", "link", "add", "server0", "type", "veth", "peer", "name", "device0"])
        for name, address in (("server", "192.0.2.10"), ("device", "192.0.2.11")):
            run(["ip", "link", "set", name + "0", "netns", name])
            run(["ip", "-n", name, "addr", "add", address + "/24", "dev", name + "0"])
            run(["ip", "-n", name, "link", "set", name + "0", "up"])
        spec = {"protocol": "amnezia-awg2", "endpoint": "192.0.2.10", "port": 51820,
                "network": "10.200.0.0/24", "mtu": 1280, "awg": {"Jc": "2", "Jmin": "40", "Jmax": "80"},
                "headerProtection": True}
        material = create_wireguard(spec)
        _validate_wireguard_material(spec, material)
        server = launch("server", ["amneziawg-go", "-f", "awgs"])
        deadline = time.monotonic() + 5
        while subprocess.run(["ip", "-n", "server", "link", "show", "awgs"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
            assert server.poll() is None and time.monotonic() < deadline, "server_tun_not_ready"
            time.sleep(0.05)
        ns("server", ["awg", "setconf", "awgs", "/dev/stdin"], material["serverConfig"].encode())
        run(["ip", "-n", "server", "addr", "add", "10.200.0.1/24", "dev", "awgs"])
        run(["ip", "-n", "server", "link", "set", "awgs", "up"])
        echo = launch("server", ["python3", "-c",
            "import socket,threading\n"
            "def udp():\n"
            " s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('10.200.0.1',23000))\n"
            " while True:\n  data,peer=s.recvfrom(65535);s.sendto(data,peer)\n"
            "threading.Thread(target=udp,daemon=True).start()\n"
            "s=socket.socket();s.bind(('10.200.0.1',23000));s.listen()\n"
            "while True:\n"
            " with s.accept()[0] as c:\n"
            "  while True:\n"
            "   data=c.recv(65535)\n"
            "   if not data:break\n"
            "   c.sendall(data)\n"])
        config = "\n".join(line for line in material["nativeProfile"].splitlines()
                           if not line.startswith(("Address =", "MTU ="))) + "\n"
        device = start_device(config)
        time.sleep(0.2)
        for transport in ("udp", "tcp"):
            for size in (32, 1200, 4096):
                probe(True, transport, size)
        remove_device(device)
        shared = next(line for line in config.splitlines() if line.startswith("HeaderProtectionKey = "))
        wrong = "HeaderProtectionKey = " + base64.b64encode(secrets.token_bytes(32)).decode()
        device = start_device(config.replace(shared, wrong))
        for transport in ("udp", "tcp"):
            probe(False, transport)
        remove_device(device)
        device = start_device(config)
        for transport in ("udp", "tcp"):
            probe(True, transport, 4096)
        assert echo.poll() is None
        print("PASS: real generated AWG3 header-protected TCP/UDP 32/1200/4096-byte payloads,"
              " wrong-key rejection, restored-key recovery"
              " (isolated, not installed/Internet)")
    finally:
        for child in reversed(children):
            if child.poll() is None:
                stop(child)
        for name in reversed(namespaces):
            subprocess.run(["ip", "netns", "del", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
