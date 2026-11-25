#!/usr/bin/env python3
"""Disposable real-Xray entry/lease check; not installed-app acceptance."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import network_acceptance as net

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from exit_protocol_data import initialize_shadowsocks, publish_record


PROBE = r"""
import socket
s=socket.create_connection(("127.0.0.1",10820),timeout=2)
s.settimeout(2)
def read(n):
    b=b""
    while len(b)<n:
        c=s.recv(n-len(b))
        assert c
        b+=c
    return b
s.sendall(b"\x05\x01\x00")
assert read(2)==b"\x05\x00"
s.sendall(b"\x05\x01\x00\x01"+socket.inet_aton("93.184.216.34")+(23000).to_bytes(2,"big"))
h=read(4)
assert h[:2]==b"\x05\x00"
assert h[3]==1
read(6)
s.sendall(b"pair-proxy-lease")
assert read(16)==b"pair-proxy-lease"
"""


def main():
    assert os.environ.get("AMNEZIA_DISPOSABLE_NETWORK_TEST") == "1"
    children = []
    try:
        for name in net.NAMES.values():
            net.run("ip", "netns", "add", name)
        for role in net.NAMES:
            net.ns(role, "ip", "link", "set", "lo", "up")
        net.link("entry", "eth0", "192.0.2.2/24", "wan", "eth0", "192.0.2.1/24")
        net.link("entry", "hop0", "10.200.0.1/30", "exit", "hop0", "10.200.0.2/30")
        net.ns("entry", "ip", "route", "add", "default", "via", "192.0.2.1")
        # Xray freedom blocks TEST-NET destinations. This public-form address
        # exists only inside disposable namespaces with no external network.
        net.ns("exit", "ip", "addr", "add", "93.184.216.34/32", "dev", "lo")
        for interface in ("all", "default", "eth0", "hop0"):
            net.ns("entry", "sysctl", "-qw", f"net.ipv4.conf.{interface}.rp_filter=0")
        echo = r"""
import socket,threading
s=socket.socket();s.bind(("93.184.216.34",23000));s.listen()
def echo(c):
    try:
        while True:
            b=c.recv(4096)
            if not b:break
            c.sendall(b)
    finally:c.close()
while True:
    c,_=s.accept();threading.Thread(target=echo,args=(c,),daemon=True).start()
"""
        children.append(subprocess.Popen(["ip", "netns", "exec", net.NAMES["exit"],
                                         "python3", "-c", echo]))
        net.install(ready=False, proxy=True)
        spec = {"protocol": "amnezia-ssxray", "endpoint": "192.0.2.2", "port": 443,
                "network": "10.201.0.0/24", "mtu": 1280, "transport": "tcp+udp"}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "material").mkdir(mode=0o700)
            receipt = initialize_shadowsocks(root / "material", spec, "a" * 64)
            material = json.loads((root / "material/material.json").read_text())["material"]
            client = json.loads(material["nativeProfile"])
            client["inbounds"] = [{"listen": "127.0.0.1", "port": 10820, "protocol": "socks",
                                   "settings": {"auth": "noauth", "udp": True}}]
            for role, name, config in (
                ("entry", "server", material["serverConfig"]),
                ("wan", "client", json.dumps(client)),
            ):
                path = Path(directory) / (name + ".json")
                path.write_text(config)
                path.chmod(0o600)
                command = ["xray", "run", "-config", str(path)]
                environment = os.environ.copy()
                if role == "entry":
                    pair = "11223344-5566-7788-9900-aabbccddeeff"
                    publish_record(root / "listener.json", {
                        "version": 1, "pairId": pair, "binding": "a" * 64,
                        "materialDigest": receipt["materialDigest"],
                    })
                    (root / "state").mkdir(mode=0o700)
                    command = ["python3", "/src/client/server_scripts/two_hop/entry_runtime.py",
                               "--config", str(root / "listener.json"),
                               "--material", str(root / "material/material.json"),
                               "--state-dir", str(root / "state")]
                    environment.update(AMNEZIA_TWO_HOP_ENTRY_NAMESPACE=pair,
                                       AMNEZIA_TWO_HOP_ENTRY_INSTANCE="a1223344-5566-7788-9900-aabbccddeeff")
                children.append(subprocess.Popen(
                    ["ip", "netns", "exec", net.NAMES[role], *command], env=environment,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            time.sleep(0.5)
            assert all(child.poll() is None for child in children)

            def probe(expected):
                result = net.ns("wan", "python3", "-c", PROBE, check=False)
                if (result.returncode == 0) != expected:
                    raise AssertionError(result.stderr + net.ns("entry", "ip", "route", "show", "table", "202").stdout
                                         + net.ns("entry", "ss", "-tn").stdout)

            probe(False)
            net.install(proxy=True)
            probe(True)
            net.install(proxy=True, lease_seconds=1)
            time.sleep(1.2)
            probe(False)
            net.install(proxy=True)
            probe(True)
            # Remove the hop route/device while the WAN remains reachable.
            # The destination is also present on WAN: no direct fallback.
            net.ns("wan", "ip", "addr", "add", "93.184.216.34/32", "dev", "lo")
            children.append(subprocess.Popen(["ip", "netns", "exec", net.NAMES["wan"],
                                             "python3", "-c", echo]))
            net.ns("entry", "ip", "link", "del", "hop0")
            time.sleep(0.2)
            assert children[-1].poll() is None
            # Positive control: the decoy really answers through the WAN using
            # the reserved transport mark. Xray has no such mark.
            net.ns("entry", "python3", "-c",
                   'import socket;s=socket.socket();s.settimeout(2);'
                   's.setsockopt(socket.SOL_SOCKET,socket.SO_MARK,0xa200);'
                   's.connect(("93.184.216.34",23000));s.sendall(b"decoy");'
                   'assert s.recv(5)==b"decoy"')
            probe(False)
            print("PASS: real Shadowsocks TCP through entry obeys closed/open/expired lease, reconnect and hop-loss blocking with reachable WAN decoy (not installed-app/Internet)")
    finally:
        for child in children:
            child.terminate()
        for child in children:
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
        for name in net.NAMES.values():
            net.run("ip", "netns", "del", name, check=False)


if __name__ == "__main__":
    main()
