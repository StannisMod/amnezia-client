#!/usr/bin/env python3
"""Synthetic network-policy acceptance, NOT a VPN protocol matrix test.

Run only in the disposable container created by two-hop.sh. No host socket,
host network, user credentials or live VPS are used.
"""
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import time
import uuid

POLICY = Path(__file__).resolve().parents[2] / "server_scripts/two_hop/network_policy.py"
PREFIX = "amz2-" + uuid.uuid4().hex[:8]
NAMES = {role: PREFIX + "-" + role for role in ("entry", "exit", "client", "wan")}
CHILDREN = []


def run(*args, check=True):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            check=False, timeout=15, text=True)
    if check and result.returncode:
        raise AssertionError(f"Command failed: {args}: {result.stderr}")
    return result


def ns(role, *args, check=True):
    return run("ip", "netns", "exec", NAMES[role], *args, check=check)


def link(left, left_if, left_address, right, right_if, right_address):
    suffix = uuid.uuid4().hex[:6]
    first, second = "a" + suffix, "b" + suffix
    run("ip", "link", "add", first, "type", "veth", "peer", "name", second)
    for name, role, device, address in (
            (first, left, left_if, left_address), (second, right, right_if, right_address)):
        run("ip", "link", "set", name, "netns", NAMES[role])
        ns(role, "ip", "link", "set", name, "name", device)
        ns(role, "ip", "addr", "add", address, "dev", device)
        ns(role, "ip", "link", "set", device, "up")


SERVER = r"""
import socket, threading, sys, time
sys.path.insert(0,"/src/client/server_scripts/two_hop")
from health import ExitHealth
if sys.argv[1]=="198.18.0.2":
    health=ExitHealth("11223344-5566-7788-9900-aabbccddeeff",bytes(range(32)),lambda: True)
    h=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    h.bind((sys.argv[1],23004))
    def refresh():
        while True:
            health.refresh();time.sleep(1)
    def respond():
        while True:
            data,peer=h.recvfrom(128)
            answer=health.answer(data)
            if answer is not None: h.sendto(answer,peer)
    health.refresh()
    threading.Thread(target=refresh,daemon=True).start()
    threading.Thread(target=respond,daemon=True).start()
def udp(family, port, host=None):
    s=socket.socket(family, socket.SOCK_DGRAM)
    s.bind((host or (sys.argv[2] if family==socket.AF_INET6 else sys.argv[1]), port))
    def serve():
        while True:
            data, peer=s.recvfrom(4096)
            s.sendto(data, peer)
    threading.Thread(target=serve,daemon=True).start()
udp(socket.AF_INET,23000)
udp(socket.AF_INET6,23002)
if sys.argv[1]=="192.0.2.2":udp(socket.AF_INET,23000,"127.0.0.1")
s=socket.socket()
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind((sys.argv[1],23001)); s.listen()
print("ready",flush=True)
while True:
    c,_=s.accept()
    with c:
        c.settimeout(2)
        data=c.recv(4096)
        c.sendall(data)
"""

PROBE = r"""
import socket, sys
host, kind, mark=sys.argv[1:]
family=socket.AF_INET6 if ":" in host else socket.AF_INET
s=socket.socket(family,socket.SOCK_STREAM if kind=="tcp" else socket.SOCK_DGRAM)
s.settimeout(0.6)
if mark!="0":
    s.setsockopt(socket.SOL_SOCKET,36,int(mark,0))
port=23002 if family==socket.AF_INET6 else (23001 if kind=="tcp" else 23000)
try:
    s.connect((host,port)); s.sendall(b"two-hop-path-check")
    assert s.recv(4096)==b"two-hop-path-check"
except (OSError,AssertionError):
    sys.exit(1)
"""


def server(role):
    addresses = {"entry": ("192.0.2.2", "::"), "exit": ("198.18.0.2", "::"),
                 "wan": ("198.19.0.2", "fd00:1::1")}
    process = subprocess.Popen(["ip", "netns", "exec", NAMES[role], "python3", "-u", "-c", SERVER,
                                *addresses[role]],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    CHILDREN.append(process)
    if not select.select([process.stdout], [], [], 5)[0] or process.stdout.readline().strip() != "ready":
        raise AssertionError(f"{role} echo server failed to start")


def probe(role, host, kind="udp", mark="0", succeeds=True):
    result = ns(role, "python3", "-c", PROBE, host, kind, mark, check=False)
    if (result.returncode == 0) != succeeds:
        diagnostics = []
        diagnostics.append(ns("entry", "nft", "list", "ruleset").stdout)
        diagnostics.append(ns("entry", "ip", "neigh").stdout)
        diagnostics.append(ns("entry", "ip", "-4", "rule", "show").stdout)
        diagnostics.append(ns("entry", "ip", "route", "get", host, "mark", "0xa202", check=False).stdout)
        diagnostics.append(ns("entry", "ip", "route", "show", "table", "202").stdout)
        raise AssertionError((role, host, kind, mark, result.stderr, "\n".join(diagnostics)))


def install(ready=True, lease_seconds=10, proxy=False):
    result = ns("entry", "python3", str(POLICY), "apply", "--wan", "eth0",
                *([] if proxy else ["--entry", "wg0"]),
                "--dedicated-namespace", "--lease-seconds", str(lease_seconds),
                *(["--ready"] if ready else []), check=False)
    if result.returncode:
        raise AssertionError(result.stderr + ns("entry", "ip", "-j", "rule", "show").stdout)


def health_probe(succeeds=True):
    code = (
        'import sys;sys.path.insert(0,"/src/client/server_scripts/two_hop");'
        'from health import probe;'
        'sys.exit(0 if probe("11223344-5566-7788-9900-aabbccddeeff",bytes(range(32)),'
        '"198.18.0.2",23004,timeout=0.6) else 1)'
    )
    result = ns("entry", "python3", "-c", code, check=False)
    assert (result.returncode == 0) == succeeds, result.stderr


def main():
    assert os.environ.get("AMNEZIA_DISPOSABLE_NETWORK_TEST") == "1"
    try:
        for name in NAMES.values():
            run("ip", "netns", "add", name)
        for role in NAMES:
            ns(role, "ip", "link", "set", "lo", "up")
        link("entry", "eth0", "192.0.2.2/24", "wan", "eth0", "192.0.2.1/24")
        link("entry", "hop0", "10.200.0.1/30", "exit", "hop0", "10.200.0.2/30")
        link("entry", "wg0", "10.201.0.1/24", "client", "wg0", "10.201.0.2/24")
        ns("entry", "ip", "route", "add", "default", "via", "192.0.2.1")
        ns("client", "ip", "route", "add", "default", "via", "10.201.0.1")
        ns("exit", "ip", "route", "add", "192.0.2.0/24", "via", "10.200.0.1")
        ns("exit", "ip", "addr", "add", "198.18.0.2/32", "dev", "lo")
        ns("wan", "ip", "addr", "add", "198.19.0.2/32", "dev", "lo")
        ns("entry", "ip", "-6", "addr", "add", "fd00:1::2/64", "dev", "eth0", "nodad")
        ns("wan", "ip", "-6", "addr", "add", "fd00:1::1/64", "dev", "eth0", "nodad")
        ns("entry", "sysctl", "-qw", "net.ipv4.ip_forward=1")
        ns("entry", "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0")
        ns("entry", "sysctl", "-qw", "net.ipv4.conf.default.rp_filter=0")
        for interface in ("eth0", "hop0", "wg0"):
            ns("entry", "sysctl", "-qw", f"net.ipv4.conf.{interface}.rp_filter=0")
        for role in ("entry", "exit", "wan"):
            server(role)
        # A direct WAN path exists before guard installation; the negative
        # tests below must prove that policy, not a broken fixture, blocks it.
        probe("entry", "198.19.0.2")
        probe("entry", "fd00:1::1")
        # The namespace starts closed even though a tunnel interface and both
        # transports exist. Only the health probe and hop transport may send.
        install(ready=False)
        probe("entry", "127.0.0.1")
        health_probe()
        for kind in ("tcp", "udp"):
            probe("entry", "198.18.0.2", kind, succeeds=False)
            probe("client", "198.18.0.2", kind, succeeds=False)
            probe("wan", "192.0.2.2", kind, succeeds=False)
            probe("entry", "198.18.0.2", kind, mark="0xa203")
            probe("entry", "198.19.0.2", kind, mark="0xa200")
        install()
        for _ in range(2):
            install()
            for kind in ("tcp", "udp"):
                probe("entry", "198.18.0.2", kind)
                probe("client", "198.18.0.2", kind)
                probe("entry", "198.19.0.2", kind, succeeds=False)
                probe("client", "198.19.0.2", kind, succeeds=False)
                probe("entry", "198.19.0.2", kind, mark="0xa200")
                probe("wan", "192.0.2.2", kind)
            probe("entry", "fd00:1::1", mark="0xa200", succeeds=False)
        # Explicit close must remove live set elements immediately, not merely
        # wait for their previous readiness lease. The tunnel stays healthy.
        install(ready=False)
        for kind in ("tcp", "udp"):
            probe("client", "198.18.0.2", kind, succeeds=False)
            probe("entry", "198.18.0.2", kind, succeeds=False)
            probe("wan", "192.0.2.2", kind, succeeds=False)
        health_probe()
        install()
        probe("client", "198.18.0.2")
        # Entry installers' appended ACCEPT rules cannot override the guard.
        ns("entry", "iptables", "-A", "OUTPUT", "-j", "ACCEPT")
        ns("entry", "iptables", "-A", "FORWARD", "-j", "ACCEPT")
        probe("client", "198.19.0.2", succeeds=False)
        # A higher-priority foreign rule must be detected rather than silently
        # adopted as the expected source-independent VPN routing rule.
        ns("entry", "ip", "rule", "del", "priority", "10202")
        ns("entry", "ip", "rule", "add", "priority", "10202", "from", "10.0.0.0/8",
           "fwmark", "0xa202/0xffff", "lookup", "202")
        result = ns("entry", "python3", str(POLICY), "apply", "--wan", "eth0",
                    "--entry", "wg0", "--dedicated-namespace", check=False)
        assert result.returncode != 0
        ns("entry", "ip", "rule", "del", "priority", "10202")
        install()
        # Missing preferred route must not fall through to the main WAN table.
        ns("entry", "ip", "route", "del", "default", "table", "202", "metric", "10")
        probe("entry", "198.19.0.2", succeeds=False)
        probe("client", "198.19.0.2", succeeds=False)
        install()
        probe("client", "198.18.0.2")
        # A crashed/hung health supervisor must not leave admission permanently
        # open. The kernel expires the lease independently of that process.
        install(lease_seconds=1)
        probe("wan", "192.0.2.2")
        time.sleep(1.2)
        probe("wan", "192.0.2.2", succeeds=False)
        probe("client", "198.18.0.2", succeeds=False)
        probe("entry", "198.18.0.2", mark="0xa203")
        # Proxy entry has no first-leg TUN. Exercise actual unmarked local
        # sockets, the same shared policy path used by Xray freedom sockets.
        install(ready=False, proxy=True)
        for kind in ("tcp", "udp"):
            probe("entry", "198.18.0.2", kind, succeeds=False)
            probe("entry", "198.19.0.2", kind, succeeds=False)
        install(proxy=True)
        for kind in ("tcp", "udp"):
            probe("entry", "198.18.0.2", kind)
            probe("wan", "192.0.2.2", kind)
            probe("entry", "198.19.0.2", kind, succeeds=False)
            probe("client", "198.18.0.2", kind, succeeds=False)
        install(proxy=True, lease_seconds=1)
        time.sleep(1.2)
        for kind in ("tcp", "udp"):
            probe("entry", "198.18.0.2", kind, succeeds=False)
            probe("entry", "198.19.0.2", kind, succeeds=False)
        print("PASS: proxy-mode local TCP/UDP sockets obey shared admission/expiry; no WAN fallback")
        install()
        probe("wan", "192.0.2.2")
        # A disappearing interface removes routes automatically. The terminal
        # blackhole must survive and preserve WAN access only for transport.
        ns("entry", "ip", "link", "del", "hop0")
        install()
        health_probe(succeeds=False)
        probe("entry", "198.19.0.2", succeeds=False)
        probe("client", "198.19.0.2", succeeds=False)
        probe("entry", "198.19.0.2", mark="0xa200")
        probe("wan", "192.0.2.2")
        link("entry", "hop0", "10.200.0.1/30", "exit", "hop0", "10.200.0.2/30")
        ns("exit", "ip", "route", "add", "192.0.2.0/24", "via", "10.200.0.1")
        install()
        health_probe()
        probe("client", "198.18.0.2")
        # Invariant: no duplicate hooks or policy-routing rules after retries.
        nft = json.loads(ns("entry", "nft", "-j", "list", "ruleset").stdout)
        chains = [item["chain"] for item in nft["nftables"] if "chain" in item
                  and item["chain"]["table"] == "amnezia_two_hop"]
        assert len(chains) == 8
        rules = json.loads(ns("entry", "ip", "-j", "rule", "show").stdout)
        for priority in (10200, 10201, 10202, 10203):
            assert len([rule for rule in rules if rule["priority"] == priority]) == 1
        print("PASS: TCP/UDP paths, admission gating/lease expiry, IPv6 block, route/device loss, retries")
    finally:
        for process in CHILDREN:
            process.terminate()
        for process in CHILDREN:
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
        for name in NAMES.values():
            run("ip", "netns", "del", name, check=False)


if __name__ == "__main__":
    main()
