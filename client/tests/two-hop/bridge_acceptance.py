#!/usr/bin/env python3
"""Real TUN/gVisor -> SOCKS5 TCP/UDP acceptance in disposable namespaces.

The local SOCKS observer echoes requested streams/datagrams instead of forwarding
to a real VPN. This verifies the bridge, not Xray or Internet connectivity.
"""
import os
from pathlib import Path
import select
import subprocess
import uuid

ROOT = Path(__file__).resolve().parents[2]
POLICY = ROOT / "server_scripts/two_hop/network_policy.py"
PREFIX = "amz2-bridge-" + uuid.uuid4().hex[:8]
ENTRY, CLIENT = PREFIX + "-e", PREFIX + "-c"
CHILDREN = []

SOCKS = r"""
import socket,struct,threading
def exact(s,n):
    data=b""
    while len(data)<n:
        chunk=s.recv(n-len(data))
        if not chunk: raise EOFError()
        data+=chunk
    return data
def udp(s):
    while True:
        data,peer=s.recvfrom(65535)
        assert data[:4]==b"\0\0\0\1"
        s.sendto(data,peer)
def client(c):
    try:
        assert exact(c,1)==b"\5"
        exact(c,exact(c,1)[0]);c.sendall(b"\5\0")
        ver,cmd,res,atyp=exact(c,4)
        assert ver==5 and res==0
        if atyp==1: address=exact(c,4)
        elif atyp==3: address=exact(c,exact(c,1)[0])
        elif atyp==4: address=exact(c,16)
        else: raise ValueError()
        port=exact(c,2)
        if cmd==1:
            c.sendall(b"\5\0\0\1"+socket.inet_aton("127.0.0.1")+b"\0\0")
            while True:
                data=c.recv(65535)
                if not data: break
                c.sendall(data)
        elif cmd==3:
            # RFC 1928: ASSOCIATE names the client's UDP source, not its
            # remote packet destination. Enforce the bridge's unspecified
            # source form, as strict real SOCKS servers do.
            if atyp not in (1,4) or address!=bytes(4 if atyp==1 else 16) or port!=bytes(2):raise ValueError()
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:
                u.bind(("127.0.0.1",0))
                c.sendall(b"\5\0\0\1"+socket.inet_aton("127.0.0.1")+struct.pack("!H",u.getsockname()[1]))
                threading.Thread(target=udp,args=(u,),daemon=True).start()
                while c.recv(1024): pass
        else: raise ValueError()
    except (OSError,EOFError,ValueError): pass
    finally: c.close()
s=socket.socket()
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("127.0.0.1",10820));s.listen()
print("ready",flush=True)
while True:
    c,_=s.accept();threading.Thread(target=client,args=(c,),daemon=True).start()
"""

PROBE = r"""
import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_STREAM if sys.argv[1]=="tcp" else socket.SOCK_DGRAM)
s.settimeout(2)
s.connect(("198.18.0.2",23000))
payload=b"real-tun-to-socks5-proof"*40
s.sendall(payload)
answer=b""
while len(answer)<len(payload):
    data=s.recv(65535)
    if not data: raise RuntimeError("short echo")
    answer+=data
assert answer==payload
"""


def run(*args):
    return subprocess.run(args, capture_output=True, check=True, text=True, timeout=15)


def ns(namespace, *args):
    return run("ip", "netns", "exec", namespace, *args)


def start(namespace, command, expected):
    process = subprocess.Popen(["ip", "netns", "exec", namespace, *command],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    CHILDREN.append(process)
    if not select.select([process.stdout], [], [], 15)[0] or process.stdout.readline().strip() != expected:
        process.terminate()
        _, error = process.communicate(timeout=5)
        raise AssertionError("bridge fixture startup failed: " + error)
    return process


def main():
    assert os.environ.get("AMNEZIA_DISPOSABLE_NETWORK_TEST") == "1"
    if not Path("/artifacts/amnezia-two-hop-bridge").is_file():
        raise RuntimeError("build the pinned server bridge before running this suite")
    try:
        for name in (ENTRY, CLIENT):
            run("ip", "netns", "add", name)
            ns(name, "ip", "link", "set", "lo", "up")
        ns(ENTRY, "ip", "link", "add", "eth0", "type", "dummy")
        ns(ENTRY, "ip", "addr", "add", "192.0.2.2/24", "dev", "eth0")
        ns(ENTRY, "ip", "link", "set", "eth0", "up")
        ns(ENTRY, "ip", "route", "add", "default", "dev", "eth0")
        left, right = "a" + uuid.uuid4().hex[:6], "b" + uuid.uuid4().hex[:6]
        run("ip", "link", "add", left, "type", "veth", "peer", "name", right)
        for name, namespace, address in ((left, ENTRY, "10.201.0.1/24"),
                                          (right, CLIENT, "10.201.0.2/24")):
            run("ip", "link", "set", name, "netns", namespace)
            ns(namespace, "ip", "link", "set", name, "name", "wg0")
            ns(namespace, "ip", "addr", "add", address, "dev", "wg0")
            ns(namespace, "ip", "link", "set", "wg0", "up")
        ns(CLIENT, "ip", "route", "add", "default", "via", "10.201.0.1")
        ns(ENTRY, "sysctl", "-qw", "net.ipv4.ip_forward=1")
        for interface in ("all", "default", "eth0", "wg0"):
            ns(ENTRY, "sysctl", "-qw", f"net.ipv4.conf.{interface}.rp_filter=0")
        args = ("python3", str(POLICY), "apply", "--wan", "eth0", "--entry", "wg0",
                "--dedicated-namespace")
        ns(ENTRY, *args)
        start(ENTRY, ["python3", "-u", "-c", SOCKS], "ready")
        bridge = start(ENTRY, ["/artifacts/amnezia-two-hop-bridge",
                               "-address", "172.31.255.1/30"], "amnezia_two_hop_bridge=started")
        ns(ENTRY, *args, "--ready")
        for protocol in ("tcp", "udp"):
            for namespace in (ENTRY, CLIENT):
                ns(namespace, "python3", "-c", PROBE, protocol)
        bridge.terminate()
        bridge.communicate(timeout=10)
        ns(ENTRY, *args, "--ready")
        result = subprocess.run(["ip", "netns", "exec", CLIENT, "python3", "-c", PROBE, "udp"],
                                capture_output=True, timeout=5)
        assert result.returncode != 0, "bridge death must not reveal a direct fallback"
        print("PASS: actual gVisor TUN bridge TCP/UDP, local and forwarded flows, no direct fallback")
    finally:
        for process in CHILDREN:
            if process.poll() is None:
                process.terminate()
            try:
                output, error = process.communicate(timeout=5)
                if output:print(output,flush=True)
                if error:print(error[-2000:],flush=True)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
        for name in (ENTRY, CLIENT):
            subprocess.run(["ip", "netns", "del", name], capture_output=True, check=False, timeout=5)


if __name__ == "__main__":
    main()
