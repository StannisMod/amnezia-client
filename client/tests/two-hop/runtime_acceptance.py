#!/usr/bin/env python3
"""Real second-hop runtime acceptance, not a complete entry/exit VPN matrix.

Uses real exit peers. First-leg ingress is synthetic by default; the optional
AMNEZIA_TWO_HOP_REAL_ENTRY=1 uses a real selected device-to-entry tunnel.
All keys, namespaces and traffic are disposable. This is not an installer test.
"""
import base64
import hashlib
import json
import os
import re
from pathlib import Path
import signal
import ssl
import subprocess
import sys
import tempfile
import time
import uuid

SCRIPTS = Path(os.environ.get("AMNEZIA_TWO_HOP_WORKER_DIR",
                             str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop")))
HELPERS = Path(os.environ.get("AMNEZIA_TWO_HOP_HELPER_DIR", "/artifacts"))
sys.path.insert(0, str(SCRIPTS))
from gateway_runtime import private_json, save_private
import status_rpc
from exit_proxy_config import render as render_exit_proxy
from exit_protocol_data import canonical, initialize_wireguard, private_record

PAIR = "11223344-5566-7788-9900-aabbccddeeff"
PARAMETERS = "Jc = 2\nJmin = 40\nJmax = 80\nS1 = 16\nS2 = 24\nH1 = 1001\nH2 = 1002\nH3 = 1003\nH4 = 1004\n"

SERVER = r"""
import socket,struct,threading
def answer(packet):
    # Fixed root NS question only; synthetic DNS, not Internet acceptance.
    if len(packet)!=17 or packet[12:]!=b"\0\0\2\0\1":return None
    return packet[:2]+b"\x81\x80\0\1\0\1\0\0\0\0"+packet[12:]+b"\xc0\x0c\0\2\0\1\0\0\0\x3c\0\1\0"
def udp():
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(("198.18.0.2",53))
    while True:
        packet,peer=s.recvfrom(128)
        result=answer(packet)
        if result is not None:s.sendto(result,peer)
def exact(c,n):
    result=b""
    while len(result)<n:
        chunk=c.recv(n-len(result))
        if not chunk:raise EOFError()
        result+=chunk
    return result
def tcp():
    s=socket.socket();s.bind(("198.18.0.2",53));s.listen()
    while True:
        c,_=s.accept()
        with c:
            c.settimeout(1)
            try:
                result=answer(exact(c,struct.unpack("!H",exact(c,2))[0]))
                if result:c.sendall(struct.pack("!H",len(result))+result)
            except (OSError,EOFError):pass
def echo():
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(("198.18.0.2",23000))
    while True:
        packet,peer=s.recvfrom(4096);s.sendto(packet,peer)
def private_echo():
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(("172.30.255.1",62002))
    while True:
        packet,peer=s.recvfrom(4096);s.sendto(packet,peer)
for target in (udp,tcp,echo,private_echo):
    threading.Thread(target=target,daemon=True).start()
threading.Event().wait()
"""

PROBE = r"""
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(1)
s.connect(("198.18.0.2",23000));s.send(b"real-hop-runtime")
assert s.recv(4096)==b"real-hop-runtime"
"""

CLIENT_HEALTH = r"""
import base64,os,socket,subprocess,sys,tempfile
from pathlib import Path
nonce=os.urandom(32)
s=socket.socket();s.settimeout(2);s.setsockopt(socket.SOL_SOCKET,socket.SO_MARK,0xa203)
s.connect(("172.30.255.1",62001));s.sendall(b"AMZC"+nonce)
packet=b""
while len(packet)<101:
    chunk=s.recv(101-len(packet))
    if not chunk:raise AssertionError("truncated health response")
    packet+=chunk
assert packet[:4]==b"AMZC" and packet[4:36]==nonce and packet[36]==int(sys.argv[1])
message=b"amnezia-two-hop-client-health-v1\0"+b"11223344-5566-7788-9900-aabbccddeeff\0"+nonce+packet[36:37]
with tempfile.TemporaryDirectory() as temporary:
    root=Path(temporary)
    # Only the pinned public key is available to this synthetic device.
    pin=base64.b64decode(sys.argv[2],validate=True);assert len(pin)==32
    (root/"public.der").write_bytes(bytes.fromhex("302a300506032b6570032100")+pin)
    (root/"message").write_bytes(message)
    (root/"signature").write_bytes(packet[37:])
    assert subprocess.run(["openssl","pkeyutl","-verify","-pubin","-keyform","DER",
        "-inkey",str(root/"public.der"),"-rawin","-in",str(root/"message"),
        "-sigfile",str(root/"signature")],stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL).returncode==0
"""

SOCKS_HEALTH = r"""
import socket
s=socket.socket();s.settimeout(3);s.connect(("127.0.0.1",10820))
print("local-connected",flush=True)
s.sendall(b"\5\1\0");assert s.recv(2)==b"\5\0"
print("local-negotiated",flush=True)
s.sendall(b"\5\1\0\1"+socket.inet_aton("172.30.255.1")+(62001).to_bytes(2,"big"))
header=s.recv(4);assert len(header)==4 and header[:2]==b"\5\0"
print("remote-connected",flush=True)
left=6 if header[3]==1 else 18
while left:
    data=s.recv(left);assert data;left-=len(data)
s.sendall(b"AMZC"+bytes(32));assert s.recv(4)==b"AMZC"
"""

SOCKS_UDP_HEALTH = r"""
import base64,os,socket,sys
sys.path.insert(0,os.environ.get("AMNEZIA_TWO_HOP_WORKER_DIR","/src/client/server_scripts/two_hop"))
from health import request,accepted
from gateway_runtime import private_json
c=socket.socket();c.settimeout(2);c.connect(("127.0.0.1",10820))
c.sendall(b"\5\1\0");assert c.recv(2)==b"\5\0"
c.sendall(b"\5\3\0\1"+bytes(6))
def exact(n):
    result=b""
    while len(result)<n:
        chunk=c.recv(n-len(result));assert chunk;result+=chunk
    return result
header=exact(4);assert header[:2]==b"\5\0" and header[3]==1
tail=exact(6)
host=socket.inet_ntoa(tail[:4]);port=int.from_bytes(tail[4:],"big")
print("udp-associate",host,port,flush=True)
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(2)
pair="11223344-5566-7788-9900-aabbccddeeff";nonce=bytes(32)
key=base64.b64decode(private_json(sys.argv[1])["health"]["key"])
s.sendto(b"\0\0\0\1"+socket.inet_aton("172.30.255.1")+(62000).to_bytes(2,"big")+request(pair,key,nonce),(host,port))
packet,_=s.recvfrom(256)
assert accepted(pair,key,nonce,packet[10:])
print("udp-health-ready",flush=True)
"""


def run(*args, data=None, check=True):
    result = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            check=False, timeout=30)
    if check and result.returncode:
        # Tool output can contain keys; never include it in a fixture failure.
        raise RuntimeError("runtime_fixture_command_failed: " + args[0])
    return result


def wait_for(check, description, timeout=25):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.1)
    raise AssertionError(description)


def setup_peer(protocol, directory, ns, spawn):
    if protocol in ("amnezia-xray", "amnezia-ssxray"):
        if protocol == "amnezia-xray":
            certificate, key = directory / "tls.crt", directory / "tls.key"
            run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-keyout", str(key), "-out", str(certificate), "-days", "1",
                "-subj", "/CN=fixture.test", "-addext", "subjectAltName=DNS:fixture.test")
            os.chmod(key, 0o600)
            inbound = {"protocol": "vless", "settings": {
                "clients": [{"id": PAIR}], "decryption": "none"},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {
                    "certificates": [{"certificateFile": str(certificate), "keyFile": str(key)}]}}}
            outbound = {"protocol": "vless", "settings": {
                "vnext": [{"address": "192.0.2.100", "port": 443,
                           "users": [{"id": PAIR, "encryption": "none"}]}]},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {
                    "serverName": "fixture.test", "pinnedPeerCertSha256": hashlib.sha256(
                        ssl.PEM_cert_to_DER_cert(certificate.read_text())).hexdigest()}}}
        else:
            password = base64.b64encode(os.urandom(32)).decode()
            settings = {"method": "2022-blake3-aes-256-gcm", "password": password}
            inbound = {"protocol": "shadowsocks", "settings": {**settings, "network": "tcp,udp"}}
            outbound = {"protocol": "shadowsocks", "settings": {
                "servers": [{**settings, "address": "192.0.2.100", "port": 443}]}}
        inbound.update({"listen": "192.0.2.100", "port": 443})
        server = directory / "xray.json"
        native_server = {
            "log": {"loglevel": "debug", "error": str(directory / "exit-debug.log")},
            "inbounds": [inbound],
            "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [
                {"action": "allow", "ip": ["198.18.0.2/32"], "port": "23000"},
            ]}}],
        }
        save_private(server, render_exit_proxy(native_server, PAIR, "172.30.255.1", 62000, 62001))
        spawn("exit", ["xray", "-config", str(server)])
        return json.dumps({"outbounds": [outbound]}), 443
    if protocol == "amnezia-openvpn":
        from openvpn_material import initialize
        spec = {"protocol": protocol, "endpoint": "192.0.2.100", "port": 1194,
                "network": "10.200.0.0/24", "mtu": 1420,
                "transport": os.environ.get("AMNEZIA_TWO_HOP_TEST_OPENVPN_TRANSPORT", "udp")}
        binding = hashlib.sha256(canonical({"pairId": PAIR, "spec": spec})).hexdigest()
        receipt = initialize(directory, spec, binding)
        assert initialize(directory, spec, binding) == receipt
        material = private_record(directory / "material.json")["material"]
        if os.environ.get("AMNEZIA_TWO_HOP_EXIT_RUNTIME") == "1":
            return material["nativeProfile"], 1194
        server = directory / "server.ovpn"
        server.write_text(material["serverConfig"])
        os.chmod(server, 0o600)
        spawn("exit", ["openvpn", "--config", str(server)])
        return material["nativeProfile"], 1194
    tool = "awg" if protocol == "amnezia-awg2" else "wg"
    binary = "amneziawg-go" if protocol == "amnezia-awg2" else "wireguard-go"
    peer_name = "exitawg" if protocol == "amnezia-awg2" else "exitwg"
    protocol_spec = {
        "protocol": protocol, "endpoint": "192.0.2.100", "port": 51820,
        "network": "10.200.0.0/24", "mtu": 1420,
        "awg": dict(line.split(" = ", 1) for line in PARAMETERS.splitlines())
            if protocol == "amnezia-awg2" else {},
    }
    binding = hashlib.sha256(canonical({"pairId": PAIR, "spec": protocol_spec})).hexdigest()
    initialized = initialize_wireguard(directory, protocol_spec, binding)
    assert initialize_wireguard(directory, protocol_spec, binding) == initialized
    material = private_record(directory / "material.json")["material"]
    if os.environ.get("AMNEZIA_TWO_HOP_EXIT_RUNTIME") == "1":
        return material["nativeProfile"], 51820
    daemon = spawn("exit", [binary, "-f", peer_name])
    wait_for(lambda: daemon.poll() is None
             and ns("exit", "ip", "link", "show", "dev", peer_name, check=False).returncode == 0,
             "exit peer did not create its interface")
    ns("exit", "ip", "addr", "add", material["serverAddress"], "dev", peer_name)
    ns("exit", "ip", "link", "set", peer_name, "mtu", str(material["mtu"]))
    ns("exit", "ip", "link", "set", peer_name, "up")
    server = directory / "exit.conf"
    server.write_text(material["serverConfig"])
    os.chmod(server, 0o600)
    ns("exit", tool, "setconf", peer_name, str(server))
    return material["nativeProfile"], 51820


def scenario(protocol):
    real_exit = os.environ.get("AMNEZIA_TWO_HOP_EXIT_RUNTIME") == "1"
    assert not real_exit or protocol in ("amnezia-wireguard", "amnezia-awg2", "amnezia-openvpn")
    roles = ("entry", "exit", "client", *(("internet", "underlay") if real_exit else ()))
    names = {role: "amz2-rt-" + uuid.uuid4().hex[:8] + "-" + role for role in roles}
    children = []
    def ns(role, *args, **kwargs):
        return run("ip", "netns", "exec", names[role], *args, **kwargs)
    def spawn(role, arguments, env=None):
        process = subprocess.Popen(["ip", "netns", "exec", names[role], *arguments],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, start_new_session=True)
        children.append(process)
        return process
    def link(first_role, first_name, first_address, second_role, second_name, second_address):
        first, second = "a" + uuid.uuid4().hex[:6], "b" + uuid.uuid4().hex[:6]
        run("ip", "link", "add", first, "type", "veth", "peer", "name", second)
        for original, role, name, address in (
                (first, first_role, first_name, first_address), (second, second_role, second_name, second_address)):
            run("ip", "link", "set", original, "netns", names[role])
            ns(role, "ip", "link", "set", original, "name", name)
            ns(role, "ip", "addr", "add", address, "dev", name)
            ns(role, "ip", "link", "set", name, "up")
    try:
        for name in names.values():
            run("ip", "netns", "add", name)
        for role in names:
            ns(role, "ip", "link", "set", "lo", "up")
        if real_exit:
            # A separate L2 underlay must carry the device's first tunnel.
            # The hardened exit is not an unrelated public transit router.
            ns("underlay", "ip", "link", "add", "br0", "type", "bridge")
            ns("underlay", "ip", "link", "set", "br0", "up")
            for role, address in (("entry", "192.0.2.2/24"), ("exit", "192.0.2.100/24"),
                                  ("client", "192.0.2.200/24")):
                first, second = "a" + uuid.uuid4().hex[:6], "b" + uuid.uuid4().hex[:6]
                run("ip", "link", "add", first, "type", "veth", "peer", "name", second)
                run("ip", "link", "set", first, "netns", names[role])
                run("ip", "link", "set", second, "netns", names["underlay"])
                ns(role, "ip", "link", "set", first, "name", "eth0")
                ns(role, "ip", "addr", "add", address, "dev", "eth0")
                ns(role, "ip", "link", "set", "eth0", "up")
                ns("underlay", "ip", "link", "set", second, "master", "br0")
                ns("underlay", "ip", "link", "set", second, "up")
        else:
            link("entry", "eth0", "192.0.2.2/24", "exit", "eth0", "192.0.2.100/24")
        if real_exit:
            link("exit", "eth2", "198.18.0.1/24", "internet", "eth0", "198.18.0.2/24")
            ns("exit", "ip", "route", "add", "default", "via", "198.18.0.2")
            ns("exit", "sysctl", "-qw", "net.ipv4.ip_forward=1")
        real_entry = os.environ.get("AMNEZIA_TWO_HOP_REAL_ENTRY") == "1"
        entry_protocol = os.environ.get("AMNEZIA_TWO_HOP_TEST_ENTRY_PROTOCOL", "amnezia-wireguard")
        assert entry_protocol in ("amnezia-wireguard", "amnezia-openvpn")
        assert real_entry or entry_protocol == "amnezia-wireguard"
        if real_entry:
            # The exit fixture also acts as the public underlay router. Device
            # traffic still enters entry only through its authenticated WG peer.
            if real_exit:
                ns("client", "ip", "route", "add", "192.0.2.2/32", "dev", "eth0")
            else:
                link("exit", "eth1", "203.0.113.1/24", "client", "eth0", "203.0.113.2/24")
                ns("exit", "sysctl", "-qw", "net.ipv4.ip_forward=1")
                ns("client", "ip", "route", "add", "192.0.2.2/32", "via", "203.0.113.1")
        else:
            link("entry", "wg0", "10.201.0.1/24", "client", "wg0", "10.201.0.2/24")
        ns("entry", "ip", "route", "add", "default", "via", "192.0.2.100")
        for target in ("172.30.255.1/32", "198.18.0.2/32"):
            if not real_exit:
                ns("exit", "ip", "addr", "add", target, "dev", "lo")
        ns("entry", "sysctl", "-qw", "net.ipv4.ip_forward=1")
        for interface in ("all", "default", "eth0", *(() if real_entry else ("wg0",))):
            ns("entry", "sysctl", "-qw", f"net.ipv4.conf.{interface}.rp_filter=0")
        with tempfile.TemporaryDirectory(prefix="amnezia-two-hop-runtime-") as temporary:
            directory = Path(temporary)
            if real_entry:
                entry_material = directory / "entry-material"
                entry_material.mkdir(mode=0o700)
                entry_spec = {
                    "protocol": entry_protocol, "endpoint": "192.0.2.2", "port": 51821,
                    "network": "10.201.0.0/24", "mtu": 1380,
                }
                if entry_protocol == "amnezia-openvpn":
                    from openvpn_material import initialize as initialize_entry
                    entry_spec["transport"] = os.environ.get("AMNEZIA_TWO_HOP_TEST_ENTRY_TRANSPORT", "udp")
                else:
                    initialize_entry = initialize_wireguard
                    entry_spec["awg"] = {}
                initialized_entry = initialize_entry(entry_material, entry_spec, "e" * 64)
                entry_record = private_record(entry_material / "material.json")
                entry_config = directory / "entry-listener.json"
                save_private(entry_config, {
                    "version": 1, "pairId": PAIR, "binding": "e" * 64,
                    "materialDigest": initialized_entry["materialDigest"],
                })
                entry_state = directory / "entry-listener"
                entry_state.mkdir(mode=0o700)
                entry_owner = spawn("entry", ["python3", str(SCRIPTS / "entry_runtime.py"),
                    "--config", str(entry_config), "--material", str(entry_material / "material.json"),
                    "--state-dir", str(entry_state)], {
                        **os.environ, "AMNEZIA_TWO_HOP_ENTRY_NAMESPACE": PAIR,
                        "AMNEZIA_TWO_HOP_ENTRY_INSTANCE": str(uuid.uuid4()),
                    })
                entry_key = status_rpc.derive_key(canonical({"spec": entry_record["spec"],
                                                             "material": entry_record["material"]}))
                wait_for(lambda: entry_owner.poll() is None
                         and status_rpc.query(entry_state / status_rpc.SOCKET_NAME, entry_key) is not None,
                         "production entry listener unavailable")
                conf = directory / "client-first-leg.conf"
                if entry_protocol == "amnezia-openvpn":
                    conf.write_text(entry_record["material"]["nativeProfile"]
                                    + "\ndev deviceovpn\ndev-type tun\ntun-mtu 1380\nverb 0\n"
                                    # Native client owns/reinstalls this fixture
                                    # route after soft reconnect recreates tun.
                                    "route 0.0.0.0 0.0.0.0 10.201.0.1\n")
                    conf.chmod(0o600)
                    daemon = spawn("client", ["openvpn", "--config", str(conf)])
                    wait_for(lambda: daemon.poll() is None and b"10.201.0.2/24" in ns(
                        "client", "ip", "-4", "addr", "show", "dev", "deviceovpn",
                        check=False).stdout, "real OpenVPN device address unavailable")
                else:
                    daemon = spawn("client", ["wireguard-go", "-f", "devicewg"])
                    wait_for(lambda: daemon.poll() is None and ns(
                        "client", "ip", "link", "show", "dev", "devicewg", check=False).returncode == 0,
                        "real device interface unavailable")
                    conf.write_text("\n".join(line for line in entry_record["material"]["nativeProfile"].splitlines()
                        if not line.startswith(("Address =", "MTU ="))).replace(
                            "PersistentKeepalive = 15", "PersistentKeepalive = 1") + "\n")
                    conf.chmod(0o600)
                    ns("client", "wg", "setconf", "devicewg", str(conf))
                    ns("client", "ip", "addr", "add", "10.201.0.2/24", "dev", "devicewg")
                    ns("client", "ip", "link", "set", "devicewg", "mtu", "1380", "up")
            if entry_protocol != "amnezia-openvpn":
                ns("client", "ip", "route", "add", "default", "via", "10.201.0.1")
            native, transport_port = setup_peer(protocol, directory, ns, spawn)
            spawn("internet" if real_exit else "exit", ["python3", "-c",
                SERVER.replace("(udp,tcp,echo,private_echo)", "(udp,tcp,echo)") if real_exit else SERVER])
            health_config = directory / "health.json"
            identity_path = directory / "identity.json"
            initialize = (str(HELPERS / "amnezia-two-hop-health"), "--initialize-identity",
                          str(identity_path), "--pair-id", PAIR)
            public_identity = json.loads(ns("exit", *initialize).stdout)
            assert json.loads(ns("exit", *initialize).stdout) == public_identity
            assert set(public_identity) == {"version", "pairId", "publicKey"}
            private_identity = private_json(identity_path)
            if real_exit:
                exit_directory = directory / "exit-runtime"
                exit_directory.mkdir(mode=0o700)
                exit_config = directory / "exit-runtime.json"
                material_record = private_record(directory / "material.json")
                save_private(exit_config, {
                    "version": 1, "pairId": PAIR, "binding": material_record["binding"],
                    "materialDigest": hashlib.sha256(canonical(material_record)).hexdigest(),
                    "publicKey": public_identity["publicKey"], "wan": "eth2",
                    "health": {"address": "172.30.255.1", "adminPort": 62000, "clientPort": 62001,
                               "resolvers": ["198.18.0.2"]},
                })
                exit_owner = spawn("exit", ["python3", str(SCRIPTS / "exit_runtime.py"),
                    "--config", str(exit_config), "--material", str(directory / "material.json"),
                    "--identity", str(identity_path), "--state-dir", str(exit_directory)],
                    {**os.environ, "AMNEZIA_TWO_HOP_EXIT_NAMESPACE": PAIR})
                wait_for(lambda: exit_owner.poll() is None
                         and status_rpc.query(exit_directory / status_rpc.SOCKET_NAME,
                                              base64.b64decode(private_identity["adminKey"])) is not None,
                         "production exit runtime failed to start")
                spawn("exit", ["python3", "-c",
                    SERVER.replace("(udp,tcp,echo,private_echo)", "(private_echo,)")])
            else:
                save_private(health_config, {
                    "version": 1, "pairId": PAIR, "address": "172.30.255.1",
                    "adminPort": 62000, "clientPort": 62001,
                    "adminKey": private_identity["adminKey"],
                    "signingKey": private_identity["signingKey"],
                    "resolvers": ["198.18.0.2"],
                })
                spawn("exit", [str(HELPERS / "amnezia-two-hop-health"), "--config", str(health_config)])
            spec = {
                "version": 1, "pairId": PAIR, "entryProtocol": entry_protocol,
                "exitProtocol": protocol, "wan": "eth0", "nativeProfile": native,
                "endpoint": "192.0.2.100", "mtu": 1420, "bridgeAddress": "172.31.255.1/30",
                "health": {"address": "172.30.255.1", "port": 62000,
                            "key": private_identity["adminKey"]},
            }
            source = directory / "gateway.json"
            save_private(source, spec)
            state = directory / "state"
            state.mkdir(mode=0o700)
            environment = {**os.environ, "AMNEZIA_TWO_HOP_NAMESPACE": PAIR}
            gateway = spawn("entry", ["python3", str(SCRIPTS / "gateway_runtime.py"),
                "--config", str(source), "--state-dir", str(state)], environment)
            def status():
                if gateway.poll() is not None:
                    raise AssertionError("gateway runtime exited")
                return status_rpc.query(state / status_rpc.SOCKET_NAME,
                                        base64.b64decode(spec["health"]["key"])) or {}
            def wait_device_ready():
                if real_entry and entry_protocol == "amnezia-openvpn":
                    wait_for(lambda: ns("client", "python3", "-c", CLIENT_HEALTH,
                                        "1", public_identity["publicKey"], check=False).returncode == 0,
                             "OpenVPN device did not recover fresh signed exit health")
            try:
                wait_for(lambda: status().get("hopHealthy") is True, "real hop health never became ready")
            except AssertionError:
                print("gateway diagnostic status:", status(), flush=True)
                print("entry links:", ns("entry", "ip", "-br", "link").stdout.decode(), flush=True)
                print("entry listeners:", ns("entry", "ss", "-ltn").stdout.decode(), flush=True)
                if protocol in ("amnezia-xray", "amnezia-ssxray"):
                    print("entry xray config test exit:", ns("entry", "xray", "-test", "-config",
                          str(state / "hop-client.json"), check=False).returncode, flush=True)
                    print("exit xray config test exit:", ns("exit", "xray", "-test", "-config",
                          str(directory / "xray.json"), check=False).returncode, flush=True)
                    print("exit listeners:", ns("exit", "ss", "-ltn").stdout.decode(), flush=True)
                    diagnostic = ns("entry", "python3", "-c", SOCKS_HEALTH, check=False)
                    print("direct local SOCKS health:", diagnostic.returncode,
                          diagnostic.stdout.decode(), flush=True)
                    udp_diagnostic = ns("entry", "python3", "-c", SOCKS_UDP_HEALTH, str(source), check=False)
                    print("direct SOCKS UDP health:", udp_diagnostic.returncode,
                          udp_diagnostic.stdout.decode(), flush=True)
                    print("entry UDP:", ns("entry", "ss", "-lun").stdout.decode(), flush=True)
                    debug_config = private_json(state / "hop-client.json")
                    debug_config["inbounds"][0]["port"] = 10821
                    debug_log = directory / "diagnostic.log"
                    debug_config["log"] = {"loglevel": "debug", "error": str(debug_log)}
                    debug_path = directory / "diagnostic.json"
                    save_private(debug_path, debug_config)
                    spawn("entry", ["xray", "-config", str(debug_path)])
                    time.sleep(0.3)
                    ns("entry", "python3", "-c", SOCKS_HEALTH.replace("10820", "10821"), check=False)
                    if debug_log.exists():
                        text = debug_log.read_text().lower()
                        categories = ("certificate", "tls", "timeout", "refused", "unreachable",
                                      "failed", "invalid", "vless", "handshake")
                        print("xray diagnostic categories:",
                              {category: text.count(category) for category in categories}, flush=True)
                        print("xray bounded diagnostic:",
                              re.sub(r"[a-zA-Z0-9_+/=-]{24,}", "[redacted]", text[-3000:]), flush=True)
                    print("entry TCP:", ns("entry", "ss", "-tn").stdout.decode(), flush=True)
                    print("exit TCP:", ns("exit", "ss", "-tn").stdout.decode(), flush=True)
                    exit_log = directory / "exit-debug.log"
                    if exit_log.exists():
                        print("exit bounded diagnostic:", re.sub(r"[a-zA-Z0-9_+/=-]{24,}",
                              "[redacted]", exit_log.read_text().lower()[-3000:]), flush=True)
                raise
            assert status()["admitted"] is False, "health alone admitted users before activation"
            ns("entry", "python3", "-c", CLIENT_HEALTH, "1", public_identity["publicKey"])
            assert ns("client", "python3", "-c", PROBE, check=False).returncode != 0
            save_private(state / "control.json", {"version": 1, "pairId": PAIR, "admit": True})
            wait_for(lambda: status().get("admitted") is True, "activation never admitted users")
            if real_entry and entry_protocol == "amnezia-wireguard":
                # The first handshake may have hit intentionally closed entry
                # admission. Wait for its bounded native retransmission rather
                # than racing a one-second data probe against that backoff.
                def first_leg_authenticated():
                    for role, device in (("entry", "wg0"), ("client", "devicewg")):
                        peers = ns(role, "wg", "show", device, "latest-handshakes").stdout.splitlines()
                        if len(peers) != 1 or int(peers[0].split()[1]) == 0:
                            return False
                    return True
                wait_for(first_leg_authenticated, "real first-leg peers never authenticated after admission")
            elif real_entry:
                # Closed admission can leave the outer TCP connection in
                # retransmission backoff. Require a fresh signed end-to-end
                # response within the same bounded readiness window.
                try:
                    wait_for(lambda: ns("client", "python3", "-c", CLIENT_HEALTH,
                                        "1", public_identity["publicKey"], check=False).returncode == 0,
                             "OpenVPN first leg never delivered authenticated exit health")
                except AssertionError:
                    for role in ("entry", "client"):
                        print(role, "TCP:", ns(role, "ss", "-tn").stdout.decode(), flush=True)
                        print(role, "addresses:", ns(role, "ip", "-4", "addr").stdout.decode(), flush=True)
                        print(role, "routes:", ns(role, "ip", "-4", "route").stdout.decode(), flush=True)
                    raise
            if real_exit:
                ns("exit", "nft", "insert", "rule", "inet", "amnezia_two_hop_exit", "forward", "counter")
                ns("exit", "nft", "insert", "rule", "inet", "amnezia_two_hop_exit", "input", "counter")
                ns("exit", "nft", "insert", "rule", "ip", "amnezia_two_hop_exit", "nat", "counter")
                first_probe = ns("client", "python3", "-c", PROBE, check=False)
                if first_probe.returncode:
                    print("public gateway status:", status(), flush=True)
                    for role, device in (("client", "devicewg"), ("entry", "wg0"),
                                         ("exit", "exitawg" if protocol == "amnezia-awg2" else "exitwg")):
                        if (role in ("client", "entry") and entry_protocol == "amnezia-openvpn"
                                or role == "exit" and protocol == "amnezia-openvpn"):
                            continue
                        raw = ns(role, "wg" if device != "exitawg" else "awg",
                                 "show", device, "latest-handshakes").stdout.splitlines()
                        print(role, "handshakes:", [int(line.split()[1]) for line in raw], flush=True)
                    for role in ("entry", "exit", "internet"):
                        print(role, "routes:", ns(role, "ip", "-4", "route", "show").stdout.decode(), flush=True)
                        print(role, "links:", ns(role, "ip", "-s", "link").stdout.decode(), flush=True)
                    print("exit rules:", ns("exit", "nft", "list", "ruleset").stdout.decode(), flush=True)
                    print("WAN peer listeners:", ns("internet", "ss", "-lun").stdout.decode(), flush=True)
                    raise AssertionError("real exit forward/NAT probe failed")
            else:
                ns("client", "python3", "-c", PROBE)
            if real_exit:
                assert ns("entry", "python3", "-c", CLIENT_HEALTH.replace("0xa203", "0xa200"),
                          "1", public_identity["publicKey"], check=False).returncode != 0, (
                    "private signed health was reachable through the public underlay")
            if real_entry and entry_protocol == "amnezia-wireguard":
                for role, interface in (("entry", "wg0"), ("client", "devicewg")):
                    handshakes = ns(role, "wg", "show", interface, "latest-handshakes").stdout.splitlines()
                    assert len(handshakes) == 1 and int(handshakes[0].split()[1]) > 0, (
                        "first-leg peer never authenticated: " + role)
            if protocol in ("amnezia-xray", "amnezia-ssxray"):
                assert ns("client", "python3", "-c",
                          PROBE.replace("198.18.0.2", "172.30.255.1").replace("23000", "62002"),
                          check=False).returncode != 0, "health exception opened another private port"
            ns("exit", "nft", "-f", "-", data=b"""
add table ip amnezia_runtime_dns
add chain ip amnezia_runtime_dns egress { type filter hook output priority 120; policy accept; }
add rule ip amnezia_runtime_dns egress ip daddr 198.18.0.2 udp dport 53 drop
add rule ip amnezia_runtime_dns egress ip daddr 198.18.0.2 tcp dport 53 drop
""")
            wait_for(lambda: status().get("admitted") is False,
                     "exit DNS egress failure did not close admission")
            ns("entry", "python3", "-c", CLIENT_HEALTH, "0", public_identity["publicKey"])
            assert ns("client", "python3", "-c", PROBE, check=False).returncode != 0
            ns("exit", "nft", "delete", "table", "ip", "amnezia_runtime_dns")
            wait_for(lambda: status().get("admitted") is True,
                      "exit readiness recovery did not restore admission")
            wait_device_ready()
            # Keep hop0 alive but cut its encrypted transport: admission must
            # follow end-to-end health rather than interface existence.
            ns("entry", "nft", "-f", "-", data=b"""
add table ip amnezia_runtime_fixture
add chain ip amnezia_runtime_fixture egress { type filter hook postrouting priority 120; policy accept; }
add rule ip amnezia_runtime_fixture egress oifname "eth0" udp dport TRANSPORT_PORT drop
add rule ip amnezia_runtime_fixture egress oifname "eth0" tcp dport TRANSPORT_PORT drop
""".replace(b"TRANSPORT_PORT", str(transport_port).encode()))
            wait_for(lambda: status().get("admitted") is False, "dead encrypted transport remained admitted")
            assert ns("client", "python3", "-c", PROBE, check=False).returncode != 0
            ns("entry", "nft", "delete", "table", "ip", "amnezia_runtime_fixture")
            wait_for(lambda: status().get("admitted") is True, "transport recovery never reopened admission")
            wait_device_ready()
            ns("client", "python3", "-c", PROBE)
            generation = status()["adapterGeneration"]
            ns("entry", "ip", "link", "del", "hop0")
            wait_for(lambda: status().get("admitted") is True
                     and status().get("adapterGeneration", 0) > generation,
                      "adapter restart did not restore readiness")
            wait_device_ready()
            ns("client", "python3", "-c", PROBE)
            # SIGKILL cannot run finally or refresh the in-memory status. Its
            # independent kernel readiness lease must still close forwarding.
            previous_instance = status()["instanceId"]
            gateway.kill()
            gateway.wait(timeout=5)
            time.sleep(11)
            assert ns("client", "python3", "-c", PROBE, check=False).returncode != 0
            gateway = spawn("entry", ["python3", str(SCRIPTS / "gateway_runtime.py"),
                "--config", str(source), "--state-dir", str(state)], environment)
            wait_for(lambda: status().get("admitted") is True
                     and status().get("instanceId") != previous_instance,
                      "supervisor restart did not reconcile its owned leftover interface")
            wait_device_ready()
            ns("client", "python3", "-c", PROBE)
            gateway.terminate()
            gateway.wait(timeout=15)
            # A clean shutdown publishes the closed status and removes its
            # status socket; the closed kernel state is proven by the probe.
            assert gateway.returncode == 0
            assert not (state / status_rpc.SOCKET_NAME).exists()
            assert ns("client", "python3", "-c", PROBE, check=False).returncode != 0
            if real_exit:
                exit_owner.terminate()
                exit_owner.wait(timeout=15)
                assert exit_owner.returncode == 0
                assert not (exit_directory / status_rpc.SOCKET_NAME).exists()
                assert not (exit_directory / "health.json").exists()
                assert ns("exit", "ip", "link", "show", "dev",
                          "exitwg" if protocol == "amnezia-wireguard" else "exitawg",
                          check=False).returncode != 0
            print("PASS: real", protocol,
                  f"({entry_protocol} device ingress)" if real_entry else "(synthetic device ingress)",
                  "(production exit owner)" if real_exit else "(fixture exit peer)",
                  "compiled exit health, DNS failure/recovery, closed staging, encrypted-link failure,"
                  " interface recovery, SIGKILL lease expiry and supervisor restart")
    finally:
        for child in reversed(children):
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=5)
        for name in names.values():
            # Quick scripts can spawn a daemon. Kill only processes belonging to
            # this fixture's private network namespace, never global processes.
            for pid in run("ip", "netns", "pids", name, check=False).stdout.split():
                try:
                    os.kill(int(pid), signal.SIGTERM)
                except ProcessLookupError:
                    pass
            run("ip", "netns", "del", name, check=False)


if __name__ == "__main__":
    assert os.environ.get("AMNEZIA_DISPOSABLE_NETWORK_TEST") == "1"
    supported = ("amnezia-awg2", "amnezia-wireguard", "amnezia-openvpn",
                 "amnezia-xray", "amnezia-ssxray")
    selected = os.environ.get("AMNEZIA_TWO_HOP_TEST_PROTOCOLS", "")
    protocols = selected.split(",") if selected else supported
    assert protocols and all(protocol in supported for protocol in protocols)
    for protocol in protocols:
        scenario(protocol)
