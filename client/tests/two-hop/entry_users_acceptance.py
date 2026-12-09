#!/usr/bin/env python3
"""Real entry listener user issuance/revocation; not installed/two-hop evidence."""
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from entry_users import EntryUsers
from exit_protocol_data import canonical, create_wireguard, private_record, publish_record, publish_bytes
from status_rpc import SOCKET_NAME, derive_key, query


def run(args, data=None, check=True):
    result = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
    if check and result.returncode:
        raise RuntimeError("entry_users_fixture_command_failed")
    return result


def main():
    assert os.environ.get("AMNEZIA_DISPOSABLE_NETWORK_TEST") == "1"
    assert Path("/.dockerenv").exists() and os.geteuid() == 0
    assert {name for _, name in socket.if_nameindex()} == {"lo"}
    protocol = sys.argv[1]
    assert protocol in ("amnezia-wireguard", "amnezia-awg2", "amnezia-openvpn", "amnezia-xray", "amnezia-ssxray")
    openvpn = protocol == "amnezia-openvpn"
    proxy = protocol in ("amnezia-xray", "amnezia-ssxray")
    echo_address = "93.184.216.34" if proxy else "10.201.0.1"
    tool = "wg" if protocol == "amnezia-wireguard" else "awg"
    binary = "wireguard-go" if tool == "wg" else "amneziawg-go"
    processes, namespaces = [], []
    root = None

    def launch(role, args, env=None):
        child = subprocess.Popen(["ip", "netns", "exec", role, *args],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        processes.append(child)
        return child

    def stop(child):
        if child.poll() is not None:
            return
        child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=5)

    def wait(check, category, child=None):
        deadline = time.monotonic() + 8
        while not check():
            if child is not None and child.poll() is not None:
                raise RuntimeError(category + "_process_died")
            if time.monotonic() >= deadline:
                raise RuntimeError(category)
            time.sleep(0.05)

    def device(profile):
        if proxy:
            config = json.loads(profile)
            config["inbounds"] = [{"listen": "127.0.0.1", "port": 10820, "protocol": "socks",
                                    "settings": {"auth": "noauth", "udp": True}}]
            publish_bytes(root / "user.json", canonical(config))
            child = launch("device", ["xray", "run", "-config", str(root / "user.json")])
            wait(lambda: run(["ip", "netns", "exec", "device", "python3", "-c",
                              "import socket;socket.create_connection(('127.0.0.1',10820),timeout=1).close()"],
                             check=False).returncode == 0, "entry_user_proxy_start", child)
            return child
        if openvpn:
            publish_bytes(root / "user.conf", profile.encode())
            child = launch("device", ["openvpn", "--config", str(root / "user.conf"),
                                     "--dev", "userdev", "--route-noexec", "--route-nopull"])
        else:
            child = launch("device", [binary, "-f", "userdev"])
        wait(lambda: run(["ip", "-n", "device", "link", "show", "userdev"], check=False).returncode == 0,
             "entry_user_device_tun", child)
        if openvpn:
            wait(lambda: b"inet 10.201." in run(["ip", "-n", "device", "addr", "show", "userdev"]).stdout,
                 "entry_user_client_address", child)
        else:
            native = "\n".join(line for line in profile.splitlines()
                               if not line.startswith(("Address =", "MTU ="))) + "\n"
            run(["ip", "netns", "exec", "device", tool, "setconf", "userdev", "/dev/stdin"], native.encode())
            address = next(line.split(" = ", 1)[1] for line in profile.splitlines()
                           if line.startswith("Address = "))
            run(["ip", "-n", "device", "addr", "add", address, "dev", "userdev"])
        run(["ip", "-n", "device", "link", "set", "userdev", "mtu", "1280", "up"])
        run(["ip", "-n", "device", "route", "replace", "10.201.0.1/32", "dev", "userdev"])
        return child

    def probe(transport, expected):
        if proxy:
            script = f"""import os,socket,sys
sys.path.insert(0,{str(Path(__file__).resolve().parent)!r})
from xray_material_acceptance import socks_command,read_exact
message=os.urandom(1200)
try:
 if sys.argv[1]=="tcp":
  c,_,_=socks_command(1,"93.184.216.34",23000)
  with c:
   c.sendall(message);assert read_exact(c,len(message))==message
 else:
  control,host,port=socks_command(3,"0.0.0.0",0)
  with control,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as c:
   c.settimeout(2);header=b"\\x00\\x00\\x00\\x01"+socket.inet_aton("93.184.216.34")+(23000).to_bytes(2,"big")
   c.sendto(header+message,("127.0.0.1" if host=="0.0.0.0" else host,port))
   assert c.recv(4096)==header+message
except (OSError,AssertionError):sys.exit(2)
"""
            result = run(["ip", "netns", "exec", "device", "python3", "-c", script, transport], check=False)
            assert (result.returncode == 0) == expected, "entry_user_proxy_traffic_outcome"
            return
        script = """import os,socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM if sys.argv[1]=="udp" else socket.SOCK_STREAM)
s.settimeout(2);message=os.urandom(1200)
try:
 s.connect(("10.201.0.1",23000));s.sendall(message);reply=s.recv(4096)
 if sys.argv[1]=="tcp":
  while len(reply)<len(message):
   block=s.recv(4096)
   if not block:break
   reply+=block
except OSError:sys.exit(2)
sys.exit(0 if reply==message else 3)
"""
        result = run(["ip", "netns", "exec", "device", "python3", "-c", script, transport], check=False)
        assert (result.returncode == 0) == expected, "entry_user_traffic_outcome"

    try:
        for role in ("entry", "device"):
            run(["ip", "netns", "add", role])
            namespaces.append(role)
            run(["ip", "-n", role, "link", "set", "lo", "up"])
        run(["ip", "link", "add", "entry0", "type", "veth", "peer", "name", "device0"])
        for role, address in (("entry", "192.0.2.10"), ("device", "192.0.2.11")):
            run(["ip", "link", "set", role + "0", "netns", role])
            run(["ip", "-n", role, "addr", "add", address + "/24", "dev", role + "0"])
            run(["ip", "-n", role, "link", "set", role + "0", "up"])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            users_dir, listener_dir = root / "users", root / "listener"
            for directory in (users_dir, listener_dir):
                directory.mkdir(mode=0o700)
            spec = {"protocol": protocol, "endpoint": "192.0.2.10", "port": 51820,
                    "network": "10.201.0.0/24", "mtu": 1280, "awg": {}}
            if protocol == "amnezia-awg2":
                spec.update(headerProtection=True, awg={"Jc": "2", "Jmin": "40", "Jmax": "80"})
            if protocol == "amnezia-xray":
                from xray_material import create
                del spec["awg"]
                spec.update(transport="tcp", serverName="reality.fixture.test", realityTarget="93.184.216.34")
                run(["ip", "-n", "entry", "addr", "add", "93.184.216.34/32", "dev", "lo"])
                target = launch("entry", ["python3", str(Path(__file__).with_name("installer_reality_fixture.py"))])
                wait(lambda: run(["ip", "netns", "exec", "entry", "python3", "-c",
                                  "import socket;socket.create_connection(('93.184.216.34',443),timeout=1).close()"],
                                 check=False).returncode == 0, "entry_user_reality_target", target)
                material = create(spec)
            elif protocol == "amnezia-ssxray":
                from exit_protocol_data import create_shadowsocks
                del spec["awg"]
                spec["transport"] = "tcp+udp"
                run(["ip", "-n", "entry", "addr", "add", "93.184.216.34/32", "dev", "lo"])
                material = create_shadowsocks(spec)
            elif openvpn:
                from openvpn_material import create
                del spec["awg"]
                spec["transport"] = sys.argv[2] if len(sys.argv) > 2 else "udp"
                material = create(root, spec)
            else:
                material = create_wireguard(spec)
            pair, instance = str(uuid.uuid4()), str(uuid.uuid4())
            base = {"version": 1, "binding": "a" * 64, "spec": spec, "material": material,
                    "materialDigest": hashlib.sha256(canonical(material)).hexdigest()}
            config = {"version": 1, "pairId": pair, "binding": "a" * 64,
                      "materialDigest": hashlib.sha256(canonical(base)).hexdigest()}
            publish_record(root / "material.json", base)
            publish_record(root / "listener.json", config)
            binding = hashlib.sha256(canonical({"spec": spec, "material": material})).hexdigest()
            owner = EntryUsers(users_dir, spec, material, binding)
            env = {**os.environ, "AMNEZIA_TWO_HOP_ENTRY_NAMESPACE": pair,
                   "AMNEZIA_TWO_HOP_ENTRY_INSTANCE": instance}
            listener = launch("entry", ["python3",
                str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop/entry_runtime.py"),
                "--config", str(root / "listener.json"), "--material", str(root / "material.json"),
                "--state-dir", str(listener_dir), "--users-dir", str(users_dir)], env)
            def applied(revision):
                status = query(listener_dir / SOCKET_NAME,
                               derive_key(canonical({"spec": spec, "material": material})))
                return status is not None and status.get("usersRevision") == revision and status.get(
                    "usersConfigDigest") == owner.desired()["configDigest"]
            wait(lambda: applied("0"), "entry_user_initial_listener", listener)
            if openvpn:
                wait(lambda: b"inet 10.201.0.1" in run(
                    ["ip", "-n", "entry", "addr", "show", "tun0"]).stdout,
                    "entry_user_server_address", listener)
            echo = launch("entry", ["python3", "-c",
                "import socket,threading\n"
                "def udp():\n"
                f" s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(({echo_address!r},23000))\n"
                " while True:\n  data,peer=s.recvfrom(65535);s.sendto(data,peer)\n"
                "threading.Thread(target=udp,daemon=True).start()\n"
                f"s=socket.socket();s.bind(({echo_address!r},23000));s.listen()\n"
                "while True:\n"
                " with s.accept()[0] as c:\n"
                "  while True:\n"
                "   data=c.recv(65535)\n"
                "   if not data:break\n"
                "   c.sendall(data)\n"])
            def request(action, identifier, revision):
                return {"version": 1, "baseDigest": binding, "operationId": str(uuid.uuid4()),
                        "expectedRevision": revision, "action": action, "userId": identifier, "name": "fixture"}
            shared = protocol == "amnezia-ssxray"
            first = owner.shared_id if shared else str(uuid.uuid4())
            owner.apply(request("rotate-shared" if shared else "issue", first, "0"))
            wait(lambda: applied("1"), "entry_user_issue_not_applied", listener)
            client = device(owner.private_profile(first, "1"))
            time.sleep(0.1)
            for transport in ("udp", "tcp"):
                probe(transport, True)
            owner.apply(request("rotate-shared" if shared else "revoke", first, "1"))
            wait(lambda: applied("2"), "entry_user_revoke_not_applied", listener)
            for transport in ("udp", "tcp"):
                probe(transport, False)
            stop(client)
            run(["ip", "-n", "device", "link", "del", "userdev"], check=False)
            second, final_revision = (first, "2") if shared else (str(uuid.uuid4()), "3")
            if not shared:
                owner.apply(request("issue", second, "2"))
                wait(lambda: applied("3"), "entry_user_reissue_not_applied", listener)
            client = device(owner.private_profile(second, final_revision))
            for transport in ("udp", "tcp"):
                probe(transport, True)
            assert echo.poll() is None and listener.poll() is None
            print("PASS: actual " + protocol + (" " + spec["transport"] if openvpn else "")
                  + (" shared identity rotation/all-old-copies revocation and new-password recovery"
                     if shared else " entry user issue, live revocation and separate-user recovery")
                  + " TCP/UDP (isolated listener, not installed/two-hop/Internet)")
            for child in reversed(processes):
                stop(child)
    finally:
        for child in reversed(processes):
            stop(child)
        for role in reversed(namespaces):
            run(["ip", "netns", "del", role], check=False)


if __name__ == "__main__":
    main()
