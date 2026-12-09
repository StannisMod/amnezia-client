#!/usr/bin/env python3
"""Namespace-owned exit listener + signed health, not a host installer."""
import argparse
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import time
import uuid

from exit_protocol_data import canonical, private_record, publish_bytes, publish_record, validate_wireguard
from gateway_runtime import private_bytes, private_v4, require, spawn_bound
from import_staged import check_directory
from network_policy import interface
import status_rpc

TABLE = "amnezia_two_hop_exit"


class Spec:
    def __init__(self, value, material):
        require(isinstance(value, dict) and set(value) == {
            "version", "pairId", "binding", "materialDigest", "publicKey", "wan", "health"
        } and type(value["version"]) is int and value["version"] == 1, "invalid_exit_runtime_fields")
        pair = value["pairId"]
        require(isinstance(pair, str) and str(uuid.UUID(pair)) == pair and uuid.UUID(pair).int,
                "invalid_exit_runtime_pair")
        self.pair, self.binding, self.digest = pair, value["binding"], value["materialDigest"]
        require(all(isinstance(raw, str) and re.fullmatch(r"[0-9a-f]{64}", raw)
                    for raw in (self.binding, self.digest)), "invalid_exit_runtime_digest")
        require(hashlib.sha256(canonical(material)).hexdigest() == self.digest
                and material.get("binding") == self.binding, "exit_runtime_material_mismatch")
        self.protocol = material["spec"]["protocol"]
        self.openvpn = self.protocol == "amnezia-openvpn"
        self.proxy = self.protocol in ("amnezia-ssxray", "amnezia-xray")
        if self.proxy:
            if self.protocol == "amnezia-xray":
                from xray_material import validate, validate_material
                validate(material["spec"])
                validate_material(material["spec"], material["material"])
            else:
                from exit_protocol_data import validate_shadowsocks, _validate_shadowsocks_material
                validate_shadowsocks(material["spec"])
                _validate_shadowsocks_material(material["spec"], material["material"])
            self.network = ipaddress.ip_network(material["spec"]["network"])
            self.tool, self.binary, self.tunnel = None, "xray", None
            self.transport = material["spec"]["transport"]
        elif self.openvpn:
            from openvpn_material import validate, validate_material
            self.network = validate(material["spec"])
            validate_material(material["spec"], material["material"])
            self.tool, self.binary, self.tunnel = None, "openvpn", "exitovpn"
            self.transport = material["spec"]["transport"]
        else:
            self.protocol, _, self.network, _ = validate_wireguard(material["spec"])
            if material["spec"].get("headerProtection"):
                from exit_protocol_data import _validate_wireguard_material
                _validate_wireguard_material(material["spec"], material["material"])
            require(self.protocol in ("amnezia-wireguard", "amnezia-awg2"), "unsupported_exit_runtime_protocol")
            self.tool = "wg" if self.protocol == "amnezia-wireguard" else "awg"
            self.binary = "wireguard-go" if self.tool == "wg" else "amneziawg-go"
            self.tunnel = "exitwg" if self.tool == "wg" else "exitawg"
            self.transport = "udp"
        self.wan = interface(value["wan"])
        require(self.wan not in (self.tunnel, "lo"), "invalid_exit_runtime_wan")
        self.port, self.mtu = material["spec"]["port"], material["spec"]["mtu"]
        self.data = material["material"]
        fields = {"serverConfig", "nativeProfile", "serverAddress", "mtu"}
        if self.openvpn:
            fields.add("caPrivateKey")
        require(set(self.data) == fields
                and self.data["serverAddress"] == f"{self.network[1]}/{self.network.prefixlen}"
                and self.data["mtu"] == self.mtu and isinstance(self.data["serverConfig"], str),
                "invalid_exit_runtime_material")
        self.pin = value["publicKey"]
        raw_pin = base64.b64decode(self.pin, validate=True)
        require(len(raw_pin) == 32 and base64.b64encode(raw_pin).decode() == self.pin, "invalid_exit_runtime_pin")
        self.health = value["health"]
        require(isinstance(self.health, dict) and set(self.health) == {
            "address", "adminPort", "clientPort", "resolvers"
        }, "invalid_exit_runtime_health")
        address = ipaddress.ip_address(self.health["address"])
        require(private_v4(address) and str(address) == self.health["address"]
                and address not in self.network, "invalid_exit_runtime_health_address")
        for name in ("adminPort", "clientPort"):
            require(type(self.health[name]) is int and 1 <= self.health[name] <= 65535,
                    "invalid_exit_runtime_health_port")
        require(self.health["adminPort"] != self.health["clientPort"], "duplicate_exit_health_ports")
        require(self.port not in (self.health["adminPort"], self.health["clientPort"]),
                "exit_health_transport_port_conflict")
        resolvers = self.health["resolvers"]
        require(isinstance(resolvers, list) and 1 <= len(resolvers) <= 4, "invalid_exit_runtime_resolvers")
        for resolver in resolvers:
            ip = ipaddress.ip_address(resolver)
            require(ip.version == 4 and str(ip) == resolver and not ip.is_unspecified
                    and not ip.is_multicast and not ip.is_loopback, "invalid_exit_runtime_resolver")

    def server_config(self):
        if not self.proxy:
            return self.data["serverConfig"]
        config = json.loads(self.data["serverConfig"])
        # Xray 26.7 defaults authenticated proxy inbounds to private-IP deny.
        # Only bound health and DNS targets may override it; no blanket allow.
        rules = [{"action": "allow", "network": "tcp,udp",
                  "ip": [self.health["address"] + "/32"],
                  "port": f'{self.health["adminPort"]},{self.health["clientPort"]}'}]
        rules.append({"action": "allow", "network": "tcp,udp",
                      "ip": [ip + "/32" for ip in self.health["resolvers"]], "port": "53"})
        config["outbounds"][0]["settings"] = {"finalRules": rules}
        return canonical(config).decode()

    def policy(self):
        if self.proxy:
            # Authenticated proxy sockets are locally originated, not forwarded
            # tunnel packets. Do not reuse a fabricated ingress TUN or permit
            # private-network SSRF through the unrestricted freedom outbound.
            resolvers = ", ".join(self.health["resolvers"])
            listener_networks = "tcp, udp" if self.transport == "tcp+udp" else self.transport
            return f"""
add table inet {TABLE}
table inet {TABLE} {{
 chain input {{
  type filter hook input priority -10; policy drop;
  ct state established,related accept
  meta nfproto ipv6 drop
  iifname "lo" ip daddr {self.health["address"]} meta l4proto {{ tcp, udp }} th dport {{ 53, {self.health["adminPort"]}, {self.health["clientPort"]} }} accept
  iifname "{self.wan}" meta l4proto {{ {listener_networks} }} th dport {self.port} accept
 }}
 chain forward {{
  type filter hook forward priority -10; policy drop;
 }}
 chain output {{
  type filter hook output priority -10; policy drop;
  ct state established,related accept
  meta nfproto ipv6 drop
  oifname "lo" ip daddr {self.health["address"]} meta l4proto {{ tcp, udp }} th dport {{ 53, {self.health["adminPort"]}, {self.health["clientPort"]} }} accept
  oifname "{self.wan}" ip daddr {{ {resolvers} }} meta l4proto {{ tcp, udp }} th dport 53 accept
  ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }} drop
  oifname "{self.wan}" accept
 }}
}}
"""
        # Only the authenticated service peer forwards to WAN. Private health
        # sockets are reachable through the tunnel, not the public interface.
        return f"""
add table inet {TABLE}
table inet {TABLE} {{
 chain input {{
  type filter hook input priority -10; policy drop;
  iifname "lo" accept
  ct state established,related accept
  meta nfproto ipv6 drop
   {self.transport} dport {self.port} accept
  iifname "{self.tunnel}" ip daddr {self.health["address"]} meta l4proto {{ tcp, udp }} th dport {{ 53, {self.health["adminPort"]}, {self.health["clientPort"]} }} accept
 }}
 chain forward {{
  type filter hook forward priority -10; policy drop;
  meta nfproto ipv6 drop
  iifname "{self.wan}" oifname "{self.tunnel}" ct state established,related accept
  iifname "{self.tunnel}" ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }} drop
  iifname "{self.tunnel}" oifname "{self.wan}" ip saddr {self.network[2]} accept
 }}
}}
add table ip {TABLE}
table ip {TABLE} {{
 chain nat {{
  type nat hook postrouting priority 100; policy accept;
  iifname "{self.tunnel}" oifname "{self.wan}" ip saddr {self.network[2]} masquerade
 }}
}}
"""


def run(arguments, data=None, check=True):
    result = subprocess.run(arguments, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20)
    require(not check or result.returncode == 0, "exit_runtime_command_failed")
    return result


def _serve(spec, identity_path, directory):
    require(os.environ.get("AMNEZIA_TWO_HOP_EXIT_NAMESPACE") == spec.pair,
            "dedicated_exit_namespace_required")
    check_directory(directory, os.geteuid())
    instance = os.environ.get("AMNEZIA_TWO_HOP_EXIT_INSTANCE", str(uuid.uuid4()))
    require(str(uuid.UUID(instance)) == instance and uuid.UUID(instance).int,
            "invalid_exit_runtime_instance")
    identity = private_record(identity_path)
    require(identity.get("pairId") == spec.pair, "exit_runtime_identity_pair_mismatch")
    public = json.loads(run(["/usr/local/bin/amnezia-two-hop-health", "--initialize-identity",
                             str(identity_path), "--pair-id", spec.pair]).stdout)
    require(public.get("publicKey") == spec.pin, "exit_runtime_identity_pin_changed")
    # Never adopt or flush pre-existing interfaces/tables.
    require(spec.proxy or run(["ip", "link", "show", "dev", spec.tunnel], check=False).returncode != 0,
            "exit_runtime_interface_exists")
    for family in ("inet", "ip"):
        require(run(["nft", "list", "table", family, TABLE], check=False).returncode != 0,
                "exit_runtime_policy_exists")
    addresses = json.loads(run(["ip", "-j", "-4", "addr", "show"]).stdout)
    require(all(item.get("local") != spec.health["address"]
                for device in addresses for item in device.get("addr_info", [])),
            "exit_runtime_health_address_exists")
    expected_health = {"version": 1, "pairId": spec.pair, **spec.health,
                       "adminKey": identity["adminKey"], "signingKey": identity["signingKey"]}
    for name, expected in (("server.conf", spec.server_config().encode()),
                           ("health.json", canonical(expected_health))):
        path = directory / name
        if os.path.lexists(path):
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    and info.st_mode & 0o7777 == 0o600
                    and private_bytes(path, maximum=131072) == expected,
                    "exit_runtime_private_file_conflict")
    if os.path.lexists(directory / status_rpc.SOCKET_NAME):
        # A SIGKILLed previous instance leaves a socket that only refuses
        # connections; only a genuine socket file may be replaced here.
        require(stat.S_ISSOCK(os.lstat(directory / status_rpc.SOCKET_NAME).st_mode),
                "exit_runtime_status_socket_conflict")
        (directory / status_rpc.SOCKET_NAME).unlink()
    legacy_status = directory / "status.json"
    if os.path.lexists(legacy_status):
        # Superseded constant-fsync status publication from older bundles.
        old = private_record(legacy_status)
        require(old.get("pairId") == spec.pair and old.get("binding") == spec.binding
                and old.get("materialDigest") == spec.digest, "exit_runtime_status_conflict")
        legacy_status.unlink()
    crash = directory / "crash.json"
    if os.path.lexists(crash):
        # Fatal category from a previous instance (its stderr died with
        # --log-driver none). The host reconciler and diagnostics readers
        # consume it before this restart; a fresh start clears the rest.
        record = private_record(crash)
        require(record.get("version") == 1 and isinstance(record.get("category"), str)
                and re.fullmatch(r"two_hop_exit_runtime_failed(?::[a-z_]+)?", record["category"]),
                "foreign_exit_runtime_crash_record")
        crash.unlink()
    # In-memory status API: no disk writes while running (HDD hosts).
    status_server = status_rpc.StatusServer(directory / status_rpc.SOCKET_NAME,
                                            status_rpc.decode_key(identity["adminKey"]))
    children, policy, health_address = [], False, False
    dns = None
    owned_files = set()
    stop = False
    def halt(*_):
        nonlocal stop
        stop = True
    signal.signal(signal.SIGTERM, halt)
    signal.signal(signal.SIGINT, halt)
    try:
        status_server.start()
        policy = True
        run(["nft", "-f", "-"], spec.policy().encode())
        server_path = directory / "server.conf"
        # Keys stay in a private file; never in command arguments.
        owned_files.add("server.conf")
        publish_bytes(server_path, spec.server_config().encode())
        command = ([spec.binary, "run", "-format", "json", "-config", str(server_path)] if spec.proxy
                   else [spec.binary, "--config", str(server_path)] if spec.openvpn
                   else [spec.binary, "-f", spec.tunnel])
        children.append(spawn_bound(command))
        deadline = time.monotonic() + 15
        while not spec.proxy and run(["ip", "link", "show", "dev", spec.tunnel], check=False).returncode:
            require(not stop and children[0].poll() is None and time.monotonic() < deadline,
                    "exit_listener_interface_timeout")
            time.sleep(0.05)
        if not spec.openvpn and not spec.proxy:
            run([spec.tool, "setconf", spec.tunnel, str(server_path)])
            run(["ip", "addr", "add", spec.data["serverAddress"], "dev", spec.tunnel])
            run(["ip", "link", "set", spec.tunnel, "mtu", str(spec.mtu), "up"])
        health_address = True
        run(["ip", "addr", "add", spec.health["address"] + "/32", "dev", "lo"])
        from dns_runtime import DnsService
        dns = DnsService(spec.pair, directory, spec.health["resolvers"], listen=spec.health["address"])
        health_path = directory / "health.json"
        owned_files.add("health.json")
        publish_record(health_path, expected_health)
        children.append(spawn_bound(["/usr/local/bin/amnezia-two-hop-health", "--config", str(health_path)]))
        while not stop:
            require(all(child.poll() is None for child in children)
                    and (spec.proxy or run(["ip", "link", "show", "dev", spec.tunnel], check=False).returncode == 0),
                    "exit_runtime_child_failed")
            dns.sync()
            # Public process observation only; never a readiness/admission lease.
            # Published to memory and served over the authenticated status API.
            status_server.publish({
                "version": 1, "pairId": spec.pair, "binding": spec.binding,
                "materialDigest": spec.digest, "processesRunning": True,
                "instanceId": instance,
                "observedMonotonicMs": int(time.monotonic() * 1000),
                "dnsEnabled": dns.applied, "dnsRunning": dns.running,
                **({"dnsError": dns.last_error} if dns.last_error else {}),
            })
            time.sleep(0.5)
    finally:
        status_server.stop()
        if dns is not None:
            dns.stop()
        for child in reversed(children):
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
        if children and not spec.proxy:
            run(["ip", "link", "del", spec.tunnel], check=False)
        if health_address:
            run(["ip", "addr", "del", spec.health["address"] + "/32", "dev", "lo"], check=False)
        if policy:
            for family in ("inet", "ip"):
                run(["nft", "delete", "table", family, TABLE], check=False)
        for name in owned_files:
            (directory / name).unlink(missing_ok=True)


def serve(spec, identity_path, directory):
    directory = Path(directory)
    check_directory(directory, os.geteuid())
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _serve(spec, identity_path, directory)
    finally:
        os.close(fd)


def _crash_record(directory, token):
    """One-time fatal-category record.

    The exit container runs with --log-driver none, so its stderr token is
    discarded by the daemon. This bounded single write (allowed even on
    write-free hosts) is the only surviving failure category for host-side
    reconciliation and acceptance diagnostics. Best effort: it must never
    mask the original failure.
    """
    try:
        record = json.dumps({"version": 1, "category": token},
                            sort_keys=True, separators=(",", ":")).encode()
        path = Path(directory) / "crash.json"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_TRUNC, 0o600)
        try:
            os.write(fd, record)
        finally:
            os.close(fd)
    except OSError:
        pass


def main():
    parser = argparse.ArgumentParser()
    for name in ("config", "material", "identity", "state-dir"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    spec = Spec(private_record(args.config), private_record(args.material))
    try:
        serve(spec, args.identity, args.state_dir)
    except ValueError as error:
        category = str(error)
        token = "two_hop_exit_runtime_failed" \
            + (":" + category if re.fullmatch(r"[a-z_]+", category) else "")
        _crash_record(args.state_dir, token)
        raise SystemExit(token)
    except (OSError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError):
        _crash_record(args.state_dir, "two_hop_exit_runtime_failed")
        raise SystemExit("two_hop_exit_runtime_failed")


if __name__ == "__main__":
    main()
