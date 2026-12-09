#!/usr/bin/env python3
"""First-leg listener only. Gateway owns routing, firewall and admission leases."""
import argparse
import fcntl
import hashlib
import ipaddress
import json
import os
import re
from pathlib import Path
import signal
import subprocess
import time
import uuid

from exit_protocol_data import canonical, private_record, publish_bytes, publish_record, validate_wireguard
from exit_runtime import run
from gateway_runtime import ENTRY_INTERFACES, proxy_target_rules, require, spawn_bound
from import_staged import check_directory
import status_rpc


class Spec:
    def __init__(self, config, material):
        require(isinstance(config, dict) and set(config) - {"proxyTargets"} == {
            "version", "pairId", "binding", "materialDigest"
        } and type(config["version"]) is int and config["version"] == 1,
                "invalid_entry_listener_config")
        self.pair = config["pairId"]
        require(isinstance(self.pair, str) and str(uuid.UUID(self.pair)) == self.pair
                and uuid.UUID(self.pair).int, "invalid_entry_listener_pair")
        self.binding, self.digest = config["binding"], config["materialDigest"]
        require(all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
                    for value in (self.binding, self.digest)), "invalid_entry_listener_digest")
        require(isinstance(material, dict) and set(material) == {
            "version", "binding", "spec", "material", "materialDigest"
        } and type(material["version"]) is int and material["version"] == 1
                and material["binding"] == self.binding
                and hashlib.sha256(canonical(material)).hexdigest() == self.digest
                and hashlib.sha256(canonical(material["material"])).hexdigest() == material["materialDigest"],
                "entry_listener_material_binding_changed")
        self.protocol = material["spec"]["protocol"]
        self.protocol_spec = material["spec"]
        self.openvpn = self.protocol == "amnezia-openvpn"
        self.proxy = self.protocol in ("amnezia-ssxray", "amnezia-xray")
        self.proxy_rules = None
        if "proxyTargets" in config:
            require(self.proxy, "proxy_targets_on_nonproxy_listener")
            self.proxy_rules = proxy_target_rules(config["proxyTargets"])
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
            self.tool, self.binary = None, "xray"
        elif self.openvpn:
            from openvpn_material import validate, validate_material
            self.network = validate(material["spec"])
            validate_material(material["spec"], material["material"])
            self.tool, self.binary = None, "openvpn"
        else:
            self.protocol, _, self.network, _ = validate_wireguard(material["spec"])
            if material["spec"].get("headerProtection"):
                from exit_protocol_data import _validate_wireguard_material
                _validate_wireguard_material(material["spec"], material["material"])
            require(self.protocol in ("amnezia-wireguard", "amnezia-awg2"), "unsupported_entry_listener")
            self.tool = "wg" if self.protocol == "amnezia-wireguard" else "awg"
            self.binary = "wireguard-go" if self.tool == "wg" else "amneziawg-go"
        self.tunnel = ENTRY_INTERFACES[self.protocol]
        self.mtu = material["spec"]["mtu"]
        self.data = material["material"]
        fields = {"serverConfig", "nativeProfile", "serverAddress", "mtu"}
        if self.openvpn:
            fields.add("caPrivateKey")
        require(set(self.data) == fields
                and self.data["serverAddress"] == f"{self.network[1]}/{self.network.prefixlen}"
                and self.data["mtu"] == self.mtu and isinstance(self.data["serverConfig"], str)
                and len(self.data["serverConfig"]) <= 32768, "invalid_entry_listener_material")

    def server_config(self, config=None):
        config = self.data["serverConfig"] if config is None else config
        if self.proxy_rules is not None:
            value = json.loads(config)
            value["outbounds"][0]["settings"] = {"finalRules": self.proxy_rules}
            config = canonical(value).decode()
        return config


def serve(spec, directory, users_directory=None):
    require(os.environ.get("AMNEZIA_TWO_HOP_ENTRY_NAMESPACE") == spec.pair,
            "dedicated_entry_namespace_required")
    instance = os.environ.get("AMNEZIA_TWO_HOP_ENTRY_INSTANCE")
    require(isinstance(instance, str) and str(uuid.UUID(instance)) == instance
            and uuid.UUID(instance).int, "invalid_entry_listener_instance")
    directory = Path(directory)
    check_directory(directory, os.geteuid())
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    child, started = None, False
    users, membership = None, None
    if users_directory is not None:
        from entry_users import EntryUsers
        binding = hashlib.sha256(canonical({"spec": spec.protocol_spec, "material": spec.data})).hexdigest()
        users = EntryUsers(users_directory, spec.protocol_spec, spec.data, binding)
        membership = users.desired()
    stop = False
    def halt(*_):
        nonlocal stop
        stop = True
    # Constructed only AFTER the flock is held and the directory is verified
    # empty: a conflicting invocation must never own (or later stop/unlink)
    # a server for a path owned by the live listener.
    status_server = None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(spec.proxy or run(["ip", "link", "show", "dev", spec.tunnel], check=False).returncode != 0,
                "entry_listener_interface_exists")
        # Private tmpfs files must belong solely to this listener instance.
        require(not any(directory.iterdir()), "entry_listener_state_not_empty")
        # In-memory status API: no periodic disk writes (HDD hosts). The key
        # is derived from the shared listener material, never from digests.
        status_server = status_rpc.StatusServer(
            directory / status_rpc.SOCKET_NAME,
            status_rpc.derive_key(canonical({"spec": spec.protocol_spec, "material": spec.data})))
        status_server.start()
        signal.signal(signal.SIGTERM, halt)
        signal.signal(signal.SIGINT, halt)
        config = spec.server_config(None if membership is None else membership["serverConfig"])
        if spec.openvpn:
            require(config.count("\ndev exitovpn\n") == 1, "invalid_entry_openvpn_interface")
            config = config.replace("\ndev exitovpn\n", f"\ndev {spec.tunnel}\n")
        publish_bytes(directory / "server.conf", config.encode())
        started = True
        # OpenVPN --mark marks encrypted outer packets only. Gateway retains
        # exclusive ownership of inner routing and expiring admission leases.
        child = spawn_bound(
            # No socket mark/bindInterface bypass: gateway route_output marks
            # original proxy sockets VPN_MARK; only conntrack replies use WAN.
            [spec.binary, "run", "-format", "json", "-config", str(directory / "server.conf")]
            if spec.proxy else
            [spec.binary, "--config", str(directory / "server.conf"), "--mark", "0xa201"]
            if spec.openvpn else [spec.binary, "-f", spec.tunnel])
        deadline = time.monotonic() + 15
        while not spec.proxy and run(["ip", "link", "show", "dev", spec.tunnel], check=False).returncode:
            require(not stop and child.poll() is None and time.monotonic() < deadline,
                    "entry_listener_interface_timeout")
            time.sleep(0.05)
        if not spec.openvpn and not spec.proxy:
            run([spec.tool, "setconf", spec.tunnel, str(directory / "server.conf")])
            # Outer first-leg responses must use the public underlay, never hop0.
            run([spec.tool, "set", spec.tunnel, "fwmark", "0xa201"])
            run(["ip", "addr", "add", spec.data["serverAddress"], "dev", spec.tunnel])
        if not spec.proxy:
            run(["ip", "link", "set", spec.tunnel, "mtu", str(spec.mtu), "up"])
        while not stop:
            require(child.poll() is None and (spec.proxy or run(
                ["ip", "link", "show", "dev", spec.tunnel], check=False).returncode == 0),
                 "entry_listener_process_failed")
            if users is not None:
                desired = users.desired()
                require(int(desired["revision"]) >= int(membership["revision"]),
                        "entry_user_revision_rolled_back")
                if desired["revision"] == membership["revision"]:
                    require(desired["configDigest"] == membership["configDigest"],
                            "entry_user_revision_content_changed")
                else:
                    config = spec.server_config(desired["serverConfig"])
                    if spec.openvpn:
                        require(config.count("\ndev exitovpn\n") == 1, "invalid_entry_openvpn_interface")
                        config = config.replace("\ndev exitovpn\n", f"\ndev {spec.tunnel}\n")
                    publish_bytes(directory / "server.conf", config.encode())
                    if not spec.proxy and not spec.openvpn:
                        run([spec.tool, "syncconf", spec.tunnel, str(directory / "server.conf")])
                        run([spec.tool, "set", spec.tunnel, "fwmark", "0xa201"])
                    else:
                        child.terminate()
                        try:
                            child.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            child.kill()
                            child.wait(timeout=5)
                        if spec.openvpn:
                            run(["ip", "link", "del", spec.tunnel], check=False)
                        child = spawn_bound(
                            [spec.binary, "run", "-format", "json", "-config", str(directory / "server.conf")]
                            if spec.proxy else
                            [spec.binary, "--config", str(directory / "server.conf"), "--mark", "0xa201"])
                        deadline = time.monotonic() + 15
                        while spec.openvpn and run(
                                ["ip", "link", "show", "dev", spec.tunnel], check=False).returncode:
                            require(not stop and child.poll() is None and time.monotonic() < deadline,
                                    "entry_listener_interface_timeout")
                            time.sleep(0.05)
                        if spec.openvpn:
                            run(["ip", "link", "set", spec.tunnel, "mtu", str(spec.mtu), "up"])
                        require(child.poll() is None, "entry_listener_reload_failed")
                    membership = desired
            status = {
                "version": 1, "pairId": spec.pair, "binding": spec.binding, "materialDigest": spec.digest,
                "instanceId": instance, "processesRunning": True,
                "observedMonotonicMs": int(time.monotonic() * 1000),
            }
            if membership is not None:
                status.update(usersRevision=membership["revision"], usersConfigDigest=membership["configDigest"])
            # Published to memory and served over the authenticated status API.
            status_server.publish(status)
            time.sleep(0.5)
    finally:
        if status_server is not None:
            status_server.stop()
        if child is not None:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
            if not spec.proxy:
                run(["ip", "link", "del", spec.tunnel], check=False)
        if started:
            for name in ("server.conf", "status.json"):
                (directory / name).unlink(missing_ok=True)
        os.close(fd)


def main():
    parser = argparse.ArgumentParser()
    for name in ("config", "material", "state-dir"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--users-dir", type=Path)
    args = parser.parse_args()
    serve(Spec(private_record(args.config), private_record(args.material)), args.state_dir, args.users_dir)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError):
        raise SystemExit("two_hop_entry_listener_failed")
