#!/usr/bin/env python3
"""First-leg listener only. Gateway owns routing, firewall and admission leases."""
import argparse
import fcntl
import hashlib
import ipaddress
import os
import re
from pathlib import Path
import signal
import subprocess
import time
import uuid

from exit_protocol_data import canonical, private_record, publish_bytes, publish_record, validate_wireguard
from exit_runtime import run
from gateway_runtime import ENTRY_INTERFACES, require, spawn_bound
from import_staged import check_directory


class Spec:
    def __init__(self, config, material):
        require(isinstance(config, dict) and set(config) == {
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
        self.openvpn = self.protocol == "amnezia-openvpn"
        self.proxy = self.protocol == "amnezia-ssxray"
        if self.proxy:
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


def serve(spec, directory):
    require(os.environ.get("AMNEZIA_TWO_HOP_ENTRY_NAMESPACE") == spec.pair,
            "dedicated_entry_namespace_required")
    instance = os.environ.get("AMNEZIA_TWO_HOP_ENTRY_INSTANCE")
    require(isinstance(instance, str) and str(uuid.UUID(instance)) == instance
            and uuid.UUID(instance).int, "invalid_entry_listener_instance")
    directory = Path(directory)
    check_directory(directory, os.geteuid())
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    child, started = None, False
    stop = False
    def halt(*_):
        nonlocal stop
        stop = True
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(spec.proxy or run(["ip", "link", "show", "dev", spec.tunnel], check=False).returncode != 0,
                "entry_listener_interface_exists")
        # Private tmpfs files must belong solely to this listener instance.
        require(not any(directory.iterdir()), "entry_listener_state_not_empty")
        signal.signal(signal.SIGTERM, halt)
        signal.signal(signal.SIGINT, halt)
        config = spec.data["serverConfig"]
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
            publish_record(directory / "status.json", {
                "version": 1, "pairId": spec.pair, "binding": spec.binding, "materialDigest": spec.digest,
                "instanceId": instance, "processesRunning": True,
                "observedMonotonicMs": int(time.monotonic() * 1000),
            })
            time.sleep(0.5)
    finally:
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
    args = parser.parse_args()
    serve(Spec(private_record(args.config), private_record(args.material)), args.state_dir)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError):
        raise SystemExit("two_hop_entry_listener_failed")
