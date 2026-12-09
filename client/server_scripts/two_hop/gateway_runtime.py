#!/usr/bin/env python3
"""Private entry-namespace supervisor; not a host deployment installer.

Install fail-closed rules before launching the second-hop client. Entry listener
containers must share this namespace but have separate PID namespaces. The host
orchestrator still owns deployment, namespace recreation and listener startup.
"""
import argparse
import base64
import ctypes
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import threading
import time
import uuid

from client_config import PROTOCOLS, address, render
from health import Admission
from network_policy import interface, plan
import status_rpc

ENTRY_INTERFACES = {
    "amnezia-awg": "awg0", "amnezia-awg2": "awg0", "amnezia-wireguard": "wg0",
    "amnezia-openvpn": "tun0", "amnezia-xray": None, "amnezia-ssxray": None,
}


def private_v4(ip):
    import ipaddress
    return ip.version == 4 and any(ip in ipaddress.ip_network(prefix)
        for prefix in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def require(condition, category):
    if not condition:
        raise ValueError(category)


def object_pairs(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, "duplicate_config_field")
        result[name] = value
    return result


def private_bytes(path, maximum=2 * 1024 * 1024):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_mode & 0o077 == 0 and info.st_size <= maximum, "unsafe_private_config")
        raw = source.read(maximum + 1)
        require(len(raw) <= maximum, "private_config_too_large")
        return raw


def private_json(path, maximum=2 * 1024 * 1024):
    result = json.loads(private_bytes(path, maximum), object_pairs_hook=object_pairs)
    require(isinstance(result, dict), "invalid_private_config")
    return result


def save_private(path, value):
    temporary = path.with_suffix(".pending")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as out:
        os.fchmod(out.fileno(), 0o600)
        json.dump(value, out, separators=(",", ":"), sort_keys=True)
        out.flush()
        os.fsync(out.fileno())
    os.replace(temporary, path)
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def proxy_target_rules(targets):
    """Exact deployment-bound exceptions to Xray's default private-target deny."""
    import ipaddress
    require(isinstance(targets, dict) and set(targets) == {
        "address", "adminPort", "clientPort", "resolvers"
    }, "invalid_proxy_targets")
    health = ipaddress.ip_address(targets["address"])
    require(private_v4(health) and str(health) == targets["address"], "invalid_proxy_health_address")
    for name in ("adminPort", "clientPort"):
        require(type(targets[name]) is int and 1 <= targets[name] <= 65535, "invalid_proxy_health_port")
    require(targets["adminPort"] != targets["clientPort"], "duplicate_proxy_health_ports")
    resolvers = targets["resolvers"]
    require(isinstance(resolvers, list) and 1 <= len(resolvers) <= 4, "invalid_proxy_resolvers")
    for value in resolvers:
        ip = ipaddress.ip_address(value)
        require(ip.version == 4 and str(ip) == value and not ip.is_unspecified
                and not ip.is_multicast and not ip.is_loopback, "invalid_proxy_resolver")
    return [
        {"action": "allow", "network": "tcp,udp", "ip": [str(health) + "/32"],
         "port": f'{targets["adminPort"]},{targets["clientPort"]}'},
        {"action": "allow", "network": "tcp,udp",
         "ip": [value + "/32" for value in resolvers], "port": "53"},
    ]


class Spec:
    def __init__(self, config):
        require(set(config) - {"proxyTargets"} == {"version", "pairId", "entryProtocol", "exitProtocol",
                                "wan", "nativeProfile", "endpoint", "mtu",
                                "bridgeAddress", "health"}, "invalid_gateway_fields")
        require(type(config["version"]) is int and config["version"] == 1, "invalid_gateway_version")
        self.pair_id = config["pairId"]
        require(isinstance(self.pair_id, str) and str(uuid.UUID(self.pair_id)) == self.pair_id
                and uuid.UUID(self.pair_id).int != 0, "invalid_gateway_identity")
        require(config["entryProtocol"] in ENTRY_INTERFACES and config["exitProtocol"] in PROTOCOLS,
                "unsupported_gateway_protocol")
        self.wan = interface(config["wan"])
        self.entry = ENTRY_INTERFACES[config["entryProtocol"]]
        self.entry_protocol = config["entryProtocol"]
        self.protocol = config["exitProtocol"]
        require(isinstance(config["endpoint"], str), "invalid_gateway_endpoint")
        self.client = render(self.protocol, config["nativeProfile"], address(config["endpoint"]), config["mtu"])
        # Validate interface separation even before the first nft command.
        plan(self.wan, "hop0", self.entry)
        import ipaddress
        bridge = ipaddress.ip_interface(config["bridgeAddress"])
        require(private_v4(bridge.ip) and 24 <= bridge.network.prefixlen <= 30,
                "invalid_bridge_address")
        self.bridge_address = str(bridge)
        health = config["health"]
        require(isinstance(health, dict) and set(health) == {"address", "port", "key"},
                "invalid_gateway_health")
        health_address = ipaddress.ip_address(health["address"])
        require(private_v4(health_address),
                "invalid_gateway_health_address")
        require(type(health["port"]) is int and 1 <= health["port"] <= 65535, "invalid_gateway_health_port")
        self.health_address, self.health_port = str(health_address), health["port"]
        if "proxyTargets" in config:
            proxy_target_rules(config["proxyTargets"])
            require(config["entryProtocol"] in ("amnezia-ssxray", "amnezia-xray")
                    and config["proxyTargets"]["address"] == self.health_address
                    and config["proxyTargets"]["adminPort"] == self.health_port,
                    "proxy_targets_health_mismatch")
        require(isinstance(health["key"], str), "invalid_gateway_health_key")
        self.health_key = base64.b64decode(health["key"], validate=True)
        require(len(self.health_key) == 32 and base64.b64encode(self.health_key).decode() == health["key"],
                "invalid_gateway_health_key")
        self.mtu = config["mtu"]


def spawn_bound(arguments):
    """Foreground native children die even if their single-threaded owner is killed."""
    parent = os.getpid()
    def bind_parent_lifetime():
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
            os._exit(127)
    return subprocess.Popen(arguments, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True,
                            preexec_fn=bind_parent_lifetime)


class Processes:
    def __init__(self, spec, directory):
        self.spec, self.directory = spec, directory
        self.children = []
        self.started = False
        self.start_deadline = 0
        self.interface_seen = False
        self.profile = directory / spec.client["fileName"]

    @staticmethod
    def command(args, check=True):
        try:
            result = subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    timeout=30, check=False)
        except OSError:
            if not check:
                return 127
            raise RuntimeError("hop_client_command_unavailable") from None
        if check and result.returncode:
            raise RuntimeError("hop_client_command_failed")
        return result.returncode

    def interface_exists(self):
        return self.command(["ip", "link", "show", "dev", "hop0"], check=False) == 0

    def spawn(self, arguments):
        self.children.append(spawn_bound(arguments))

    def start(self):
        require(not self.started, "hop_client_already_started")
        fd = os.open(self.profile, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as out:
            os.fchmod(out.fileno(), 0o600)
            out.write(self.spec.client["content"])
            out.flush()
            os.fsync(out.fileno())
        # Mark ownership *before* a command can have an unknown/partial result.
        self.started = True
        self.interface_seen = False
        self.start_deadline = time.monotonic() + 60
        try:
            if self.spec.client["tool"] in ("wg-quick", "awg-quick"):
                self.command([self.spec.client["tool"], "up", str(self.profile)])
            elif self.spec.client["tool"] == "openvpn":
                self.spawn(["openvpn", "--config", str(self.profile)])
            else:
                self.spawn(["xray", "-config", str(self.profile)])
                self.spawn(["/usr/local/bin/amnezia-two-hop-bridge",
                            "-address", self.spec.bridge_address, "-mtu", str(self.spec.mtu),
                            "-socks-port", str(self.spec.client["socksPort"])])
        except (OSError, RuntimeError, subprocess.SubprocessError):
            self.stop()
            raise

    def viable(self):
        exists = self.interface_exists()
        self.interface_seen = self.interface_seen or exists
        return self.started and all(child.poll() is None for child in self.children) \
            and (exists or (not self.interface_seen and time.monotonic() < self.start_deadline))

    def stop(self):
        for child in self.children:
            if child.poll() is None:
                try:
                    os.killpg(child.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
        for child in self.children:
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait(timeout=5)
        self.children.clear()
        # Main validated the persistent namespace ownership marker before
        # constructing us. Reconcile a link left by a killed prior supervisor.
        if self.started or self.interface_exists():
            if self.spec.client["tool"] in ("wg-quick", "awg-quick"):
                self.command([self.spec.client["tool"], "down", str(self.profile)], check=False)
            # The namespace and hop0 are exclusively owned by this operation.
            # A leftover link has no right to retain a preferred tunnel route.
            if self.interface_exists():
                self.command(["ip", "link", "del", "hop0"])
        self.started = False


class Gateway:
    def __init__(self, spec, directory, processes=None, admission=None, health_check=None):
        self.spec, self.directory = spec, directory
        self.processes = processes or Processes(spec, directory)
        self.admission = admission or Admission(spec.wan, "hop0", spec.entry)
        self.hop_diagnostic = "unknown"
        self.health_check = health_check or self.check_health
        self.stop_event = threading.Event()
        self.instance_id = os.environ.get("AMNEZIA_TWO_HOP_GATEWAY_INSTANCE", str(uuid.uuid4()))
        require(str(uuid.UUID(self.instance_id)) == self.instance_id and uuid.UUID(self.instance_id).int,
                "invalid_gateway_instance")
        self.adapter_generation = 0
        # In-memory status API: no periodic disk writes (HDD hosts).
        self.status_server = status_rpc.StatusServer(directory / status_rpc.SOCKET_NAME,
                                                     spec.health_key)
        # Proxy first legs give clients no pair address, so there is nothing
        # local to reach; those clients resolve through the exit resolver.
        from dns_runtime import PROXY_PROTOCOLS
        if spec.entry_protocol not in PROXY_PROTOCOLS:
            from dns_runtime import DnsService, ENTRY_SERVER_ADDRESS
            self.dns = DnsService(spec.pair_id, directory, spec.health_address,
                                  listen=ENTRY_SERVER_ADDRESS)
        else:
            self.dns = None

    def check_health(self):
        from health import probe_result
        self.hop_diagnostic = probe_result(
            self.spec.pair_id, self.spec.health_key, self.spec.health_address, self.spec.health_port)
        return self.hop_diagnostic == "ready"

    def status(self, healthy, admitted):
        # In-memory diagnostic evidence, not a permanent readiness receipt. The
        # host owner must also check this instance's liveness/freshness; a
        # SIGKILLed supervisor cannot refresh the record, so the status API
        # stops answering while the independent kernel lease still ends.
        self.status_server.publish({
            "version": 1, "pairId": self.spec.pair_id, "instanceId": self.instance_id,
            "observedMonotonicMs": int(time.monotonic() * 1000),
            "adapterGeneration": self.adapter_generation,
            "hopHealthy": healthy, "admitted": admitted,
            "hopDiagnostic": "ready" if healthy else (
                self.hop_diagnostic if self.hop_diagnostic != "ready" else "unknown"),
            **({"dnsEnabled": self.dns.applied, "dnsRunning": self.dns.running,
                **({"dnsError": self.dns.last_error} if self.dns.last_error else {})}
               if self.dns is not None else {}),
        })

    def admitted_by_operator(self):
        try:
            control = private_json(self.directory / "control.json", maximum=1024)
            return set(control) == {"version", "pairId", "admit"} \
                and type(control["version"]) is int and control["version"] == 1 \
                and control["pairId"] == self.spec.pair_id and control["admit"] is True
        except (OSError, ValueError, TypeError):
            return False

    def step(self):
        if self.dns is not None:
            # Non-fatal by design: DNS state must never gate the tunnel.
            self.dns.sync()
        if not self.processes.viable():
            self.hop_diagnostic = "adapter-unavailable"
            self.admission.close()
            self.status(False, False)
            self.processes.stop()
            self.processes.start()
            self.adapter_generation += 1
            # Install a preferred route only after a new interface exists.
            self.admission.close()
        healthy = self.health_check() is True
        admitted = self.admission.refresh(lambda: healthy and self.admitted_by_operator())
        self.status(healthy, admitted)
        return admitted

    def run(self):
        try:
            # A leftover non-socket file at the socket path fails here with a
            # fixed category instead of an unclassified container crash-loop.
            self.status_server.start()
        except (OSError, ValueError) as error:
            raise SystemExit("two_hop_gateway_runtime_failed:"
                             + str(error) if re.fullmatch(r"[a-z0-9_]+", str(error)) else
                             "two_hop_gateway_runtime_failed")
        try:
            while not self.stop_event.is_set():
                try:
                    self.step()
                except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                    # Do not log profiles, tool output or exceptions containing
                    # native configuration. The host owner reconciles/retries.
                    self.admission.close()
                    self.hop_diagnostic = "unknown"
                    self.status(False, False)
                self.stop_event.wait(2)
        finally:
            # Guard before teardown. If nft itself is unavailable, its previous
            # lease still expires and removing hop0 retains the blackhole.
            try:
                self.admission.close()
                self.status(False, False)
            finally:
                self.status_server.stop()
                if self.dns is not None:
                    self.dns.stop()
                self.processes.stop()


def prepare_directory(path, spec):
    require(path.is_absolute() and path == path.resolve(), "unsafe_gateway_path")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0,
            "unsafe_gateway_directory")
    for parent in path.parents:
        ancestor = parent.lstat()
        require(stat.S_ISDIR(ancestor.st_mode) and ancestor.st_uid == os.geteuid()
                and (ancestor.st_mode & 0o022 == 0 or ancestor.st_mode & stat.S_ISVTX != 0),
                "unsafe_gateway_parent")
    marker = path / "owner.json"
    identity = {"version": 1, "pairId": spec.pair_id, "interface": "hop0"}
    if marker.exists():
        require(private_json(marker) == identity, "gateway_owner_conflict")
    else:
        # Do not adopt/delete an existing interface without an ownership marker.
        require(Processes.command(["ip", "link", "show", "dev", "hop0"], check=False) != 0,
                "gateway_interface_conflict")
        save_private(marker, identity)


def take_lock(directory):
    fd = os.open(directory / "runtime.lock", os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except OSError:
        os.close(fd)
        raise RuntimeError("gateway_already_running") from None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("--state-dir", required=True)
    args = parser.parse_args()
    require(os.geteuid() == 0, "gateway_requires_root")
    spec = Spec(private_json(args.config))
    require(os.environ.get("AMNEZIA_TWO_HOP_NAMESPACE") == spec.pair_id, "dedicated_namespace_required")
    directory = Path(args.state_dir)
    prepare_directory(directory, spec)
    lock = take_lock(directory)
    try:
        gateway = Gateway(spec, directory)
        for signum in (signal.SIGINT, signal.SIGTERM):
            signal.signal(signum, lambda *_: gateway.stop_event.set())
        gateway.run()
    finally:
        os.close(lock)


if __name__ == "__main__":
    main()
