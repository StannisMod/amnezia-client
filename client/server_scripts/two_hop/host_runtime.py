#!/usr/bin/env python3
"""Host-side lifecycle of *already staged* entry containers.

Not an installer or a public RPC endpoint. A future durable deployment job must
stage pair-owned images, listener data and gateway configuration first, and hold
the host operation lock while using this module. Ordinary containers are never
adopted. Docker restart policies alone cannot reconcile shared network namespaces.
"""
import json
import fcntl
import os
from pathlib import Path
import re
import subprocess
import stat
import time
import uuid

from gateway_runtime import private_json, require, save_private

PAIR_LABEL = "org.amnezia.two-hop.pair"
ROLE_LABEL = "org.amnezia.two-hop.role"
DATA_TARGETS = {
    "amnezia-wireguard": "/opt/amnezia/wireguard",
    "amnezia-awg": "/opt/amnezia/awg", "amnezia-awg2": "/opt/amnezia/awg",
    "amnezia-openvpn": "/opt/amnezia/openvpn",
    "amnezia-xray": "/opt/amnezia/xray", "amnezia-ssxray": "/opt/amnezia/xray",
}


class Docker:
    def call(self, arguments, missing=False):
        result = subprocess.run(["docker", *arguments], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=45, check=False)
        if result.returncode:
            # An inspect failure is not proof of absence. Query the daemon to
            # distinguish a missing object from transport/permission failures.
            if missing:
                listing = self.call(["container", "ls", "-a", "--format", "{{.Names}}"])
                if arguments[-1] not in listing.decode().splitlines():
                    return None
            raise RuntimeError("two_hop_docker_command_failed")
        return result.stdout

    def inspect(self, name):
        raw = self.call(["container", "inspect", name], missing=True)
        if raw is None:
            return None
        values = json.loads(raw)
        require(isinstance(values, list) and len(values) == 1, "invalid_docker_inspection")
        return values[0]

    @staticmethod
    def namespace(container):
        pid = container["State"]["Pid"]
        require(type(pid) is int and pid > 0, "container_namespace_unavailable")
        info = os.stat(f"/proc/{pid}/ns/net")
        return info.st_dev, info.st_ino


class EntryRuntime:
    def __init__(self, pair_id, directory, gateway_image, entry_image, protocol, port,
                 transport="udp", docker=None, clock=time.monotonic):
        require(isinstance(pair_id, str) and str(uuid.UUID(pair_id)) == pair_id
                and uuid.UUID(pair_id).int != 0, "invalid_runtime_pair")
        require(protocol in DATA_TARGETS, "unsupported_entry_protocol")
        for image in (gateway_image, entry_image):
            require(isinstance(image, str) and re.fullmatch(
                r"(?:[a-zA-Z0-9][a-zA-Z0-9._:/-]*@)?sha256:[0-9a-f]{64}", image), "unpinned_runtime_image")
        require(type(port) is int and 1 <= port <= 65535 and transport in ("udp", "tcp"),
                "invalid_entry_endpoint")
        if protocol in ("amnezia-wireguard", "amnezia-awg", "amnezia-awg2"):
            require(transport == "udp", "invalid_entry_transport")
        self.pair_id, self.directory = pair_id, Path(directory)
        require(self.directory.is_absolute() and self.directory == self.directory.resolve(),
                "unsafe_host_runtime_path")
        require(not any(character in str(self.directory) for character in (",", "\n", "\r", "\x00")),
                "unsafe_host_runtime_mount")
        for path in (self.directory, *self.directory.parents):
            info = path.lstat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                    and (info.st_mode & 0o022 == 0 or info.st_mode & stat.S_ISVTX),
                    "unsafe_host_runtime_directory")
        require(self.directory.stat().st_mode & 0o077 == 0, "public_host_runtime_directory")
        self.gateway_image, self.entry_image = gateway_image, entry_image
        self.protocol, self.port, self.transport = protocol, port, transport
        prefix = "amnezia-two-hop-" + pair_id
        self.gateway_name, self.entry_name = prefix + "-gateway", prefix + "-entry"
        self.volume = prefix + "-entry-data"
        self.docker, self.clock = docker or Docker(), clock

    def owned(self, name, role):
        container = self.docker.inspect(name)
        if container is not None:
            labels = container.get("Config", {}).get("Labels", {}) or {}
            require(labels.get(PAIR_LABEL) == self.pair_id and labels.get(ROLE_LABEL) == role,
                    "foreign_runtime_container")
        return container

    def close_control(self):
        save_private(self.directory / "control.json", {
            "version": 1, "pairId": self.pair_id, "admit": False,
        })

    def stop_entry(self):
        entry = self.owned(self.entry_name, "entry")
        if entry is not None and entry["State"]["Running"]:
            self.docker.call(["container", "stop", "--time", "10", self.entry_name])
            entry = self.owned(self.entry_name, "entry")
            require(entry is None or not entry["State"]["Running"], "entry_stop_not_acknowledged")
        return entry

    def remove_entry(self):
        if self.stop_entry() is not None:
            # No -v: data belongs to the pair, not this namespace instance.
            self.docker.call(["container", "rm", self.entry_name])
            require(self.owned(self.entry_name, "entry") is None, "entry_removal_not_acknowledged")

    def labels(self, role):
        return ["--label", PAIR_LABEL + "=" + self.pair_id,
                "--label", ROLE_LABEL + "=" + role]

    def status(self):
        try:
            value = private_json(self.directory / "status.json", maximum=4096)
            observed = value.get("observedMonotonicMs")
            fresh = type(observed) is int and 0 <= self.clock() * 1000 - observed < 5000
            return value if fresh and value.get("pairId") == self.pair_id \
                and type(value.get("version")) is int and value.get("version") == 1 \
                and isinstance(value.get("instanceId"), str) and value["instanceId"] else None
        except (OSError, ValueError, TypeError):
            return None

    def create_gateway(self):
        ports = ("tcp", "udp") if self.protocol in ("amnezia-xray", "amnezia-ssxray") else (self.transport,)
        arguments = ["container", "create", "--name", self.gateway_name, "--restart", "no",
                     *self.labels("gateway"), "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun",
                     "--sysctl", "net.ipv4.ip_forward=1",
                     "--sysctl", "net.ipv4.conf.all.rp_filter=0",
                     "--env", "AMNEZIA_TWO_HOP_NAMESPACE=" + self.pair_id,
                     "--mount", f"type=bind,source={self.directory},target=/run/amnezia-two-hop",
                     "--entrypoint", "python3"]
        for transport in ports:
            arguments += ["--publish", f"{self.port}:{self.port}/{transport}"]
        arguments += [self.gateway_image, "/opt/amnezia/two_hop/gateway_runtime.py",
                      "--config", "/run/amnezia-two-hop/gateway.json",
                      "--state-dir", "/run/amnezia-two-hop"]
        self.docker.call(arguments)

    def reconcile_closed(self):
        """Return True only with a healthy *closed* gateway and staged listener.

        Caller must first validate/stage the private directory and images. This
        method never activates public admission and never issues a user profile.
        """
        fd = os.open(self.directory / "host-runtime.lock",
                     os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and info.st_mode & 0o077 == 0, "unsafe_host_runtime_lock")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return self._reconcile_closed()
        finally:
            os.close(fd)

    def _reconcile_closed(self):
        self.close_control()
        gateway = self.owned(self.gateway_name, "gateway")
        entry = self.owned(self.entry_name, "entry")
        if gateway is not None:
            require(gateway["Config"]["Image"] == self.gateway_image, "gateway_image_conflict")
        if entry is not None:
            require(entry["Config"]["Image"] == self.entry_image, "entry_image_conflict")
        if gateway is None or not gateway["State"]["Running"]:
            # A listener pins the OLD namespace even when Docker starts the
            # SAME gateway container ID again. Stop/remove it before restart.
            self.remove_entry()
            if gateway is None:
                self.create_gateway()
            (self.directory / "status.json").unlink(missing_ok=True)
            self.docker.call(["container", "start", self.gateway_name])
            return False
        if entry is not None:
            mode = entry.get("HostConfig", {}).get("NetworkMode")
            same = mode in ("container:" + gateway["Id"], "container:" + self.gateway_name)
            if entry["State"]["Running"] and same:
                try:
                    same = self.docker.namespace(entry) == self.docker.namespace(gateway)
                except (OSError, ValueError, RuntimeError):
                    same = False
            if not same or not entry["State"]["Running"]:
                self.remove_entry()
                entry = None
        status = self.status()
        if status is None or status.get("hopHealthy") is not True or status.get("admitted") is not False:
            self.stop_entry()
            return False
        if entry is None:
            volumes = json.loads(self.docker.call(["volume", "inspect", self.volume]))
            require(isinstance(volumes, list) and len(volumes) == 1
                    and (volumes[0].get("Labels") or {}).get(PAIR_LABEL) == self.pair_id
                    and (volumes[0].get("Labels") or {}).get(ROLE_LABEL) == "entry-data",
                    "foreign_or_unstaged_entry_volume")
            self.docker.call([
                "container", "create", "--name", self.entry_name, "--restart", "no",
                *self.labels("entry"), "--network", "container:" + gateway["Id"],
                "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun",
                "--mount", f"type=volume,source={self.volume},target={DATA_TARGETS[self.protocol]}",
                self.entry_image,
            ])
            self.docker.call(["container", "start", self.entry_name])
            return False
        return True
