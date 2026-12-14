#!/usr/bin/env python3
"""Host-side lifecycle of *already staged* entry containers.

Not an installer or a public RPC endpoint. A future durable deployment job must
stage pair-owned images, listener data and gateway configuration first, and hold
the host operation lock while using this module. Ordinary containers are never
adopted. Docker restart policies alone cannot reconcile shared network namespaces.
"""
import json
import fcntl
import hashlib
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


def transport_ports(transport):
    require(transport in ("tcp", "udp", "tcp+udp"), "invalid_runtime_transport")
    return ("tcp", "udp") if transport == "tcp+udp" else (transport,)


def container_cpu_quota():
    # Docker rejects --cpus above the host's core count; small VPS plans ship
    # a single vCPU, so the fixed 2-CPU limit made the gateway unstartable.
    return min(2, os.cpu_count() or 1)


def container_nano_cpus():
    return container_cpu_quota() * 1000000000


def port_bindings(port, transport):
    return {f"{port}/{item}": [{"HostIp": "", "HostPort": str(port)}]
            for item in transport_ports(transport)}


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

    def namespace(self, container):
        # A capability-empty host supervisor cannot ptrace/read the namespace
        # of a container process with NET_ADMIN. Ask the exact inspected
        # container to stat its OWN namespace instead; no host capabilities,
        # configuration/secrets or namespace adoption are involved.
        identity = container.get("Id")
        require(isinstance(identity, str) and re.fullmatch(r"[0-9a-f]{64}", identity)
                and container.get("State", {}).get("Running") is True,
                "container_namespace_unavailable")
        raw = self.call(["exec", "--user", "0:0", identity, "python3", "-I", "-c",
                         "import json,os;s=os.stat('/proc/self/ns/net');print(json.dumps([s.st_dev,s.st_ino]))"])
        require(len(raw) <= 256, "invalid_container_namespace_observation")
        value = json.loads(raw)
        require(isinstance(value, list) and len(value) == 2
                and all(type(item) is int for item in value) and value[0] >= 0 and value[1] > 0,
                "invalid_container_namespace_observation")
        return tuple(value)


class EntryRuntime:
    def __init__(self, pair_id, directory, gateway_image, entry_image, protocol, port,
                 transport="udp", docker=None, clock=time.monotonic):
        require(isinstance(pair_id, str) and str(uuid.UUID(pair_id)) == pair_id
                and uuid.UUID(pair_id).int != 0, "invalid_runtime_pair")
        require(protocol in DATA_TARGETS, "unsupported_entry_protocol")
        for image in (gateway_image, entry_image):
            require(isinstance(image, str) and re.fullmatch(
                r"(?:[a-zA-Z0-9][a-zA-Z0-9._:/-]*@)?sha256:[0-9a-f]{64}", image), "unpinned_runtime_image")
        require(type(port) is int and 1 <= port <= 65535 and transport in ("udp", "tcp", "tcp+udp"),
                "invalid_entry_endpoint")
        require((transport == "tcp+udp") == (protocol == "amnezia-ssxray"),
                "invalid_entry_proxy_transport")
        if protocol in ("amnezia-wireguard", "amnezia-awg", "amnezia-awg2"):
            require(transport == "udp", "invalid_entry_transport")
        self.pair_id, self.directory = pair_id, Path(directory)
        self.gateway_state = self.directory
        self.gateway_config_path = self.directory / "gateway.json"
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
        save_private(self.gateway_state / "control.json", {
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

    def _query_gateway(self):
        """Ask the gateway's in-memory status API; None on any doubt."""
        from status_rpc import SOCKET_NAME, decode_key, query
        try:
            config = private_json(self.gateway_config_path)
            key = decode_key(config["health"]["key"])
            return query(self.gateway_state / SOCKET_NAME, key)
        except (OSError, ValueError, TypeError, KeyError):
            return None

    def status(self):
        try:
            value = self._query_gateway()
            if value is None:
                return None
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
                     "--log-driver", "journald",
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
        return self.reconcile(False)

    def reconcile(self, desired_admit):
        """Caller must durably authorize desired admission before this call."""
        require(type(desired_admit) is bool, "invalid_desired_admission")
        fd = os.open(self.directory / "host-runtime.lock",
                     os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and info.st_mode & 0o077 == 0, "unsafe_host_runtime_lock")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return self._reconcile_closed(desired_admit)
        finally:
            os.close(fd)

    def _reconcile_closed(self, desired_admit=False):
        if not desired_admit:
            self.close_control()
        gateway = self.owned(self.gateway_name, "gateway")
        entry = self.owned(self.entry_name, "entry")
        if gateway is not None:
            require(gateway["Config"]["Image"] == self.gateway_image, "gateway_image_conflict")
        if entry is not None:
            require(entry["Config"]["Image"] == self.entry_image, "entry_image_conflict")
        if gateway is None or not gateway["State"]["Running"]:
            self.close_control()
            # A listener pins the OLD namespace even when Docker starts the
            # SAME gateway container ID again. Stop/remove it before restart.
            self.remove_entry()
            if gateway is None:
                self.create_gateway()
            (self.gateway_state / "status.json").unlink(missing_ok=True)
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
                self.close_control()
                self.remove_entry()
                entry = None
        status = self.status()
        if status is None or status.get("hopHealthy") is not True \
                or type(status.get("admitted")) is not bool \
                or (not desired_admit and status["admitted"] is not False):
            self.close_control()
            self.stop_entry()
            return False
        if entry is None:
            self.close_control()
            self.create_entry(gateway)
            self.docker.call(["container", "start", self.entry_name])
            return False
        if not self.listener_running(entry):
            self.close_control()
            return False
        if desired_admit:
            save_private(self.gateway_state / "control.json", {"version": 1, "pairId": self.pair_id, "admit": True})
            return status["admitted"] is True
        return True

    def listener_running(self, entry):
        return True

    def create_entry(self, gateway):
        volumes = json.loads(self.docker.call(["volume", "inspect", self.volume]))
        require(isinstance(volumes, list) and len(volumes) == 1
                and (volumes[0].get("Labels") or {}).get(PAIR_LABEL) == self.pair_id
                and (volumes[0].get("Labels") or {}).get(ROLE_LABEL) == "entry-data",
                "foreign_or_unstaged_entry_volume")
        self.docker.call([
            "container", "create", "--name", self.entry_name, "--restart", "no",
            "--log-driver", "journald",
            *self.labels("entry"), "--network", "container:" + gateway["Id"],
            "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun",
            "--mount", f"type=volume,source={self.volume},target={DATA_TARGETS[self.protocol]}",
            self.entry_image,
        ])


class MaterialEntryRuntime(EntryRuntime):
    """Closed preparation using bound entry material, never a device export."""
    CONFIG_LABEL = "org.amnezia.two-hop.entry-config"
    INSTANCE_LABEL = "org.amnezia.two-hop.entry-instance"
    GATEWAY_CONFIG_LABEL = "org.amnezia.two-hop.gateway-config"
    GATEWAY_INSTANCE_LABEL = "org.amnezia.two-hop.gateway-instance"

    def __init__(self, request, directory, docker=None, clock=time.monotonic):
        from entry_material_job import EntryMaterialJob, validate
        from exit_protocol_data import canonical, private_record, validate_wireguard
        from gateway_runtime import ENTRY_INTERFACES, Spec, private_bytes
        from import_staged import check_directory
        settings = request["runtime"]
        super().__init__(request["pairId"], directory, settings["gatewayImage"], settings["entryImage"],
                         settings["entryProtocol"], settings["entryPort"], settings["entryTransport"], docker, clock)
        require(self.gateway_image == self.entry_image, "entry_gateway_image_source_mismatch")
        self.gateway_config_path = self.directory / "gateway.json"
        require(hashlib.sha256(private_bytes(self.gateway_config_path)).hexdigest() == request["gatewayDigest"],
                "entry_gateway_config_changed")
        journal = private_record(self.directory / "entry-material-job.json")
        binding, _ = validate(journal["request"])
        material_request = journal["request"]
        require(journal.get("complete") is True and all(material_request[name] == request[name]
                for name in ("pairId", "operationId", "revision", "workerBundle", "topologyDigest"))
                and material_request["imageId"] == self.entry_image, "entry_runtime_material_job_mismatch")
        EntryMaterialJob(self.directory, self.docker).recheck(material_request, None)
        material_directory = self.directory / "entry-material"
        check_directory(material_directory, os.geteuid())
        material = private_record(material_directory / "material.json")
        public_spec = material_request["protocolSpec"]
        if public_spec["protocol"] in ("amnezia-ssxray", "amnezia-xray"):
            import ipaddress
            if public_spec["protocol"] == "amnezia-xray":
                from xray_material import validate as validate_xray
                validate_xray(public_spec)
            else:
                from exit_protocol_data import validate_shadowsocks
                validate_shadowsocks(public_spec)
            network = ipaddress.ip_network(public_spec["network"])
            protocol, transport = public_spec["protocol"], public_spec["transport"]
        elif public_spec["protocol"] == "amnezia-openvpn":
            from openvpn_material import validate as validate_openvpn
            network = validate_openvpn(public_spec)
            protocol, transport = public_spec["protocol"], public_spec["transport"]
        else:
            protocol, _, network, _ = validate_wireguard(public_spec)
            transport = "udp"
        require(material.get("binding") == binding and material.get("spec") == material_request["protocolSpec"]
                and hashlib.sha256(canonical(material)).hexdigest() == journal["materialDigest"]
                and protocol == self.protocol and public_spec["port"] == self.port
                and transport == self.transport,
                "entry_runtime_material_changed")
        gateway = Spec(private_json(self.directory / "gateway.json"))
        # Health and inter-server endpoint must not overlap the device network.
        import ipaddress
        require(gateway.pair_id == self.pair_id and gateway.entry == ENTRY_INTERFACES[self.protocol]
                and ipaddress.ip_address(gateway.health_address) not in network
                and ipaddress.ip_address(private_json(self.directory / "gateway.json")["endpoint"]) not in network,
                "entry_runtime_network_conflict")
        self._configure_public(request, binding, journal["materialDigest"])
        if os.path.lexists(self.gateway_state):
            check_directory(self.gateway_state, os.geteuid())
        if os.path.lexists(self.listener_path):
            require(private_record(self.listener_path) == self.listener_config, "entry_listener_config_changed")
        if os.path.lexists(self.listener_work):
            check_directory(self.listener_work, os.geteuid())
        self.listener_material = material

    def _configure_public(self, request, binding, material_digest, removal_only=False):
        from exit_protocol_data import canonical
        self.removal_only = removal_only
        self.gateway_config_path = self.directory / "gateway.json"
        self.gateway_digest = request["gatewayDigest"]
        self.gateway_state = self.directory / "gateway-runtime-state"
        self.gateway_command = ["/opt/amnezia/two_hop/gateway_runtime.py", "--config", "/etc/amnezia-gateway.json",
                                "--state-dir", "/run/amnezia-two-hop"]
        self.gateway_mounts = {
            "/etc/amnezia-gateway.json": (str(self.gateway_config_path), False),
            "/run/amnezia-two-hop": (str(self.gateway_state), True),
        }
        self.listener_config = {"version": 1, "pairId": self.pair_id, "binding": binding,
                                "materialDigest": material_digest}
        gateway_config = {} if removal_only else private_json(self.gateway_config_path)
        if "proxyTargets" in gateway_config:
            self.listener_config["proxyTargets"] = gateway_config["proxyTargets"]
        # Removal must not require the private gateway/client material. The
        # published listener record contains only public bindings/targets; its
        # digest must still match the actual immutable container owner label.
        listener_path = self.directory / "entry-listener.json"
        if removal_only and os.path.lexists(listener_path):
            from exit_protocol_data import private_record
            from gateway_runtime import proxy_target_rules
            saved = private_record(listener_path)
            require(isinstance(saved, dict)
                    and set(saved) - {"proxyTargets"} == set(self.listener_config)
                    and all(saved[name] == value for name, value in self.listener_config.items()),
                    "entry_removal_listener_binding_changed")
            if "proxyTargets" in saved:
                require(self.protocol in ("amnezia-ssxray", "amnezia-xray"),
                        "entry_removal_nonproxy_targets")
                proxy_target_rules(saved["proxyTargets"])
            self.listener_config = saved
        self.listener_digest = hashlib.sha256(canonical(self.listener_config)).hexdigest()
        self.listener_path = self.directory / "entry-listener.json"
        self.listener_work = self.directory / "entry-listener-state"
        self.listener_command = ["/opt/amnezia/two_hop/entry_runtime.py", "--config", "/etc/amnezia-entry.json",
                                 "--material", "/material/material.json", "--state-dir", "/runtime"]
        self.listener_mounts = {
            "/etc/amnezia-entry.json": (str(self.listener_path), False),
            "/material": (str(self.directory / "entry-material"), False),
            "/runtime": (str(self.listener_work), True),
        }
        self.users_supported = self.protocol in ("amnezia-wireguard", "amnezia-awg2",
                                                "amnezia-openvpn", "amnezia-xray", "amnezia-ssxray")
        self.users_directory = self.directory / "entry-users"
        if self.users_supported:
            self.listener_command += ["--users-dir", "/users"]
            self.listener_mounts["/users"] = (str(self.users_directory), False)

    def users_owner(self):
        require(not self.removal_only and self.users_supported, "entry_users_owner_unavailable")
        from entry_users import EntryUsers
        from exit_protocol_data import canonical
        base = self.listener_material
        binding = hashlib.sha256(canonical({"spec": base["spec"], "material": base["material"]})).hexdigest()
        return EntryUsers(self.users_directory, base["spec"], base["material"], binding, self.run_user_crypto)

    def run_user_crypto(self, arguments, data=None):
        """Use the pinned adapter's tools, not undeclared host WG/AWG packages."""
        require(isinstance(arguments, list) and arguments and arguments[0] in ("wg", "awg", "openssl"),
                "invalid_entry_user_crypto_tool")
        mounts = set()
        file_options = {"-keyout", "-out", "-in", "-CA", "-CAkey", "-extfile", "-config"}
        for index, value in enumerate(arguments[1:], 1):
            if arguments[index - 1] in file_options:
                require(isinstance(value, str) and value.startswith("/"), "invalid_entry_user_crypto_path")
                path = Path(value)
                scratch = path.parent
                require(scratch.parent == self.users_directory
                        and re.fullmatch(r"\.entry-(?:user|crl)-[a-z0-9_]{8}", scratch.name)
                        and scratch == scratch.resolve(), "invalid_entry_user_crypto_path")
                from import_staged import check_directory
                check_directory(scratch, os.geteuid())
                mounts.add(str(scratch))
        require(len(mounts) <= 1, "multiple_entry_user_crypto_mounts")
        command = ["docker", "run", "--rm", "--interactive", "--network", "none", "--log-driver", "none",
                   "--read-only", "--user", "0:0", "--cap-drop", "ALL",
                   "--security-opt", "no-new-privileges", "--cpus", "1", "--memory", "128m",
                   "--memory-swap", "128m", "--pids-limit", "32",
                   "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=4m,mode=1777",
                   "--label", PAIR_LABEL + "=" + self.pair_id,
                   "--label", ROLE_LABEL + "=entry-user-crypto", "--entrypoint", "timeout"]
        for scratch in sorted(mounts):
            command += ["--mount", "type=bind,source=" + scratch + ",target=" + scratch]
        command += [self.entry_image, "15", *arguments]
        result = subprocess.run(command, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=25, check=False)
        require(result.returncode == 0 and len(result.stdout) <= 4096,
                "entry_user_crypto_generation_failed")
        return result.stdout

    @classmethod
    def for_removal(cls, request, directory, docker=None, clock=time.monotonic):
        from entry_material_job import validate
        from exit_protocol_data import private_record
        from host_job import validate as validate_host
        validate_host(request)
        owner = cls.__new__(cls)
        settings = request["runtime"]
        EntryRuntime.__init__(owner, request["pairId"], directory, settings["gatewayImage"], settings["entryImage"],
                              settings["entryProtocol"], settings["entryPort"], settings["entryTransport"], docker, clock)
        journal = private_record(owner.directory / "entry-material-job.json")
        binding, _ = validate(journal["request"])
        material_request = journal["request"]
        material_digest = journal.get("materialDigest")
        require(set(journal) == {"request", "complete", "materialDigest"} and journal["complete"] is True
                and all(material_request[name] == request[name]
                        for name in ("pairId", "operationId", "revision", "workerBundle", "topologyDigest"))
                and material_request["imageId"] == owner.entry_image == owner.gateway_image
                and material_request["protocolSpec"]["protocol"] == owner.protocol
                and material_request["protocolSpec"]["port"] == owner.port
                and material_request["protocolSpec"].get("transport", "udp") == owner.transport
                and isinstance(material_digest, str) and re.fullmatch(r"[0-9a-f]{64}", material_digest),
                "entry_removal_public_binding_changed")
        owner._configure_public(request, binding, material_digest, removal_only=True)
        return owner

    def reconcile(self, desired_admit):
        require(not self.removal_only, "entry_removal_owner_cannot_start")
        return super().reconcile(desired_admit)

    def owned(self, name, role):
        container = super().owned(name, role)
        if container is None:
            return container
        require(role in ("entry", "gateway"), "invalid_material_entry_role")
        is_gateway = role == "gateway"
        config, host = container["Config"], container["HostConfig"]
        labels = config.get("Labels") or {}
        instance = labels.get(self.GATEWAY_INSTANCE_LABEL if is_gateway else self.INSTANCE_LABEL)
        config_label = self.GATEWAY_CONFIG_LABEL if is_gateway else self.CONFIG_LABEL
        config_digest = self.gateway_digest if is_gateway else self.listener_digest
        expected_command = self.gateway_command if is_gateway else self.listener_command
        namespace_env = "AMNEZIA_TWO_HOP_NAMESPACE" if is_gateway else "AMNEZIA_TWO_HOP_ENTRY_NAMESPACE"
        instance_env = "AMNEZIA_TWO_HOP_GATEWAY_INSTANCE" if is_gateway else "AMNEZIA_TWO_HOP_ENTRY_INSTANCE"
        require(labels.get(config_label) == config_digest
                and isinstance(instance, str) and str(uuid.UUID(instance)) == instance
                and uuid.UUID(instance).int, "entry_listener_owner_changed")
        require(config.get("Image") == self.entry_image and config.get("Entrypoint") == ["python3"]
                and config.get("Cmd") == expected_command and config.get("User") == "0:0"
                and (config.get("Env") or []).count(namespace_env + "=" + self.pair_id) == 1
                and (config.get("Env") or []).count(instance_env + "=" + instance) == 1,
                "entry_listener_container_changed")
        caps = host.get("CapAdd") or []
        require(isinstance(caps, list) and all(isinstance(cap, str) for cap in caps),
                "entry_listener_capabilities_changed")
        require(host.get("Privileged") is False and host.get("ReadonlyRootfs") is True
                and set(host.get("CapDrop") or []) == {"ALL"}
                and {cap[4:] if cap.startswith("CAP_") else cap for cap in caps}
                    == ({"NET_ADMIN", "NET_BIND_SERVICE", "SETGID"} if is_gateway
                        else {"NET_ADMIN", "NET_BIND_SERVICE"})
                and "no-new-privileges" in (host.get("SecurityOpt") or [])
                and (host.get("RestartPolicy") or {}).get("Name") == "no"
                and host.get("PidMode", "") == "" and host.get("IpcMode") == "private"
                and host.get("Memory") == 512 * 1024**2 and host.get("MemorySwap") == 512 * 1024**2
                and host.get("NanoCpus") == container_nano_cpus() and host.get("PidsLimit") == 128,
                "entry_listener_security_changed")
        mode = host.get("NetworkMode", "")
        require(mode == "bridge" if is_gateway else
                isinstance(mode, str) and re.fullmatch(r"container:[0-9a-f]{64}", mode),
                "entry_listener_namespace_changed")
        require(host.get("Sysctls") == {"net.ipv4.ip_forward": "1", "net.ipv4.conf.all.rp_filter": "0"}
                if is_gateway else not host.get("Sysctls"), "entry_gateway_sysctls_changed")
        require(host.get("PortBindings") == port_bindings(self.port, self.transport)
                if is_gateway else not host.get("PortBindings"), "entry_gateway_publication_changed")
        devices = host.get("Devices") or []
        require(len(devices) == 1 and devices[0].get("PathOnHost") == "/dev/net/tun"
                and devices[0].get("PathInContainer") == "/dev/net/tun"
                and devices[0].get("CgroupPermissions") == "rwm", "entry_listener_devices_changed")
        tmpfs = host.get("Tmpfs") or {}
        require(set(tmpfs) == {"/run", "/tmp"}
                and set(tmpfs["/run"].split(",")) == {
                    "rw", "nosuid", "nodev", "noexec", "size=16m", "mode=755"}
                and set(tmpfs["/tmp"].split(",")) == {
                    "rw", "nosuid", "nodev", "noexec", "size=16m", "mode=1777"},
                "entry_listener_tmpfs_changed")
        mounts = container.get("Mounts") or []
        expected_mounts = self.gateway_mounts if is_gateway else self.listener_mounts
        require(len(mounts) == len(expected_mounts)
                and {mount.get("Destination") for mount in mounts} == set(expected_mounts)
                and all(mount.get("Type") == "bind" and mount.get("Propagation") == "rprivate"
                        and (mount.get("Source"), mount.get("RW")) == expected_mounts[mount["Destination"]]
                        for mount in mounts), "entry_listener_mounts_changed")
        return container

    def close_control(self):
        from import_staged import check_directory
        self.gateway_state.mkdir(mode=0o700, exist_ok=True)
        check_directory(self.gateway_state, os.geteuid())
        super().close_control()

    def status(self):
        status = super().status()
        if status is None:
            return None
        gateway = self.owned(self.gateway_name, "gateway")
        # hopDiagnostic and the optional DNS-in-chain fields are published by
        # the gateway runtime when a DNS service is attached to this pair.
        return status if gateway is not None and gateway["State"]["Running"] \
            and status["instanceId"] == gateway["Config"]["Labels"][self.GATEWAY_INSTANCE_LABEL] \
            and set(status) - {"hopDiagnostic", "dnsEnabled", "dnsRunning", "dnsError"} == {
                "version", "pairId", "instanceId", "observedMonotonicMs",
                "adapterGeneration", "hopHealthy", "admitted"} \
            and type(status["adapterGeneration"]) is int and status["adapterGeneration"] >= 0 \
            and ("dnsEnabled" not in status or type(status["dnsEnabled"]) is bool) \
            and ("dnsRunning" not in status or type(status["dnsRunning"]) is bool) \
            and ("dnsError" not in status or isinstance(status["dnsError"], str)) else None

    def diagnostic(self):
        from health import path_diagnostic
        try:
            gateway = self.owned(self.gateway_name, "gateway")
            if gateway is None or not gateway["State"]["Running"]:
                return "unknown", None
            instance = gateway["Config"]["Labels"][self.GATEWAY_INSTANCE_LABEL]
            observation = self._query_gateway()
            return path_diagnostic(True, observation, self.pair_id, instance,
                                   int(self.clock() * 1000)), instance
        except (OSError, ValueError, TypeError, KeyError):
            return "unknown", None

    def create_gateway(self):
        require(not self.removal_only, "entry_removal_owner_cannot_start")
        instance = str(uuid.uuid4())
        arguments = [
            "container", "create", "--name", self.gateway_name, "--restart", "no",
            "--log-driver", "journald",
            *self.labels("gateway"), "--label", self.GATEWAY_CONFIG_LABEL + "=" + self.gateway_digest,
            "--label", self.GATEWAY_INSTANCE_LABEL + "=" + instance,
            "--env", "AMNEZIA_TWO_HOP_NAMESPACE=" + self.pair_id,
            "--env", "AMNEZIA_TWO_HOP_GATEWAY_INSTANCE=" + instance,
            "--read-only", "--user", "0:0", "--network", "bridge", "--ipc", "private",
            "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "NET_BIND_SERVICE",
            # The transit DNS forwarder (dnsmasq) clears its supplementary
            # groups at startup even while staying root: setgroups(0, [])
            # needs CAP_SETGID, and without it dnsmasq exits 5 silently
            # (measured 2026-12-10: the pair DNS toggle wrote its state
            # record but no resolver ever ran).
            "--cap-add", "SETGID",
            "--security-opt", "no-new-privileges", "--device", "/dev/net/tun",
            "--cpus", str(container_cpu_quota()), "--memory", "512m", "--memory-swap", "512m", "--pids-limit", "128",
            "--sysctl", "net.ipv4.ip_forward=1", "--sysctl", "net.ipv4.conf.all.rp_filter=0",
            "--tmpfs", "/run:rw,nosuid,nodev,noexec,size=16m,mode=755",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777",
            "--entrypoint", "python3",
        ]
        for transport in transport_ports(self.transport):
            arguments += ["--publish", f"{self.port}:{self.port}/{transport}"]
        for target, (source, writable) in self.gateway_mounts.items():
            arguments += ["--mount", f"type=bind,source={source},target={target}" + ("" if writable else ",readonly")]
        self.docker.call([*arguments, self.gateway_image, *self.gateway_command])

    def listener_running(self, entry):
        from exit_protocol_data import canonical
        from status_rpc import SOCKET_NAME, derive_key, query
        try:
            key = derive_key(canonical({"spec": self.listener_material["spec"],
                                        "material": self.listener_material["material"]}))
            status = query(self.listener_work / SOCKET_NAME, key)
            if status is None:
                return False
            observed = status.get("observedMonotonicMs")
            fields = {"version", "pairId", "binding", "materialDigest", "instanceId",
                      "processesRunning", "observedMonotonicMs"}
            if self.users_supported:
                fields |= {"usersRevision", "usersConfigDigest"}
                desired = self.users_owner().desired()
                if status.get("usersRevision") != desired["revision"] \
                        or status.get("usersConfigDigest") != desired["configDigest"]:
                    return False
            return set(status) == fields \
                and type(status["version"]) is int and status["version"] == 1 \
                and all(status[name] == self.listener_config[name] for name in ("pairId", "binding", "materialDigest")) \
                and status["instanceId"] == entry["Config"]["Labels"][self.INSTANCE_LABEL] \
                and status["processesRunning"] is True and type(observed) is int \
                and 0 <= self.clock() * 1000 - observed < 5000
        except (OSError, ValueError, TypeError, KeyError):
            return False

    def create_entry(self, gateway):
        require(not self.removal_only, "entry_removal_owner_cannot_start")
        from exit_protocol_data import private_record, publish_record
        from gateway_runtime import private_bytes
        from import_staged import check_directory
        if os.path.lexists(self.listener_path):
            require(private_record(self.listener_path) == self.listener_config, "entry_listener_config_changed")
        else:
            publish_record(self.listener_path, self.listener_config)
        self.listener_work.mkdir(mode=0o700, exist_ok=True)
        check_directory(self.listener_work, os.geteuid())
        if self.users_supported:
            self.users_directory.mkdir(mode=0o700, exist_ok=True)
            check_directory(self.users_directory, os.geteuid())
        # A killed listener may leave only these exact owned private files.
        require(set(path.name for path in self.listener_work.iterdir())
                <= {"server.conf", "status.json", "status.sock"},
                "foreign_entry_listener_state")
        server = self.listener_work / "server.conf"
        if os.path.lexists(server):
            from entry_runtime import Spec as ListenerSpec
            listener_spec = ListenerSpec(self.listener_config, self.listener_material)
            rendered = listener_spec.server_config()
            if self.protocol == "amnezia-openvpn":
                from gateway_runtime import ENTRY_INTERFACES
                rendered = rendered.replace("\ndev exitovpn\n", f"\ndev {ENTRY_INTERFACES[self.protocol]}\n")
            actual = private_bytes(server)
            known = actual == rendered.encode()
            if not known and self.users_supported:
                raw = actual.decode()
                if self.protocol == "amnezia-openvpn":
                    raw = raw.replace(f"\ndev {listener_spec.tunnel}\n", "\ndev exitovpn\n")
                elif listener_spec.proxy_rules is not None:
                    value = json.loads(raw)
                    require(isinstance(value, dict) and isinstance(value.get("outbounds"), list)
                            and len(value["outbounds"]) == 1 and isinstance(value["outbounds"][0], dict),
                            "entry_listener_server_file_changed")
                    outbound = value["outbounds"][0]
                    require(outbound.get("settings") == {"finalRules": listener_spec.proxy_rules},
                            "entry_user_staging_proxy_policy_changed")
                    del outbound["settings"]
                    raw = canonical(value).decode()
                known = self.users_owner().recognizes_config(raw)
            require(known,
                    "entry_listener_server_file_changed")
            server.unlink()
        status = self.listener_work / "status.json"
        if os.path.lexists(status):
            old = private_record(status)
            require(all(old.get(name) == self.listener_config[name]
                        for name in ("pairId", "binding", "materialDigest")), "entry_listener_status_changed")
            status.unlink()
        status_socket = self.listener_work / "status.sock"
        if os.path.lexists(status_socket):
            # A SIGKILLed listener leaves a socket that only refuses
            # connections; replace it, but never anything else.
            require(stat.S_ISSOCK(os.lstat(status_socket).st_mode), "foreign_entry_listener_socket")
            status_socket.unlink()
        instance = str(uuid.uuid4())
        arguments = [
            "container", "create", "--name", self.entry_name, "--restart", "no",
            "--log-driver", "journald",
            *self.labels("entry"), "--label", self.CONFIG_LABEL + "=" + self.listener_digest,
            "--label", self.INSTANCE_LABEL + "=" + instance,
            "--env", "AMNEZIA_TWO_HOP_ENTRY_NAMESPACE=" + self.pair_id,
            "--env", "AMNEZIA_TWO_HOP_ENTRY_INSTANCE=" + instance,
            "--read-only", "--user", "0:0", "--network", "container:" + gateway["Id"], "--ipc", "private",
            "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "NET_BIND_SERVICE",
            "--security-opt", "no-new-privileges", "--device", "/dev/net/tun",
            "--cpus", str(container_cpu_quota()), "--memory", "512m", "--memory-swap", "512m", "--pids-limit", "128",
            "--tmpfs", "/run:rw,nosuid,nodev,noexec,size=16m,mode=755",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777", "--entrypoint", "python3",
        ]
        for target, (source, writable) in self.listener_mounts.items():
            arguments += ["--mount", f"type=bind,source={source},target={target}" + ("" if writable else ",readonly")]
        self.docker.call([*arguments, self.entry_image, *self.listener_command])

    def remove(self):
        from image_job import locked
        fd = locked(self.directory / "host-runtime.lock")
        try:
            self.close_control()
            self.remove_entry()
            gateway = self.owned(self.gateway_name, "gateway")
            if gateway is not None:
                require(gateway["Config"]["Image"] == self.gateway_image, "gateway_image_conflict")
                if gateway["State"]["Running"]:
                    self.docker.call(["container", "stop", "--time", "10", self.gateway_name])
                self.docker.call(["container", "rm", self.gateway_name])
                require(self.owned(self.gateway_name, "gateway") is None, "gateway_removal_unacknowledged")
            self.remove_user_crypto()
        finally:
            os.close(fd)

    def remove_user_crypto(self):
        names = self.docker.call(["container", "ls", "-a", "--filter",
                                  "label=" + PAIR_LABEL + "=" + self.pair_id, "--filter",
                                  "label=" + ROLE_LABEL + "=entry-user-crypto", "--format", "{{.Names}}"])
        for name in names.decode().splitlines():
            require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name), "invalid_entry_crypto_owner")
            container = self.docker.inspect(name)
            if container is None:
                continue
            labels = container["Config"].get("Labels") or {}
            host = container["HostConfig"]
            require(labels.get(PAIR_LABEL) == self.pair_id and labels.get(ROLE_LABEL) == "entry-user-crypto"
                    and container["Config"]["Image"] == self.entry_image
                    and host.get("NetworkMode") == "none" and host.get("Privileged") is False
                    and host.get("CapDrop") == ["ALL"], "foreign_entry_crypto_container")
            if container["State"]["Running"]:
                self.docker.call(["container", "stop", "--time", "1", name])
            self.docker.call(["container", "rm", name])
            require(self.docker.inspect(name) is None, "entry_crypto_removal_unacknowledged")

    def activation_ready(self, admitted):
        gateway = self.owned(self.gateway_name, "gateway")
        entry = self.owned(self.entry_name, "entry")
        if gateway is None or entry is None or not gateway["State"]["Running"] or not entry["State"]["Running"]:
            return False
        require(gateway["Config"]["Image"] == self.gateway_image, "gateway_image_conflict")
        if entry["HostConfig"]["NetworkMode"] != "container:" + gateway["Id"] \
                or self.docker.namespace(entry) != self.docker.namespace(gateway):
            return False
        status = self.status()
        return bool(status is not None and status.get("hopHealthy") is True
                    and status.get("admitted") is admitted and self.listener_running(entry))


class ExitRuntime:
    """Reconcile an already authorized/staged exit, not readiness or admission."""
    CONFIG_LABEL = "org.amnezia.two-hop.exit-config"
    INSTANCE_LABEL = "org.amnezia.two-hop.exit-instance"

    def __init__(self, directory, image, config, docker=None, clock=time.monotonic):
        # Runtime schema is shared with the container; importing here avoids a
        # module initialization cycle with the staging/host-job utilities.
        from exit_runtime import Spec
        from exit_protocol_data import canonical, private_record, publish_record
        from exit_material_job import validate as validate_material
        from import_staged import check_directory
        self.directory = Path(directory)
        check_directory(self.directory, os.geteuid())
        require(not any(c in str(self.directory) for c in (",", "\n", "\r", "\x00")),
                "unsafe_exit_host_mount")
        for name in ("exit-material", "exit-identity"):
            check_directory(self.directory / name, os.geteuid())
        require(isinstance(image, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", image),
                "unpinned_exit_host_image")
        material_job = private_record(self.directory / "exit-material-job.json")
        require(material_job.get("complete") is True, "exit_host_material_not_complete")
        request = material_job["request"]
        binding, identity_request = validate_material(request)
        material = private_record(self.directory / "exit-material/material.json")
        spec = Spec(config, material)
        require(spec.wan == "eth0", "exit_host_requires_bridge_wan")
        identity_job = private_record(self.directory / "exit-identity-job.json")
        require(request["pairId"] == spec.pair and request["imageId"] == image
                and binding == spec.binding and material_job["materialDigest"] == spec.digest
                and material["spec"] == request["protocolSpec"]
                and identity_job.get("complete") is True and identity_job.get("request") == identity_request
                and identity_job.get("publicKey") == spec.pin, "exit_host_prerequisite_mismatch")
        # Presence/ownership is checked here; the native runtime also verifies
        # actual key consistency against the public pin before networking.
        private_record(self.directory / "exit-identity/identity.json")
        self._configure(self.directory, image, config, spec, docker, clock)
        inspected = json.loads(self.docker.call(["image", "inspect", image]))
        require(isinstance(inspected, list) and len(inspected) == 1 and inspected[0].get("Id") == image
                and (inspected[0].get("Config", {}).get("Labels") or {}).get("org.amnezia.two-hop.source")
                    == request["sourceDigest"], "exit_host_image_source_mismatch")
        if os.path.lexists(self.config_path):
            require(private_record(self.config_path) == config, "exit_host_config_conflict")
        else:
            publish_record(self.config_path, config)
        try:
            self.work.mkdir(mode=0o700)
        except FileExistsError:
            pass
        check_directory(self.work, os.geteuid())

    def _configure(self, directory, image, config, spec, docker, clock):
        self.directory = Path(directory)
        self.pair_id, self.image, self.config, self.spec = config["pairId"], image, config, spec
        self.docker, self.clock = docker or Docker(), clock
        self.name = "amnezia-two-hop-" + self.pair_id + "-exit"
        self.config_digest = hashlib.sha256(json.dumps(config, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        self.config_path = self.directory / "exit-runtime.json"
        self.work = self.directory / "exit-runtime-state"
        self.mounts = {
            "/etc/amnezia-exit.json": (str(self.config_path), False),
            "/material": (str(self.directory / "exit-material"), False),
            "/identity": (str(self.directory / "exit-identity"), False),
            "/runtime": (str(self.work), True),
        }
        self.command = ["/opt/amnezia/two_hop/exit_runtime.py", "--config", "/etc/amnezia-exit.json",
                        "--material", "/material/material.json", "--identity", "/identity/identity.json",
                        "--state-dir", "/runtime"]

    @classmethod
    def for_removal(cls, directory, image, config, docker=None, clock=time.monotonic):
        """Removing an owned container must not require surviving private keys."""
        from exit_material_job import validate as validate_material
        from exit_protocol_data import private_record
        from import_staged import check_directory
        from types import SimpleNamespace
        directory = Path(directory)
        check_directory(directory, os.geteuid())
        require(not any(c in str(directory) for c in (",", "\n", "\r", "\x00")),
                "unsafe_exit_host_mount")
        job = private_record(directory / "exit-material-job.json")
        digest, identity_request = validate_material(job["request"])
        identity = private_record(directory / "exit-identity-job.json")
        port = job["request"]["protocolSpec"]["port"]
        require(job.get("complete") is True and job["request"]["imageId"] == image
                and private_record(directory / "exit-runtime.json") == config
                and config["pairId"] == job["request"]["pairId"] and config["binding"] == digest
                and config["materialDigest"] == job["materialDigest"] and config["wan"] == "eth0"
                and identity.get("complete") is True and identity.get("request") == identity_request
                and identity.get("publicKey") == config["publicKey"]
                and type(port) is int and 1 <= port <= 65535, "exit_host_removal_binding_changed")
        owner = cls.__new__(cls)
        owner._configure(directory, image, config,
                          SimpleNamespace(port=port, binding=digest, digest=job["materialDigest"],
                                          transport=job["request"]["protocolSpec"].get("transport", "udp")), docker, clock)
        return owner

    def owned(self):
        container = self.docker.inspect(self.name)
        if container is None:
            return None
        config, host = container.get("Config", {}), container.get("HostConfig", {})
        labels = config.get("Labels") or {}
        require(labels.get(PAIR_LABEL) == self.pair_id and labels.get(ROLE_LABEL) == "exit"
                and labels.get(self.CONFIG_LABEL) == self.config_digest, "foreign_exit_host_container")
        instance = labels.get(self.INSTANCE_LABEL)
        require(isinstance(instance, str) and str(uuid.UUID(instance)) == instance and uuid.UUID(instance).int,
                "invalid_exit_host_instance")
        env = config.get("Env") or []
        require(config.get("Image") == self.image and config.get("Entrypoint") == ["python3"]
                and config.get("Cmd") == self.command and config.get("User") == "0:0"
                and env.count("AMNEZIA_TWO_HOP_EXIT_NAMESPACE=" + self.pair_id) == 1
                and env.count("AMNEZIA_TWO_HOP_EXIT_INSTANCE=" + instance) == 1,
                "exit_host_container_config_changed")
        caps = host.get("CapAdd") or []
        require(isinstance(caps, list) and all(isinstance(cap, str) for cap in caps),
                "exit_host_container_security_changed")
        # Docker stores capabilities with CAP_ on newer daemons, even when the
        # CLI was passed NET_ADMIN. Normalize the name, never broaden the set.
        caps = {cap[4:] if cap.startswith("CAP_") else cap for cap in caps}
        require(host.get("Privileged") is False and host.get("ReadonlyRootfs") is True
                and host.get("NetworkMode") == "bridge"
                and (host.get("RestartPolicy") or {}).get("Name") == "no"
                and set(host.get("CapDrop") or []) == {"ALL"}
                and caps == {"NET_ADMIN", "NET_BIND_SERVICE", "SETGID"}
                and "no-new-privileges" in (host.get("SecurityOpt") or [])
                and host.get("PidMode", "") == "" and host.get("IpcMode") == "private",
                "exit_host_container_security_changed")
        require(host.get("Sysctls") == {"net.ipv4.ip_forward": "1", "net.ipv4.conf.all.rp_filter": "0"}
                and host.get("Memory") == 512 * 1024**2 and host.get("MemorySwap") == 512 * 1024**2
                and host.get("NanoCpus") == container_nano_cpus() and host.get("PidsLimit") == 128,
                "exit_host_container_limits_changed")
        tmpfs = host.get("Tmpfs") or {}
        require(set(tmpfs) == {"/run", "/tmp"}
                and set(tmpfs["/run"].split(",")) == {
                    "rw", "nosuid", "nodev", "noexec", "size=16m", "mode=755"}
                and set(tmpfs["/tmp"].split(",")) == {
                    "rw", "nosuid", "nodev", "noexec", "size=16m", "mode=1777"},
                "exit_host_container_tmpfs_changed")
        devices = host.get("Devices") or []
        require(len(devices) == 1 and devices[0].get("PathOnHost") == "/dev/net/tun"
                and devices[0].get("PathInContainer") == "/dev/net/tun"
                and devices[0].get("CgroupPermissions") == "rwm", "exit_host_devices_changed")
        mounts = container.get("Mounts") or []
        require(len(mounts) == len(self.mounts)
                and {item.get("Destination") for item in mounts} == set(self.mounts)
                and all(item.get("Type") == "bind" and item.get("Destination") in self.mounts
                        and item.get("Propagation") == "rprivate"
                        and (item.get("Source"), item.get("RW")) == self.mounts[item["Destination"]]
                        for item in mounts), "exit_host_mounts_changed")
        ports = host.get("PortBindings") or {}
        require(ports == port_bindings(self.spec.port, self.spec.transport),
                "exit_host_ports_changed")
        return container

    def status(self, container):
        from exit_protocol_data import private_record
        from status_rpc import SOCKET_NAME, decode_key, query
        try:
            identity = private_record(self.directory / "exit-identity" / "identity.json")
            key = decode_key(identity["adminKey"])
            value = query(self.work / SOCKET_NAME, key)
            if value is None:
                return None
            observed = value.get("observedMonotonicMs")
            # dnsEnabled/dnsRunning are always published by the runtime (the
            # DNS-in-chain service may not be installed yet); dnsError appears
            # only while the DNS service is failing to start.
            return value if set(value) - {"dnsError"} == {
                "version", "pairId", "binding", "materialDigest", "instanceId",
                "processesRunning", "observedMonotonicMs", "dnsEnabled", "dnsRunning"
            } and type(value["version"]) is int and value["version"] == 1 \
                and value["pairId"] == self.pair_id and value["binding"] == self.spec.binding \
                and value["materialDigest"] == self.spec.digest \
                and value["instanceId"] == container["Config"]["Labels"][self.INSTANCE_LABEL] \
                and value["processesRunning"] is True \
                and type(value["dnsEnabled"]) is bool and type(value["dnsRunning"]) is bool \
                and ("dnsError" not in value or isinstance(value["dnsError"], str)) \
                and type(observed) is int \
                and 0 <= self.clock() * 1000 - observed < 5000 else None
        except (OSError, ValueError, TypeError, KeyError):
            return None

    def _remove(self):
        container = self.owned()
        if container is not None and container["State"]["Running"]:
            self.docker.call(["container", "stop", "--time", "10", self.name])
            container = self.owned()
            require(container is None or not container["State"]["Running"], "exit_host_stop_unacknowledged")
        if container is not None:
            self.docker.call(["container", "rm", self.name])
            require(self.owned() is None, "exit_host_removal_unacknowledged")
        # No volumes/identity/material/export files are removed here.

    def _lock(self):
        fd = os.open(self.directory / "exit-host-runtime.lock",
                     os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and info.st_nlink == 1 and info.st_mode & 0o7777 == 0o600, "unsafe_exit_host_lock")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BaseException:
            os.close(fd)
            raise

    def remove(self):
        fd = self._lock()
        try:
            self._remove()
        finally:
            os.close(fd)

    def reconcile_processes(self):
        from exit_protocol_data import private_record
        fd = self._lock()
        try:
            container = self.owned()
            if container is not None and container["State"]["Running"]:
                return self.status(container) is not None
            self._remove()
            stale_socket = self.work / "status.sock"
            if os.path.lexists(stale_socket):
                info = os.lstat(stale_socket)
                require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid(),
                        "foreign_exit_host_socket")
                stale_socket.unlink()
            legacy_status = self.work / "status.json"
            if os.path.lexists(legacy_status):
                # Superseded constant-fsync publication from older bundles.
                stale = private_record(legacy_status)
                require(stale.get("pairId") == self.pair_id and stale.get("binding") == self.spec.binding,
                        "foreign_exit_host_status")
                legacy_status.unlink()
            crash = self.work / "crash.json"
            if os.path.lexists(crash):
                # Fatal category recorded by the previous runtime instance.
                # Preserve the evidence (bounded, latest five) instead of
                # destroying it: the container stderr is gone, and consuming
                # the only surviving record made the 2026-12-13 entry-side
                # deaths undiagnosable after the fact.
                record = private_record(crash)
                require(record.get("version") == 1 and isinstance(record.get("category"), str)
                        and re.fullmatch(r"two_hop_exit_runtime_failed(?::[a-z_]+)?", record["category"]),
                        "foreign_exit_runtime_crash_record")
                keep = self.work / ("crash-%s.json" % time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
                os.replace(crash, keep)
                for stale in sorted(self.work.glob("crash-*.json"))[:-5]:
                    stale.unlink(missing_ok=True)
            instance = str(uuid.uuid4())
            arguments = [
                "container", "create", "--name", self.name, "--restart", "no",
                "--log-driver", "journald",
                "--label", PAIR_LABEL + "=" + self.pair_id, "--label", ROLE_LABEL + "=exit",
                "--label", self.CONFIG_LABEL + "=" + self.config_digest,
                "--label", self.INSTANCE_LABEL + "=" + instance,
                "--env", "AMNEZIA_TWO_HOP_EXIT_NAMESPACE=" + self.pair_id,
                "--env", "AMNEZIA_TWO_HOP_EXIT_INSTANCE=" + instance,
                "--read-only", "--user", "0:0", "--network", "bridge", "--ipc", "private",
                "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "NET_BIND_SERVICE",
                # The exit resolver (dnsmasq) needs CAP_SETGID for its
                # startup setgroups(0, []) privilege clearing; see the
                # gateway create above for the measured failure mode.
                "--cap-add", "SETGID",
                "--security-opt", "no-new-privileges", "--device", "/dev/net/tun",
                "--cpus", str(container_cpu_quota()), "--memory", "512m", "--memory-swap", "512m", "--pids-limit", "128",
                "--sysctl", "net.ipv4.ip_forward=1", "--sysctl", "net.ipv4.conf.all.rp_filter=0",
                "--tmpfs", "/run:rw,nosuid,nodev,noexec,size=16m,mode=755",
                "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777",
                 "--entrypoint", "python3",
             ]
            for transport in transport_ports(self.spec.transport):
                arguments += ["--publish", f"{self.spec.port}:{self.spec.port}/{transport}"]
            for target, (source, writable) in self.mounts.items():
                arguments += ["--mount", f"type=bind,source={source},target={target}"
                              + ("" if writable else ",readonly")]
            self.docker.call([*arguments, self.image, *self.command])
            # Reinspect immutable ownership/security before starting anything.
            require(self.owned() is not None, "exit_host_create_unacknowledged")
            self.docker.call(["container", "start", self.name])
            return False
        finally:
            os.close(fd)
