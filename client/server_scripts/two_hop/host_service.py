#!/usr/bin/env python3
"""Durable exit supervisor installation. Process observations are NOT readiness."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import tempfile
import time

from exit_material_job import validate as validate_material
from exit_protocol_data import canonical, private_record, publish_record
from gateway_runtime import object_pairs, private_bytes, require
from host_job import canonical_id, validate as validate_entry
from host_runtime import ExitRuntime, MaterialEntryRuntime
from image_job import locked
from import_staged import check_directory


def revision(value):
    return isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,19}", value) \
        and int(value) < (1 << 64) - 1


def erase_stopped_private_material(directory, role):
    """Erase only known private leaves after owned processes have been removed.

    Keep public service/material journals for removal replay. Never recursively
    delete a directory or follow a replacement symlink, including on retry.
    """
    require(role in ("entry", "exit"), "invalid_private_cleanup_role")
    directory = Path(directory)
    check_directory(directory, os.geteuid())
    groups = ({
        ".": {"gateway.json", "request.json", "gateway.pending", "request.pending"},
        "entry-material": {"material.json"},
        "entry-users": {"users.json"},
        "entry-listener-state": {"server.conf"},
    } if role == "entry" else {
        "exit-material": {"material.json"},
        "exit-identity": {"identity.json", "identity.pending"},
        "exit-runtime-state": {"server.conf", "health.json", "dns.json", "dnsmasq.conf"},
    })
    # Validate all candidate leaves before deleting any of them. Unknown files
    # are preserved; only the explicit credential-bearing names belong here.
    opened = []
    scratch_names = {
        "ca.crt", "ca.key", "client.key", "client.csr", "client.crt", "extensions",
        "server.key", "server.csr", "server.crt", "server.extensions", "client.extensions",
        "index", "crlnumber", "crlnumber.old", "openssl.cnf", "crl.pem",
    }
    queue = [(directory if name == "." else directory / name, leaves, False)
             for name, leaves in groups.items()]
    scratch_directories = []
    try:
        for path, leaves, scratch in queue:
            try:
                parent = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            except FileNotFoundError:
                continue
            info = os.fstat(parent)
            opened.append((path, parent, info, []))
            require(info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0,
                    "unsafe_private_cleanup_directory")
            names = set(os.listdir(parent))
            temporary = {name for name in names if re.fullmatch(r"\.exit-material-[a-z0-9_]{8}", name)
                         or (path == directory and re.fullmatch(r"\.import-[a-z0-9_]{8}", name))}
            leaves = leaves | temporary
            import_aliases = set()
            if path == directory:
                # import_staged publishes by link()+unlink(). A crash between
                # those calls leaves exactly two owned names for one inode.
                # Do not generalize this exception to arbitrary hardlinks.
                for temporary_name in temporary:
                    if not re.fullmatch(r"\.import-[a-z0-9_]{8}", temporary_name):
                        continue
                    source = os.stat(temporary_name, dir_fd=parent, follow_symlinks=False)
                    if source.st_nlink != 2:
                        continue
                    for destination in ("gateway.json", "request.json"):
                        try:
                            other = os.stat(destination, dir_fd=parent, follow_symlinks=False)
                        except FileNotFoundError:
                            continue
                        if (source.st_dev, source.st_ino) == (other.st_dev, other.st_ino):
                            import_aliases.add((source.st_dev, source.st_ino))
            if scratch:
                require(names <= leaves, "foreign_private_cleanup_scratch_file")
                scratch_directories.append((path, info))
            else:
                prefix = (r"\.entry-(?:user|crl)-[a-z0-9_]{8}" if path.name == "entry-users"
                          else r"\.openvpn-[a-z0-9_]{8}" if path.name in ("entry-material", "exit-material")
                          else None)
                if prefix:
                    queue.extend((path / name, scratch_names, True)
                                 for name in sorted(names) if re.fullmatch(prefix, name))
            for leaf in sorted(leaves):
                try:
                    before = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                # OpenSSL public certificates/CSRs may be 0644 inside an owned
                # 0700 scratch directory; private keys and atomic temp files
                # must still be private.
                private = not scratch or leaf.endswith(".key") or leaf in temporary
                require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
                        and (before.st_nlink == 1 or (before.st_nlink == 2
                             and (before.st_dev, before.st_ino) in import_aliases))
                        and before.st_mode & (0o077 if private else 0o022) == 0,
                        "unsafe_private_cleanup_file")
                opened[-1][3].append((leaf, before))
        updated_inodes = {}
        for path, parent, info, leaves in opened:
            current = path.lstat()
            require((current.st_dev, current.st_ino) == (info.st_dev, info.st_ino),
                    "private_cleanup_directory_changed")
            for leaf, before in leaves:
                before = updated_inodes.get((before.st_dev, before.st_ino), before)
                current = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
                fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_nlink", "st_size",
                          "st_mtime_ns", "st_ctime_ns")
                require(all(getattr(current, key) == getattr(before, key) for key in fields),
                        "private_cleanup_file_changed")
                source = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                                 dir_fd=parent)
                try:
                    opened_file = os.fstat(source)
                    require(all(getattr(opened_file, key) == getattr(current, key) for key in fields),
                            "private_cleanup_file_changed")
                    os.unlink(leaf, dir_fd=parent)
                    updated_inodes[(before.st_dev, before.st_ino)] = os.fstat(source)
                finally:
                    os.close(source)
            os.fsync(parent)
        for path, info in scratch_directories:
            current = path.lstat()
            require((current.st_dev, current.st_ino) == (info.st_dev, info.st_ino),
                    "private_cleanup_directory_changed")
            path.rmdir()
            parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
    finally:
        for _, parent, _, _ in opened:
            os.close(parent)


def validate(request):
    require(isinstance(request, dict) and set(request) == {
        "version", "pairId", "operationId", "revision", "step", "workerBundle",
        "topologyDigest", "imageId", "materialRequestDigest", "materialDigest", "runtime"
    }, "invalid_exit_service_request")
    require(type(request["version"]) is int and request["version"] == 1
            and canonical_id(request["pairId"]) and canonical_id(request["operationId"])
            and revision(request["revision"]) and request["step"] == "prepare-exit",
            "invalid_exit_service_operation")
    require(all(isinstance(request[name], str) and re.fullmatch(r"[0-9a-f]{64}", request[name])
                for name in ("workerBundle", "topologyDigest", "materialRequestDigest", "materialDigest"))
            and isinstance(request["imageId"], str)
            and re.fullmatch(r"sha256:[0-9a-f]{64}", request["imageId"])
            and isinstance(request["runtime"], dict) and len(canonical(request)) <= 32768,
            "invalid_exit_service_binding")
    return hashlib.sha256(canonical(request)).hexdigest()


class Systemd:
    def __init__(self, directory=Path("/etc/systemd/system")):
        self.directory = Path(directory)
        check_directory(self.directory, 0, private=False)
        require(self.directory.stat().st_mode & 0o022 == 0, "unsafe_systemd_unit_directory")

    @staticmethod
    def call(arguments, missing=False):
        result = subprocess.run(["systemctl", *arguments], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=60, check=False)
        require(len(result.stdout) <= 32768, "oversized_systemd_reply")
        require(missing or result.returncode == 0, "two_hop_systemd_command_failed")
        return result

    def guard(self, name, missing=False):
        result = self.call(["show", "--property=LoadState", "--property=FragmentPath",
                            "--property=DropInPaths", name], missing=True)
        lines = result.stdout.decode().splitlines()
        require(all("=" in line for line in lines), "invalid_systemd_reply")
        fields = dict(line.split("=", 1) for line in lines)
        require(len(lines) == 3 and set(fields) == {"LoadState", "FragmentPath", "DropInPaths"},
                "invalid_systemd_reply")
        if fields["LoadState"] == "not-found":
            require(missing and not fields["FragmentPath"] and not fields["DropInPaths"],
                    "missing_exit_service_unit")
        else:
            require(result.returncode == 0 and fields["LoadState"] == "loaded"
                    and fields["FragmentPath"] == str(self.directory / name)
                    and fields["DropInPaths"] == "", "foreign_or_overridden_exit_service_unit")

    def reload(self):
        self.call(["daemon-reload"])

    def enable(self, name):
        self.guard(name)
        self.call(["enable", "--now", name])

    def disable(self, name):
        self.guard(name, missing=True)
        self.call(["disable", "--now", name])

    def active(self, name):
        self.guard(name, missing=True)
        return self.call(["is-active", "--quiet", name], missing=True).returncode == 0


class ExitServiceJob:
    role = "exit"
    validate_request = staticmethod(validate)

    def __init__(self, directory, manager=None, runtime_factory=ExitRuntime):
        self.directory = Path(directory)
        check_directory(self.directory, 0)
        self._manager = manager
        self.runtime_factory = runtime_factory

    @property
    def manager(self):
        if self._manager is None:
            self._manager = Systemd()
        return self._manager

    def paths(self, request):
        pair = request["pairId"]
        workers = Path("/opt/amnezia/two-hop") / pair / "workers" / request["workerBundle"]
        name = "amnezia-two-hop-" + pair + "-" + self.role + ".service"
        return name, workers / "host_service.py", self.service_path(".json")

    def service_path(self, suffix):
        return self.directory / (self.role + "-service" + suffix)

    def unit(self, request):
        name, worker, plan = self.paths(request)
        # Every interpolated value is a validated UUID/digest or canonical
        # production path. No keys, profiles or arbitrary shell syntax here.
        mode = " --entry" if self.role == "entry" else ""
        return (f"[Unit]\nDescription=Amnezia two-hop {self.role} {request['pairId']}\n"
                "Requires=docker.service\nPartOf=docker.service\nAfter=docker.service network-online.target\n"
                "Wants=network-online.target\nStartLimitIntervalSec=0\n\n[Service]\n"
                "Type=simple\nUser=root\nGroup=root\nUMask=0077\n"
                f"ExecStart=/usr/bin/python3 -B -E -s {worker} --state-dir {self.directory} --serve{mode}\n"
                "Restart=on-failure\nRestartSec=2\nTimeoutStopSec=20\nKillMode=control-group\n"
                "Environment=PYTHONDONTWRITEBYTECODE=1\n"
                "Environment=DOCKER_HOST=unix:///var/run/docker.sock\n"
                "NoNewPrivileges=true\nProtectSystem=strict\nProtectHome=true\nPrivateTmp=true\n"
                "ProtectKernelTunables=true\nProtectKernelModules=true\nProtectControlGroups=true\n"
                "RestrictAddressFamilies=AF_UNIX\nCapabilityBoundingSet=\n"
                f"ReadWritePaths={self.directory}\n\n[Install]\nWantedBy=multi-user.target\n").encode()

    def stored(self, request):
        digest = self.validate_request(request)
        record = private_record(self.service_path("-job.json"))
        require(set(record) == {"request", "requestDigest", "complete"}
                and record["request"] == request and record["requestDigest"] == digest
                and type(record["complete"]) is bool, "exit_service_job_conflict")
        return record

    def control(self, request):
        digest = self.validate_request(request)
        value = private_record(self.service_path("-control.json"))
        require(set(value) == {"version", "planDigest", "running", "revision"}
                and type(value["version"]) is int and value["version"] == 1
                and value["planDigest"] == digest and type(value["running"]) is bool
                and revision(value["revision"]) and int(value["revision"]) >= int(request["revision"]),
                "invalid_exit_service_control")
        require(not value["running"] or value["revision"] == request["revision"],
                "exit_service_control_revision_conflict")
        return value

    def runtime(self, request, removal=False):
        digest, identity = validate_material(
            private_record(self.directory / "exit-material-job.json")["request"])
        require(digest == request["materialRequestDigest"]
                and all(identity[name] == request[name]
                        for name in ("pairId", "operationId", "revision", "workerBundle",
                                     "topologyDigest", "imageId")), "exit_service_material_binding_changed")
        require(request["runtime"].get("binding") == digest
                and request["runtime"].get("materialDigest") == request["materialDigest"],
                "exit_service_runtime_binding_changed")
        factory = (getattr(self.runtime_factory, "for_removal", self.runtime_factory)
                   if removal else self.runtime_factory)
        return factory(self.directory, request["imageId"], request["runtime"])

    def unit_file(self, request, create=False):
        name, _, _ = self.paths(request)
        path = self.manager.directory / name
        expected = self.unit(request)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            require(create, "missing_exit_service_unit_file")
            fd, temporary = tempfile.mkstemp(prefix=".amnezia-two-hop-unit-", dir=self.manager.directory)
            try:
                with os.fdopen(fd, "wb") as output:
                    os.fchmod(output.fileno(), 0o644)
                    output.write(expected)
                    output.flush()
                    os.fsync(output.fileno())
                os.link(temporary, path, follow_symlinks=False)
            finally:
                os.unlink(temporary)
            self.sync_units()
            return path
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                    and info.st_mode & 0o022 == 0 and info.st_size <= 16384
                    and source.read(16385) == expected, "foreign_exit_service_unit_file")
        return path

    def sync_units(self):
        fd = os.open(self.manager.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def install(self, request):
        digest = self.validate_request(request)
        name, _, _ = self.paths(request)
        self.manager.guard(name, missing=True)  # read-only init-system preflight
        try:
            fd = locked(self.service_path("-job.lock"))
        except BlockingIOError:
            # A running supervisor owns this lock during reconciliation. A
            # repeated installer must observe the bound durable job, not fail
            # or compete with its Docker effects. poll validates the exact
            # request/control/unit and grants no new activation authority.
            return self.poll(request)
        try:
            require(not os.path.lexists(self.directory / "private-export-removal.json"),
                    "exit_service_already_stopped")
            path = self.service_path("-job.json")
            if os.path.lexists(path):
                self.stored(request)
            else:
                publish_record(path, {"request": request, "requestDigest": digest, "complete": False})
            # Journal is durable before config, unit, control or Docker effects.
            # A completed removal may already have erased private runtime
            # material; reject resurrection before trying to read that material.
            control_path = self.service_path("-control.json")
            if os.path.lexists(control_path):
                require(self.control(request)["running"], "exit_service_already_stopped")
            self.runtime(request)
            _, _, plan = self.paths(request)
            if os.path.lexists(plan):
                require(private_record(plan) == request, "exit_service_plan_conflict")
            else:
                publish_record(plan, request)
            if os.path.lexists(control_path):
                require(self.control(request)["running"], "exit_service_already_stopped")
            else:
                publish_record(control_path, {
                    "version": 1, "planDigest": digest, "running": True, "revision": request["revision"],
                })
            name, _, _ = self.paths(request)
            self.manager.guard(name, missing=True)
            self.unit_file(request, create=True)
            self.manager.reload()
            self.manager.enable(name)
        finally:
            os.close(fd)
        return self.poll(request)

    def poll(self, request):
        record = self.stored(request)
        control = self.control(request)
        name, _, _ = self.paths(request)
        if control["running"]:
            self.unit_file(request)
            active = self.manager.active(name)
            runtime = self.runtime(request)
            container = runtime.owned()
            processes = bool(container is not None and container["State"]["Running"]
                             and runtime.status(container) is not None)
        else:
            active, processes = False, False
        return {**{key: request[key] for key in ("version", "pairId", "operationId", "revision", "step")},
            "requestDigest": record["requestDigest"], "complete": record["complete"],
            "desiredRunning": control["running"], "unitActive": active, "processesRunning": processes,
        }

    def tick(self, request):
        try:
            fd = locked(self.service_path("-job.lock"))
        except BlockingIOError:
            return None
        try:
            record = self.stored(request)
            control = self.control(request)
            runtime = self.runtime(request, removal=not control["running"])
            if not control["running"]:
                runtime.remove()
                return False
            if runtime.reconcile_processes() and not record["complete"]:
                record["complete"] = True
                publish_record(self.service_path("-job.json"), record)
            return True
        finally:
            os.close(fd)

    def stop(self, request, removal):
        digest = self.validate_request(request)
        require(isinstance(removal, dict) and set(removal) == {
            "version", "pairId", "operationId", "revision", "step", "workerBundle", "topologyDigest", "planDigest"
        } and type(removal["version"]) is int and removal["version"] == 1
                and all(removal[name] == request[name]
                        for name in ("pairId", "operationId", "workerBundle", "topologyDigest"))
                and removal["step"] == "remove-" + self.role and removal["planDigest"] == digest
                and revision(removal["revision"]) and int(removal["revision"]) > int(request["revision"]),
                "invalid_exit_service_removal")
        try:
            fd = locked(self.service_path("-job.lock"))
        except BlockingIOError:
            return {**{key: removal[key] for key in ("version", "pairId", "operationId", "revision", "step")},
                "requestDigest": hashlib.sha256(canonical(removal)).hexdigest(), "complete": False,
            }
        try:
            self.stored(request)
            control = self.control(request)
            require(control["running"] or control["revision"] == removal["revision"],
                    "exit_service_removal_revision_conflict")
            publish_record(self.service_path("-control.json"), {
                "version": 1, "planDigest": digest, "running": False, "revision": removal["revision"],
            })
            # Keep user mutations out until credential cleanup is complete.
            # Supervisor ticks use a nonblocking lock, so systemd shutdown does
            # not need this lock to make progress.
            name, _, _ = self.paths(request)
            path = self.manager.directory / name
            try:
                if os.path.lexists(path):
                    self.unit_file(request)
                    self.manager.disable(name)
            finally:
                self.runtime(request, removal=True).remove()
            if os.path.lexists(path):
                self.unit_file(request)
                path.unlink()
                self.sync_units()
                self.manager.reload()
            from exit_material_job import ExitMaterialJob
            ExitMaterialJob(self.directory).clean_registered_exports(request["pairId"])
            from import_staged import clean_registered_private_inputs
            clean_registered_private_inputs(self.directory, request["pairId"])
            erase_stopped_private_material(self.directory, self.role)
            return {**{key: removal[key] for key in ("version", "pairId", "operationId", "revision", "step")},
                "requestDigest": hashlib.sha256(canonical(removal)).hexdigest(), "complete": True,
            }
        finally:
            os.close(fd)


class EntryServiceJob(ExitServiceJob):
    role = "entry"
    validate_request = staticmethod(validate_entry)

    def __init__(self, directory, manager=None, runtime_factory=MaterialEntryRuntime):
        super().__init__(directory, manager, runtime_factory)

    def runtime(self, request, removal=False):
        self.validate_request(request)
        if removal:
            factory = getattr(self.runtime_factory, "for_removal", self.runtime_factory)
            return factory(request, self.directory)
        require(hashlib.sha256(private_bytes(self.directory / "gateway.json")).hexdigest()
                == request["gatewayDigest"], "entry_service_gateway_changed")
        return self.runtime_factory(request, self.directory)

    def poll(self, request):
        record = self.stored(request)
        control = self.control(request)
        name, _, _ = self.paths(request)
        active, processes = False, False
        if control["running"]:
            self.unit_file(request)
            active = self.manager.active(name)
            runtime = self.runtime(request)
            container = runtime.owned(runtime.entry_name, "entry")
            processes = bool(container is not None and container["State"]["Running"]
                             and runtime.listener_running(container))
        return {**{key: request[key] for key in ("version", "pairId", "operationId", "revision", "step")},
                "requestDigest": record["requestDigest"], "complete": record["complete"],
                "desiredRunning": control["running"], "unitActive": active, "processesRunning": processes}

    def tick(self, request):
        try:
            fd = locked(self.service_path("-job.lock"))
        except BlockingIOError:
            return None
        try:
            record = self.stored(request)
            control = self.control(request)
            runtime = self.runtime(request, removal=not control["running"])
            if not control["running"]:
                runtime.remove()
                return False
            activation = self.activation(request)
            complete = runtime.reconcile(True) if activation is not None else runtime.reconcile_closed()
            if complete and not record["complete"]:
                record["complete"] = True
                publish_record(self.service_path("-job.json"), record)
            return True
        finally:
            os.close(fd)

    def validate_activation(self, request, action):
        require(isinstance(action, dict) and set(action) == {
            "version", "pairId", "operationId", "revision", "step", "workerBundle", "topologyDigest", "planDigest"
        } and type(action["version"]) is int and action["version"] == 1
                and all(action[name] == request[name] for name in (
                    "pairId", "operationId", "workerBundle", "topologyDigest"))
                and action["step"] == "activate" and revision(action["revision"])
                and int(action["revision"]) == int(request["revision"]) + 2
                and action["planDigest"] == self.validate_request(request), "invalid_entry_service_activation")
        return action

    def activation(self, request):
        path = self.service_path("-activation.json")
        if not os.path.lexists(path):
            return None
        return self.validate_activation(request, private_record(path))

    def verify_closed(self, request, action):
        require(isinstance(action, dict) and action.get("step") == "verify"
                and revision(action.get("revision")), "invalid_entry_service_verification")
        activation = {**action, "step": "activate", "revision": str(int(action["revision"]) + 1)}
        self.validate_activation(request, activation)
        try:
            fd = locked(self.service_path("-job.lock"))
        except BlockingIOError:
            return {**{key: action[key] for key in ("version", "pairId", "operationId", "revision", "step")},
                    "requestDigest": hashlib.sha256(canonical(action)).hexdigest(), "complete": False}
        try:
            require(self.stored(request)["complete"] and self.control(request)["running"]
                    and self.activation(request) is None, "entry_service_not_prepared_closed")
            complete = self.runtime(request).activation_ready(False)
            return {**{key: action[key] for key in ("version", "pairId", "operationId", "revision", "step")},
                    "requestDigest": hashlib.sha256(canonical(action)).hexdigest(), "complete": complete}
        finally:
            os.close(fd)

    def activate(self, request, action):
        self.validate_activation(request, action)
        try:
            fd = locked(self.service_path("-job.lock"))
        except BlockingIOError:
            return {**{key: action[key] for key in ("version", "pairId", "operationId", "revision", "step")},
                    "requestDigest": hashlib.sha256(canonical(action)).hexdigest(), "complete": False}
        try:
            require(self.stored(request)["complete"] and self.control(request)["running"],
                    "entry_service_not_prepared_or_stopped")
            old = self.activation(request)
            require(old is None or old == action, "entry_service_activation_conflict")
            runtime = self.runtime(request)
            if old is None:
                require(runtime.activation_ready(False), "entry_service_not_currently_verified_closed")
                # Durable desired state precedes any admission effect. The
                # supervisor rechecks health/listener/namespace on every tick.
                publish_record(self.service_path("-activation.json"), action)
            complete = runtime.activation_ready(True)
            return {**{key: action[key] for key in ("version", "pairId", "operationId", "revision", "step")},
                "requestDigest": hashlib.sha256(canonical(action)).hexdigest(), "complete": complete,
            }
        finally:
            os.close(fd)

    def manage_user(self, request, action, action_digest=None):
        require(isinstance(action, dict) and set(action) == {
            "version", "pairId", "planDigest", "operationId", "expectedRevision", "action", "userId", "name"
        } and action["pairId"] == request["pairId"]
                and action["planDigest"] == self.validate_request(request), "invalid_entry_user_action")
        if action_digest is None:
            action_digest = hashlib.sha256(canonical(action)).hexdigest()
        require(isinstance(action_digest, str) and re.fullmatch(r"[0-9a-f]{64}", action_digest),
                "invalid_entry_user_action_digest")
        try:
            fd = locked(self.service_path("-job.lock"))
        except BlockingIOError:
            return {"version": 1, "pairId": request["pairId"],
                    "planDigest": self.validate_request(request), "busy": True}
        try:
            require(self.stored(request)["complete"] and self.activation(request) is not None,
                    "entry_users_not_activated")
            runtime = self.runtime(request)
            owner = runtime.users_owner()
            if action["action"] == "issue" and not owner.has_operation(action["operationId"]):
                require(self.control(request)["running"] and runtime.activation_ready(True),
                        "entry_user_issue_path_not_currently_verified")
            inner = {key: value for key, value in action.items() if key not in ("pairId", "planDigest")}
            inner["baseDigest"] = owner.binding
            receipt = owner.apply(inner)
            # Never start a stopped service to acknowledge membership changes.
            applied = self.control(request)["running"] and runtime.activation_ready(True)
            return {"version": 1, "pairId": request["pairId"], "planDigest": action["planDigest"],
                    "receipt": receipt, "committed": True, "applied": bool(applied),
                    "currentRevision": owner.summary()["revision"], "actionDigest": action_digest}
        finally:
            os.close(fd)

    def list_users(self, request):
        try:
            fd = locked(self.service_path("-job.lock"))
        except BlockingIOError:
            return {"version": 1, "pairId": request["pairId"],
                    "planDigest": self.validate_request(request), "busy": True}
        try:
            require(self.stored(request)["complete"] and self.activation(request) is not None,
                    "entry_users_not_activated")
            return {**self.runtime(request).users_owner().summary(), "pairId": request["pairId"],
                    "planDigest": self.validate_request(request)}
        finally:
            os.close(fd)

    def diagnose(self, request, nonce):
        require(isinstance(nonce, str) and re.fullmatch(r"[0-9a-f]{32}", nonce),
                "invalid_diagnostic_nonce")
        digest = self.validate_request(request)
        code, instance = self.runtime(request).diagnostic()
        return {"version": 1, "pairId": request["pairId"], "planDigest": digest,
                "nonce": nonce, "instanceId": instance, "code": code}

    def user_export_digest(self, request, action):
        from entry_user_material import user_id
        require(isinstance(action, dict) and set(action) == {
            "version", "pairId", "planDigest", "userId", "usersRevision", "usersConfigDigest"
        } and type(action["version"]) is int and action["version"] == 1
                and action["pairId"] == request["pairId"]
                and action["planDigest"] == self.validate_request(request)
                and isinstance(action["usersRevision"], str)
                and re.fullmatch(r"0|[1-9][0-9]{0,17}", action["usersRevision"])
                and isinstance(action["usersConfigDigest"], str)
                and re.fullmatch(r"[0-9a-f]{64}", action["usersConfigDigest"]), "invalid_entry_user_export")
        user_id(action["userId"])
        return hashlib.sha256(canonical(action)).hexdigest()

    def export_user(self, request, action, uid, root=Path("/var/lib/amnezia-two-hop-user-exports")):
        from exit_material_job import ExitMaterialJob
        digest = self.user_export_digest(request, action)
        try:
            fd = locked(self.service_path("-job.lock"))
        except BlockingIOError:
            return {"version": 1, "pairId": request["pairId"],
                    "planDigest": self.validate_request(request), "busy": True}
        try:
            require(self.stored(request)["complete"] and self.control(request)["running"]
                    and self.activation(request) is not None, "entry_user_export_not_activated")
            runtime = self.runtime(request)
            require(runtime.activation_ready(True), "entry_user_export_path_not_currently_verified")
            owner = runtime.users_owner()
            desired = owner.desired()
            require(desired["revision"] == action["usersRevision"]
                    and desired["configDigest"] == action["usersConfigDigest"], "entry_user_export_state_changed")
            payload = canonical({
                "version": 1, "pairId": request["pairId"], "requestDigest": digest,
                "planDigest": self.validate_request(request),
                "materialDigest": runtime.listener_config["materialDigest"],
                "protocol": request["runtime"]["entryProtocol"],
                "nativeProfile": owner.private_profile(action["userId"], action["usersRevision"]),
            })
            return ExitMaterialJob(self.directory).publish_export(request, {
                "requestDigest": digest, "materialDigest": runtime.listener_config["materialDigest"]
            }, uid, payload, root, filename="device-profile.json")
        finally:
            os.close(fd)

    def clean_user_export(self, request, action, uid, sha256, root=Path("/var/lib/amnezia-two-hop-user-exports")):
        from exit_material_job import ExitMaterialJob
        self.stored(request)
        digest = self.user_export_digest(request, action)
        return ExitMaterialJob(self.directory).clean_snapshot(
            request["pairId"], digest, uid, sha256, root, filename="device-profile.json")

    def inspect_user_export(self, request, action, uid, root=Path("/var/lib/amnezia-two-hop-user-exports")):
        """Recover public cleanup metadata, never reissue a stale private profile."""
        self.stored(request)
        digest = self.user_export_digest(request, action)
        require(type(uid) is int and uid >= 0, "invalid_entry_user_export_owner")
        absent = {"version": 1, "pairId": request["pairId"], "requestDigest": digest,
                  "uid": uid, "missing": True}
        root = Path(root)
        if not os.path.lexists(root):
            return absent
        check_directory(root, 0, private=False)
        require(root.stat().st_mode & 0o022 == 0, "unsafe_exit_export_root")
        directory = root / (str(uid) + "-" + digest)
        fd = locked(self.directory / "exit-export.lock")
        target = None
        try:
            try:
                target = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            except FileNotFoundError:
                return absent
            info = os.fstat(target)
            require(info.st_uid in (0, uid) and info.st_mode & 0o7777 == 0o700
                    and set(os.listdir(target)) <= {"device-profile.json"}, "unsafe_exit_export_directory")
            try:
                source_fd = os.open("device-profile.json", os.O_RDONLY | os.O_NOFOLLOW
                                    | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=target)
            except FileNotFoundError:
                return absent
            with os.fdopen(source_fd, "rb") as source:
                before = os.fstat(source.fileno())
                require(stat.S_ISREG(before.st_mode) and before.st_uid in (0, uid)
                        and before.st_nlink == 1 and before.st_mode & 0o7777 == 0o600
                        and before.st_size <= 131072, "unsafe_exit_export_file")
                raw = source.read(131073)
                after = os.fstat(source.fileno())
            fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_nlink")
            require(all(getattr(before, field) == getattr(after, field) for field in fields),
                    "exit_export_changed_during_read")
            snapshot = json.loads(raw, object_pairs_hook=object_pairs)
            require(isinstance(snapshot, dict) and snapshot.get("version") == 1
                    and snapshot.get("pairId") == request["pairId"]
                    and snapshot.get("requestDigest") == digest
                    and snapshot.get("planDigest") == self.validate_request(request)
                    and isinstance(snapshot.get("materialDigest"), str)
                    and re.fullmatch(r"[0-9a-f]{64}", snapshot["materialDigest"]),
                    "entry_user_export_snapshot_changed")
            return {"version": 1, "pairId": request["pairId"], "requestDigest": digest,
                    "uid": uid, "materialDigest": snapshot["materialDigest"],
                    "path": str(directory / "device-profile.json"), "bytes": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest()}
        finally:
            if target is not None:
                os.close(target)
            os.close(fd)

    def export_device(self, request, uid, root=Path("/var/lib/amnezia-two-hop-device-exports")):
        from exit_material_job import ExitMaterialJob
        try:
            fd = locked(self.service_path("-job.lock"))
        except BlockingIOError:
            return {"version": 1, "pairId": request["pairId"],
                    "planDigest": self.validate_request(request), "busy": True}
        try:
            require(self.stored(request)["complete"] and self.control(request)["running"],
                    "entry_device_export_not_prepared_or_stopped")
            activation = self.activation(request)
            require(activation is not None, "entry_device_export_not_activated")
            runtime = self.runtime(request)
            require(runtime.activation_ready(True), "entry_device_export_path_not_currently_verified")
            digest = hashlib.sha256(canonical(activation)).hexdigest()
            material = private_record(self.directory / "entry-material/material.json")
            require(hashlib.sha256(canonical(material)).hexdigest() == runtime.listener_config["materialDigest"],
                    "entry_device_export_material_changed")
            native = material["material"]["nativeProfile"]
            if request["runtime"]["entryProtocol"] == "amnezia-ssxray":
                owner = runtime.users_owner()
                native = owner.private_profile(owner.shared_id, owner.desired()["revision"])
            payload = canonical({
                "version": 1, "pairId": request["pairId"], "requestDigest": digest,
                "planDigest": self.validate_request(request),
                "materialDigest": runtime.listener_config["materialDigest"],
                "protocol": request["runtime"]["entryProtocol"], "nativeProfile": native,
            })
            receipt = {"requestDigest": digest, "materialDigest": runtime.listener_config["materialDigest"]}
            return ExitMaterialJob(self.directory).publish_export(request, receipt, uid, payload, root,
                                                                  filename="device-profile.json")
        finally:
            os.close(fd)

    def clean_device_export(self, request, uid, sha256, root=Path("/var/lib/amnezia-two-hop-device-exports")):
        from exit_material_job import ExitMaterialJob
        self.stored(request)
        activation = self.activation(request)
        require(activation is not None, "entry_device_export_not_activated")
        digest = hashlib.sha256(canonical(activation)).hexdigest()
        # Cleanup is exact-hash and remains possible after stop/private-key loss.
        return ExitMaterialJob(self.directory).clean_snapshot(
            request["pairId"], digest, uid, sha256, root, filename="device-profile.json")


class PartialRoleRollback:
    """Revoke a bound partial role without completing its installation.

    Public plans/journals survive for exact replay. Only the existing private
    leaf allowlist and inspected owned containers can be removed.
    """
    def __init__(self, directory, manager=None, docker=None):
        self.directory = Path(directory)
        check_directory(self.directory, 0)
        self.manager = manager or Systemd()
        from host_runtime import Docker
        self.docker = docker or Docker()

    @staticmethod
    def validate(request):
        from image_job import validate as image
        from exit_identity_job import validate as identity
        from entry_material_job import validate as entry_material
        require(isinstance(request, dict) and set(request) == {
            "version", "pairId", "operationId", "revision", "step",
            "workerBundle", "topologyDigest", "plans",
        }, "invalid_partial_rollback")
        require(type(request["version"]) is int and request["version"] == 1
                and canonical_id(request["pairId"]) and canonical_id(request["operationId"])
                and revision(request["revision"])
                and request["step"] in ("remove-entry", "remove-exit")
                and all(isinstance(request[key], str) and re.fullmatch(r"[0-9a-f]{64}", request[key])
                        for key in ("workerBundle", "topologyDigest")),
                "invalid_partial_rollback_binding")
        role = request["step"][7:]
        plans = request["plans"]
        validators = {"image": image, "material": entry_material if role == "entry" else validate_material,
                      "service": validate_entry if role == "entry" else validate}
        if role == "exit":
            validators["identity"] = identity
        require(isinstance(plans, dict) and set(plans) <= set(validators),
                "invalid_partial_rollback_plans")
        revisions = set()
        for kind, plan in plans.items():
            validators[kind](plan)
            require(all(plan[key] == request[key]
                        for key in ("pairId", "operationId", "workerBundle", "topologyDigest"))
                    and int(plan["revision"]) < int(request["revision"])
                    and (kind == "service" or plan["role"] == role),
                    "partial_rollback_plan_binding_changed")
            revisions.add(plan["revision"])
        require(len(revisions) <= 1, "partial_rollback_mixed_revisions")
        return hashlib.sha256(canonical(request)).hexdigest()

    def containers(self, request):
        from host_runtime import PAIR_LABEL, ROLE_LABEL
        raw = self.docker.call(["container", "ls", "-aq", "--filter",
                               "label=" + PAIR_LABEL + "=" + request["pairId"]])
        require(len(raw) <= 16384, "oversized_partial_rollback_containers")
        result = []
        for identifier in raw.decode().splitlines():
            require(re.fullmatch(r"[0-9a-f]{12,64}", identifier), "invalid_partial_container_id")
            container = self.docker.inspect(identifier)
            if container is None:
                continue
            require((container["Config"].get("Labels") or {}).get(PAIR_LABEL) == request["pairId"],
                    "partial_rollback_container_owner_changed")
            result.append((identifier, container, (container["Config"].get("Labels") or {}).get(ROLE_LABEL)))
        return result

    def crypto(self, request, containers):
        from host_runtime import PAIR_LABEL, ROLE_LABEL
        role, plans = request["step"][7:], request["plans"]
        result = []
        for identifier, container, kind in containers:
            if kind not in (role + "-material", "exit-identity"):
                continue
            plan = plans.get("identity" if kind == "exit-identity" else "material")
            require(plan is not None and (kind != "exit-identity" or role == "exit"),
                    "unbound_partial_crypto")
            host = container["HostConfig"]
            target = "/identity" if kind == "exit-identity" else "/material"
            source = self.directory / kind
            check_directory(source, 0)
            mounts = container.get("Mounts", [])
            require(container["Config"]["Image"] == plan["imageId"]
                    and container.get("Image") == plan["imageId"]
                    and host.get("NetworkMode") == "none" and host.get("Privileged") is False
                    and host.get("ReadonlyRootfs") is True and host.get("CapDrop") == ["ALL"]
                    and len(mounts) == 1 and mounts[0].get("Type") == "bind"
                    and mounts[0].get("Source") == str(source) and mounts[0].get("Destination") == target
                    and mounts[0].get("RW") is True
                    and (container["Config"].get("Labels") or {}).get(PAIR_LABEL) == request["pairId"]
                    and (container["Config"].get("Labels") or {}).get(ROLE_LABEL) == kind,
                    "foreign_partial_crypto")
            result.append(identifier)
        return result

    def run_once(self, request):
        digest = self.validate(request)
        role, plans = request["step"][7:], request["plans"]
        receipt = {key: request[key] for key in ("version", "pairId", "operationId", "revision", "step")}
        receipt.update(requestDigest=digest, complete=False)
        factory = ((lambda original, directory: MaterialEntryRuntime.for_removal(
            original, directory, docker=self.docker)) if role == "entry" else
            (lambda directory, image, config: ExitRuntime.for_removal(
                directory, image, config, docker=self.docker)))
        job = (EntryServiceJob if role == "entry" else ExitServiceJob)(self.directory, self.manager, factory)
        opened = []
        try:
            # Match normal service -> private lifecycle locking. Never wait on
            # a live owner while holding a lock it needs to finish its work.
            for name in (role + "-service-job.lock", "private-input-receipts.lock", "host-job.lock"):
                opened.append(locked(self.directory / name))
            path = self.directory / (role + "-rollback.json")
            if os.path.lexists(path):
                require(private_record(path) == request, "partial_rollback_replay_conflict")
            # Validate every existing durable job against the caller's saved
            # original plans before sealing or deleting anything.
            journals = {"image-job.json": "image", role + "-material-job.json": "material",
                        role + "-service-job.json": "service"}
            if role == "exit":
                journals["exit-identity-job.json"] = "identity"
            for name, kind in journals.items():
                if os.path.lexists(self.directory / name):
                    record = private_record(self.directory / name)
                    require(kind in plans and record.get("request") == plans[kind],
                            "partial_rollback_journal_binding_changed")
            # No plan means no authority to erase that generation's private
            # directory, even if it happens to have the expected basename.
            for leaf, kind in ((role + "-material", "material"), ("exit-identity", "identity")):
                if os.path.lexists(self.directory / leaf):
                    require(kind in plans and (leaf != "exit-identity" or role == "exit"),
                            "unbound_partial_private_material")
            service = plans.get("service")
            for leaf in ("gateway.json", "gateway.pending", "request.json", "request.pending"):
                if os.path.lexists(self.directory / leaf):
                    require(role == "entry" and service is not None, "unbound_partial_private_input")
                    if leaf.startswith("gateway"):
                        require(hashlib.sha256(private_bytes(self.directory / leaf)).hexdigest()
                                == service["gatewayDigest"], "partial_gateway_binding_changed")
                    else:
                        require(private_record(self.directory / leaf) == service, "partial_request_binding_changed")
            if os.path.lexists(job.service_path(".json")):
                require(service is not None and private_record(job.service_path(".json")) == service,
                        "partial_rollback_service_binding_changed")
            name = "amnezia-two-hop-" + request["pairId"] + "-" + role + ".service"
            self.manager.guard(name, missing=True)
            unit = self.manager.directory / name
            if os.path.lexists(unit):
                require(service is not None, "unbound_partial_service")
                job.unit_file(service)
            containers = self.containers(request)
            crypto = self.crypto(request, containers)
            main = [kind for _, _, kind in containers if kind not in (role + "-material", "exit-identity")]
            require(not main or service is not None, "unbound_partial_runtime")
            runtime = job.runtime(service, removal=True) if main else None
            # Runtime.remove performs the full existing owner/image/network/
            # namespace validation; labels alone never authorize main teardown.
            publish_record(path, request)
            from exit_material_job import ExitMaterialJob
            ExitMaterialJob(self.directory, self.docker).clean_registered_exports(request["pairId"])
            # Public image work may still be finishing. Keep the removal intent
            # and seal durable, return pending, and do not acknowledge cleanup.
            opened.append(locked(self.directory / "image-job.lock"))
            if service is not None:
                if os.path.lexists(job.service_path("-control.json")):
                    job.control(service)
                publish_record(job.service_path("-control.json"), {
                    "version": 1, "planDigest": job.validate_request(service),
                    "running": False, "revision": request["revision"],
                })
            if os.path.lexists(unit):
                self.manager.disable(name)
            if runtime is not None:
                runtime.remove()
            for identifier in crypto:
                self.docker.call(["container", "rm", "--force", identifier])
                require(self.docker.inspect(identifier) is None, "partial_crypto_removal_not_acknowledged")
            require(not self.containers(request), "partial_runtime_removal_not_acknowledged")
            if os.path.lexists(unit):
                job.unit_file(service)
                unit.unlink()
                job.sync_units()
                self.manager.reload()
            require(not self.manager.active(name), "partial_service_still_active")
            erase_stopped_private_material(self.directory, role)
        except BlockingIOError:
            return receipt
        finally:
            for fd in reversed(opened):
                os.close(fd)
        from import_staged import clean_registered_private_inputs
        clean_registered_private_inputs(self.directory, request["pairId"])
        receipt["complete"] = True
        return receipt


def set_dns(directory, role, request):
    """Durable pair DNS state; the in-container runtime reconciles dnsmasq."""
    require(set(request) == {"version", "pairId", "operationId", "revision", "action"},
            "invalid_dns_request_fields")
    require(type(request["version"]) is int and request["version"] == 1, "invalid_dns_request_version")
    require(canonical_id(request["pairId"]) and canonical_id(request["operationId"]),
            "invalid_dns_request_identity")
    require(revision(request["revision"]), "invalid_dns_request_revision")
    require(request["action"] in ("dns-enable", "dns-disable"), "invalid_dns_request_action")
    directory = Path(directory)
    service = private_record(directory / (role + "-service.json"))
    require(service["pairId"] == request["pairId"], "dns_request_pair_mismatch")
    enabled = request["action"] == "dns-enable"
    record = {"version": 1, "pairId": request["pairId"], "enabled": enabled,
              "digest": hashlib.sha256(canonical({"version": 1, "pairId": request["pairId"],
                                                  "enabled": enabled})).hexdigest()}
    target = directory / ("gateway-runtime-state" if role == "entry" else "exit-runtime-state") / "dns.json"
    require(target.parent.is_dir(), "dns_runtime_state_missing")
    publish_record(target, record)
    return {"version": 1, "pairId": request["pairId"], "action": request["action"],
            "enabled": enabled, "requestDigest": hashlib.sha256(canonical(request)).hexdigest()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--request-base64")
    parser.add_argument("--entry", action="store_true")
    parser.add_argument("--uid", type=int)
    parser.add_argument("--sha256")
    parser.add_argument("--user-request", type=Path)
    parser.add_argument("--user-request-sha256")
    parser.add_argument("--diagnostic-nonce")
    mode = parser.add_mutually_exclusive_group(required=True)
    for name in ("rollback", "install", "poll", "serve", "stop", "verify-closed", "activate", "export-device", "clean-device-export",
                  "manage-user", "list-users", "export-user", "clean-user-export", "inspect-user-export", "diagnose",
                  "set-dns"):
        mode.add_argument("--" + name, action="store_true")
    args = parser.parse_args()
    require(os.geteuid() == 0, "exit_service_requires_root")
    if args.rollback:
        require(not args.entry and args.uid is None and args.sha256 is None
                and args.user_request is None and args.user_request_sha256 is None
                and isinstance(args.request_base64, str) and len(args.request_base64) <= 131072,
                "invalid_partial_rollback_arguments")
        request = json.loads(base64.b64decode(args.request_base64, validate=True), object_pairs_hook=object_pairs)
        PartialRoleRollback.validate(request)
        require(args.state_dir == Path("/opt/amnezia/two-hop") / request["pairId"] / "state"
                and Path(__file__).resolve().parent.name == request["workerBundle"],
                "wrong_partial_rollback_location")
        print(json.dumps(PartialRoleRollback(args.state_dir).run_once(request),
                         sort_keys=True, separators=(",", ":")), flush=True)
        return
    role = "entry" if args.entry else "exit"
    validator = validate_entry if args.entry else validate
    require(not args.activate or args.entry, "exit_service_cannot_activate_entry")
    require(not args.diagnose or args.entry, "exit_service_cannot_diagnose_entry")
    require((args.diagnostic_nonce is not None) == args.diagnose, "invalid_diagnostic_arguments")
    require(not args.diagnose or args.request_base64 is None, "unexpected_diagnostic_base64")
    require(not args.verify_closed or args.entry, "exit_service_cannot_verify_entry")
    users = args.manage_user or args.list_users or args.export_user or args.clean_user_export or args.inspect_user_export
    require(not users or args.entry, "exit_service_cannot_manage_entry_users")
    require(not users or args.request_base64 is None, "unexpected_entry_users_base64")
    user_action = args.manage_user or args.export_user or args.clean_user_export or args.inspect_user_export
    require(bool(args.user_request is not None) == bool(user_action)
            and bool(args.user_request_sha256 is not None) == bool(user_action),
            "invalid_entry_user_staging_arguments")
    export = args.export_device or args.clean_device_export or args.export_user or args.clean_user_export or args.inspect_user_export
    require(not export or args.entry, "exit_service_cannot_export_entry_device")
    require(export or (args.uid is None and args.sha256 is None), "unexpected_device_export_arguments")
    if args.serve or args.stop or args.activate or args.verify_closed or users or args.diagnose or args.set_dns:
        request = private_record(args.state_dir / (role + "-service.json"))
    else:
        require(isinstance(args.request_base64, str) and len(args.request_base64) <= 49152,
                "invalid_exit_service_arguments")
        request = json.loads(base64.b64decode(args.request_base64, validate=True), object_pairs_hook=object_pairs)
    validator(request)
    require(args.state_dir == Path("/opt/amnezia/two-hop") / request["pairId"] / "state"
            and Path(__file__).resolve().parent.name == request["workerBundle"], "wrong_exit_service_location")
    job = (EntryServiceJob if args.entry else ExitServiceJob)(args.state_dir)
    user_request = None
    user_input_fd = None
    if user_action:
        from import_staged import read_private
        original = os.environ.get("SUDO_UID", "0")
        require(original.isdecimal(), "wrong_entry_user_request_owner")
        raw = read_private(args.user_request, int(original), args.user_request_sha256)
        require(len(raw) <= 8192, "oversized_entry_user_request")
        user_request = json.loads(raw, object_pairs_hook=object_pairs)
        require(isinstance(user_request, dict) and user_request.get("pairId") == request["pairId"]
                and user_request.get("planDigest") == validator(request), "invalid_entry_user_action_binding")
        from import_staged import remember_private_input
        user_input_fd = remember_private_input(args.state_dir, request["pairId"], args.user_request,
                                              int(original), args.user_request_sha256)
    if args.serve:
        require(args.request_base64 is None, "invalid_exit_service_serve_arguments")
        stopping = False
        def halt(*_):
            nonlocal stopping
            stopping = True
        signal.signal(signal.SIGTERM, halt)
        signal.signal(signal.SIGINT, halt)
        while not stopping:
            result = job.tick(request)
            if result is False:
                break
            # Measured 2026-12-13: a wedged entry listener made each tick burn
            # its full status timeout under the service lock at the old 0.5 s
            # cadence (~80% lock duty), so every client user operation only
            # ever saw "busy". Back off after a completed supervision pass;
            # only lock contention (another owner is working) keeps the short
            # cadence so supervision resumes immediately after it releases.
            time.sleep(0.5 if result is None else 5.0)
        return
    try:
        if export:
            original = os.environ.get("SUDO_UID", "0")
            require(original.isdecimal() and args.uid == int(original), "wrong_entry_device_export_owner")
            require((args.sha256 is not None) == bool(args.clean_device_export or args.clean_user_export),
                    "invalid_device_export_cleanup_arguments")
            if args.export_user:
                receipt = job.export_user(request, user_request, args.uid)
            elif args.clean_user_export:
                receipt = job.clean_user_export(request, user_request, args.uid, args.sha256)
            elif args.inspect_user_export:
                receipt = job.inspect_user_export(request, user_request, args.uid)
            else:
                receipt = (job.clean_device_export(request, args.uid, args.sha256)
                           if args.clean_device_export else job.export_device(request, args.uid))
        elif args.manage_user:
            receipt = job.manage_user(request, user_request, args.user_request_sha256)
        elif args.list_users:
            receipt = job.list_users(request)
        elif args.diagnose:
            receipt = job.diagnose(request, args.diagnostic_nonce)
        elif args.set_dns:
            require(args.user_request is None and args.uid is None and args.sha256 is None,
                    "unexpected_set_dns_arguments")
            require(isinstance(args.request_base64, str) and len(args.request_base64) <= 8192,
                    "invalid_set_dns_arguments")
            dns_request = json.loads(base64.b64decode(args.request_base64, validate=True),
                                     object_pairs_hook=object_pairs)
            receipt = set_dns(args.state_dir, role, dns_request)
        elif args.stop or args.activate or args.verify_closed:
            require(isinstance(args.request_base64, str) and len(args.request_base64) <= 8192,
                    "invalid_exit_service_stop_arguments")
            removal = json.loads(base64.b64decode(args.request_base64, validate=True), object_pairs_hook=object_pairs)
            receipt = (job.verify_closed(request, removal) if args.verify_closed else
                       job.activate(request, removal) if args.activate else job.stop(request, removal))
        else:
            receipt = job.install(request) if args.install else job.poll(request)
        print(json.dumps(receipt, sort_keys=True, separators=(",", ":")), flush=True)
    finally:
        if user_input_fd is not None:
            os.close(user_input_fd)


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        category = str(error)
        # Fixed public removal diagnostics only; never print arbitrary exception
        # text/profile data to stdout or turn a failed command into a receipt.
        if category in {
            "invalid_exit_service_removal", "exit_service_removal_revision_conflict",
            "entry_removal_public_binding_changed", "entry_removal_listener_binding_changed",
            "entry_listener_owner_changed", "entry_listener_container_changed",
            "entry_listener_security_changed", "entry_listener_namespace_changed",
            "entry_listener_mounts_changed", "private_input_cleanup_conflict",
            "private_input_cleanup_changed", "unsafe_private_input_cleanup",
            "unsafe_private_cleanup_file", "unsafe_private_cleanup_directory",
            "two_hop_systemd_command_failed", "invalid_systemd_reply",
            "foreign_or_overridden_exit_service_unit", "missing_exit_service_unit",
        }:
            print(json.dumps({"version": 1, "failed": True, "category": category},
                             sort_keys=True, separators=(",", ":")), flush=True)
        raise SystemExit("two_hop_exit_service_failed"
                         + (":" + category if re.fullmatch(r"[a-z_]+", category) else ""))
    except (OSError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError):
        raise SystemExit("two_hop_exit_service_failed")
