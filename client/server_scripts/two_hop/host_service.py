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
            path = self.service_path("-job.json")
            if os.path.lexists(path):
                self.stored(request)
            else:
                publish_record(path, {"request": request, "requestDigest": digest, "complete": False})
            # Journal is durable before config, unit, control or Docker effects.
            self.runtime(request)
            _, _, plan = self.paths(request)
            if os.path.lexists(plan):
                require(private_record(plan) == request, "exit_service_plan_conflict")
            else:
                publish_record(plan, request)
            control_path = self.service_path("-control.json")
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
        finally:
            os.close(fd)
        # Desired false is durable before stopping systemd or touching Docker.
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
        return {**{key: removal[key] for key in ("version", "pairId", "operationId", "revision", "step")},
            "requestDigest": hashlib.sha256(canonical(removal)).hexdigest(), "complete": True,
        }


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
            payload = canonical({
                "version": 1, "pairId": request["pairId"], "requestDigest": digest,
                "planDigest": self.validate_request(request),
                "materialDigest": runtime.listener_config["materialDigest"],
                "protocol": request["runtime"]["entryProtocol"], "nativeProfile": material["material"]["nativeProfile"],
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--request-base64")
    parser.add_argument("--entry", action="store_true")
    parser.add_argument("--uid", type=int)
    parser.add_argument("--sha256")
    mode = parser.add_mutually_exclusive_group(required=True)
    for name in ("install", "poll", "serve", "stop", "verify-closed", "activate", "export-device", "clean-device-export"):
        mode.add_argument("--" + name, action="store_true")
    args = parser.parse_args()
    require(os.geteuid() == 0, "exit_service_requires_root")
    role = "entry" if args.entry else "exit"
    validator = validate_entry if args.entry else validate
    require(not args.activate or args.entry, "exit_service_cannot_activate_entry")
    require(not args.verify_closed or args.entry, "exit_service_cannot_verify_entry")
    export = args.export_device or args.clean_device_export
    require(not export or args.entry, "exit_service_cannot_export_entry_device")
    require(export or (args.uid is None and args.sha256 is None), "unexpected_device_export_arguments")
    if args.serve or args.stop or args.activate or args.verify_closed:
        request = private_record(args.state_dir / (role + "-service.json"))
    else:
        require(isinstance(args.request_base64, str) and len(args.request_base64) <= 49152,
                "invalid_exit_service_arguments")
        request = json.loads(base64.b64decode(args.request_base64, validate=True), object_pairs_hook=object_pairs)
    validator(request)
    require(args.state_dir == Path("/opt/amnezia/two-hop") / request["pairId"] / "state"
            and Path(__file__).resolve().parent.name == request["workerBundle"], "wrong_exit_service_location")
    job = (EntryServiceJob if args.entry else ExitServiceJob)(args.state_dir)
    if args.serve:
        require(args.request_base64 is None, "invalid_exit_service_serve_arguments")
        stopping = False
        def halt(*_):
            nonlocal stopping
            stopping = True
        signal.signal(signal.SIGTERM, halt)
        signal.signal(signal.SIGINT, halt)
        while not stopping and job.tick(request) is not False:
            time.sleep(0.5)
        return
    if export:
        original = os.environ.get("SUDO_UID", "0")
        require(original.isdecimal() and args.uid == int(original), "wrong_entry_device_export_owner")
        require((args.sha256 is not None) == args.clean_device_export, "invalid_device_export_cleanup_arguments")
        receipt = (job.clean_device_export(request, args.uid, args.sha256)
                   if args.clean_device_export else job.export_device(request, args.uid))
    elif args.stop or args.activate or args.verify_closed:
        require(isinstance(args.request_base64, str) and len(args.request_base64) <= 8192,
                "invalid_exit_service_stop_arguments")
        removal = json.loads(base64.b64decode(args.request_base64, validate=True), object_pairs_hook=object_pairs)
        receipt = (job.verify_closed(request, removal) if args.verify_closed else
                   job.activate(request, removal) if args.activate else job.stop(request, removal))
    else:
        receipt = job.install(request) if args.install else job.poll(request)
    print(json.dumps(receipt, sort_keys=True, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        category = str(error)
        raise SystemExit("two_hop_exit_service_failed"
                         + (":" + category if re.fullmatch(r"[a-z_]+", category) else ""))
    except (OSError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError):
        raise SystemExit("two_hop_exit_service_failed")
