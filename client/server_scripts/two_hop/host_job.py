#!/usr/bin/env python3
"""Durable closed-entry preparation receipts for the staged host runtime.

Only prepare-entry is implemented. This is not the cross-host installer.
Persist the request before effects; a lost SSH reply is retried with the same
operation identity/revision/payload. Completion receipts are historical evidence,
never a substitute for current health or permission to issue device profiles.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import uuid

from gateway_runtime import private_bytes, private_json, require, save_private
from host_runtime import MaterialEntryRuntime


def canonical_id(value):
    return isinstance(value, str) and str(uuid.UUID(value)) == value and uuid.UUID(value).int != 0


def validate(request):
    require(isinstance(request, dict) and set(request) == {
        "version", "pairId", "operationId", "revision", "step", "runtime",
        "workerBundle", "gatewayDigest", "topologyDigest",
    }, "invalid_host_job_fields")
    require(type(request["version"]) is int and request["version"] == 1, "invalid_host_job_version")
    require(canonical_id(request["pairId"]) and canonical_id(request["operationId"]),
            "invalid_host_job_identity")
    revision = request["revision"]
    require(isinstance(revision, str) and re.fullmatch(r"[1-9][0-9]{0,19}", revision)
            and int(revision) < (1 << 64) - 1, "invalid_host_job_revision")
    require(request["step"] == "prepare-entry", "unsupported_host_job_step")
    require(isinstance(request["workerBundle"], str)
            and re.fullmatch(r"[0-9a-f]{64}", request["workerBundle"]), "invalid_worker_bundle")
    require(isinstance(request["gatewayDigest"], str)
            and re.fullmatch(r"[0-9a-f]{64}", request["gatewayDigest"]), "invalid_gateway_digest")
    require(isinstance(request["topologyDigest"], str)
            and re.fullmatch(r"[0-9a-f]{64}", request["topologyDigest"]), "invalid_topology_digest")
    runtime = request["runtime"]
    require(isinstance(runtime, dict) and set(runtime) == {
        "gatewayImage", "entryImage", "entryProtocol", "entryPort", "entryTransport",
    }, "invalid_host_job_runtime")
    return hashlib.sha256(json.dumps(request, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class HostJob:
    def __init__(self, directory, runtime_factory=None):
        self.directory = Path(directory)
        self.runtime_factory = runtime_factory

    def run_once(self, request):
        digest = validate(request)
        require(not os.path.lexists(self.directory / "private-export-removal.json"),
                "host_job_already_stopped")
        settings = request["runtime"]
        # The real factory validates the private directory and image/endpoint
        # constraints before any lock/journal or Docker side effect.
        runtime = MaterialEntryRuntime(request, self.directory) if self.runtime_factory is None else self.runtime_factory(
            request["pairId"], self.directory, settings["gatewayImage"], settings["entryImage"],
            settings["entryProtocol"], settings["entryPort"], settings["entryTransport"])
        require(hashlib.sha256(private_bytes(self.directory / "gateway.json")).hexdigest()
                == request["gatewayDigest"], "staged_gateway_digest_mismatch")
        fd = os.open(self.directory / "host-job.lock",
                     os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and info.st_mode & 0o077 == 0, "unsafe_host_job_lock")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            require(not os.path.lexists(self.directory / "private-export-removal.json"),
                    "host_job_already_stopped")
            path = self.directory / "host-job.json"
            receipt = {
                "version": 1, "pairId": request["pairId"], "operationId": request["operationId"],
                "revision": request["revision"], "step": request["step"], "requestDigest": digest,
            }
            try:
                stored = private_json(path, maximum=16384)
            except FileNotFoundError:
                stored = None
            if stored is not None:
                require(set(stored) == {"request", "receipt", "complete"}
                        and type(stored["complete"]) is bool
                        and stored["request"] == request and stored["receipt"] == receipt,
                        "host_job_conflict_reconcile_existing_operation")
                if stored["complete"]:
                    return {**receipt, "complete": True}
            else:
                save_private(path, {"request": request, "receipt": receipt, "complete": False})
            # Exceptions/termination leave a durable pending request. A retry
            # reconciles actual Docker state rather than assuming failure or
            # acknowledging an effect whose reply was lost.
            complete = runtime.reconcile_closed() is True
            if complete:
                save_private(path, {"request": request, "receipt": receipt, "complete": True})
            return {**receipt, "complete": complete}
        finally:
            os.close(fd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--request", required=True)
    parser.add_argument("--state-dir", required=True)
    args = parser.parse_args()
    require(os.geteuid() == 0, "host_job_requires_root")
    request = private_json(args.request, maximum=16384)
    validate(request)
    require(Path(__file__).resolve().parent.name == request["workerBundle"], "wrong_host_worker_bundle")
    receipt = HostJob(args.state_dir).run_once(request)
    print(json.dumps(receipt, sort_keys=True, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        category = str(error)
        # Fixed job categories only (require() tokens); anything else never
        # reaches the client. SystemExit prints this to stderr.
        raise SystemExit("two_hop_host_job_failed"
                         + (":" + category if re.fullmatch(r"[a-z0-9_]+", category) else ""))
    except (OSError, RuntimeError, TypeError, KeyError, subprocess.SubprocessError):
        # Never forward decoder/native configuration/tool errors or credentials.
        raise SystemExit("two_hop_host_job_failed")
