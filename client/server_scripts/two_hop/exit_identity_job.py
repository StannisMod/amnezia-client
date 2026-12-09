#!/usr/bin/env python3
"""Initialize an exit-only durable signing identity, never an entry/profile key.

This acknowledges identity initialization only. It neither starts a VPN listener
nor admits entry traffic nor authorizes issuing a device profile.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

from gateway_runtime import object_pairs, private_json, require, save_private
from host_runtime import Docker, PAIR_LABEL, ROLE_LABEL
from image_job import ImageJob, REQUEST_FIELDS, SOURCE_LABEL, locked, validate as validate_image
from import_staged import check_directory


def validate(request):
    require(isinstance(request, dict) and set(request) == REQUEST_FIELDS | {"imageId"},
            "invalid_exit_identity_request")
    validate_image({field: request[field] for field in REQUEST_FIELDS})
    require(request["role"] == "exit" and isinstance(request["imageId"], str)
            and re.fullmatch(r"sha256:[0-9a-f]{64}", request["imageId"]), "invalid_exit_identity_image")
    return hashlib.sha256(json.dumps(request, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def public_key(encoded):
    require(isinstance(encoded, str), "invalid_exit_public_key")
    raw = base64.b64decode(encoded, validate=True)
    require(len(raw) == 32 and base64.b64encode(raw).decode() == encoded, "invalid_exit_public_key")
    return encoded


def check_identity_file(identity, required):
    try:
        info = identity.lstat()
    except FileNotFoundError:
        require(not required, "completed_exit_identity_missing")
        return
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
            and info.st_mode & 0o077 == 0 and info.st_size <= 16384, "unsafe_exit_identity_file")


class ExitIdentityJob:
    def __init__(self, directory, docker=None):
        self.directory = Path(directory)
        check_directory(self.directory, 0)
        require(not any(c in str(self.directory) for c in (",", "\n", "\r", "\x00")),
                "unsafe_exit_identity_mount")
        self.docker = docker or Docker()

    def run_once(self, request):
        validate(request)
        from import_staged import begin_private_effect
        lifecycle = begin_private_effect(self.directory)
        try:
            return self._run_once(request)
        finally:
            os.close(lifecycle)

    def _run_once(self, request):
        digest = validate(request)
        # Binding the completed image job prevents adopting a tag, another host
        # role, or a result from a different pending operation/topology.
        image = ImageJob(self.directory).status()
        require(image["complete"] is True and image["failed"] is False
                and image["imageId"] == request["imageId"]
                and all(image[field] == request[field] for field in REQUEST_FIELDS),
                "exit_identity_image_job_mismatch")
        fd = locked(self.directory / "exit-identity-job.lock")
        try:
            path = self.directory / "exit-identity-job.json"
            try:
                stored = private_json(path, maximum=8192)
            except FileNotFoundError:
                stored = None
            if stored is None:
                stored = {"request": request, "complete": False, "publicKey": None}
                save_private(path, stored)
            else:
                require(set(stored) == {"request", "complete", "publicKey"}
                        and stored["request"] == request and type(stored["complete"]) is bool,
                        "exit_identity_job_conflict")
                if stored["complete"]:
                    public_key(stored["publicKey"])
                else:
                    require(stored["publicKey"] is None, "invalid_pending_exit_identity")
            inspected = json.loads(self.docker.call(["image", "inspect", request["imageId"]]))
            require(isinstance(inspected, list) and len(inspected) == 1
                    and inspected[0].get("Id") == request["imageId"]
                    and (inspected[0].get("Config", {}).get("Labels") or {}).get(SOURCE_LABEL)
                        == request["sourceDigest"], "exit_identity_image_source_mismatch")
            identity_directory = self.directory / "exit-identity"
            if not stored["complete"]:
                try:
                    identity_directory.mkdir(mode=0o700)
                except FileExistsError:
                    pass
            check_directory(identity_directory, 0)
            identity = identity_directory / "identity.json"
            check_identity_file(identity, stored["complete"])
            # Only public paths/pair identity enter argv. The native helper owns
            # random generation and exclusive publication of the private seed.
            raw = self.docker.call([
                "run", "--rm", "--network", "none", "--read-only", "--user", "0:0",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--cpus", "1", "--memory", "64m", "--memory-swap", "64m", "--pids-limit", "64",
                "--label", PAIR_LABEL + "=" + request["pairId"],
                "--label", ROLE_LABEL + "=exit-identity",
                "--mount", f"type=bind,source={identity_directory},target=/identity",
                "--entrypoint", "/usr/local/bin/amnezia-two-hop-health", request["imageId"],
                "--initialize-identity", "/identity/identity.json", "--pair-id", request["pairId"],
            ])
            require(len(raw) <= 4096, "oversized_exit_identity_receipt")
            check_identity_file(identity, True)
            public = json.loads(raw, object_pairs_hook=object_pairs)
            require(isinstance(public, dict) and set(public) == {"version", "pairId", "publicKey"}
                    and type(public["version"]) is int and public["version"] == 1
                    and public["pairId"] == request["pairId"], "invalid_exit_identity_receipt")
            pin = public_key(public["publicKey"])
            if stored["complete"]:
                require(pin == stored["publicKey"], "exit_identity_pin_changed")
            else:
                stored.update(complete=True, publicKey=pin)
                save_private(path, stored)
            return {**request, "requestDigest": digest, "complete": True, "publicKey": pin}
        finally:
            os.close(fd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--request-base64", required=True)
    args = parser.parse_args()
    require(os.geteuid() == 0 and len(args.request_base64) <= 8192, "invalid_exit_identity_arguments")
    request = json.loads(base64.b64decode(args.request_base64, validate=True), object_pairs_hook=object_pairs)
    validate(request)
    require(Path(__file__).resolve().parent.name == request["workerBundle"], "wrong_exit_identity_worker_bundle")
    require(Path(args.state_dir) == Path("/opt/amnezia/two-hop") / request["pairId"] / "state",
            "wrong_exit_identity_state_directory")
    receipt = ExitIdentityJob(args.state_dir).run_once(request)
    print(json.dumps(receipt, sort_keys=True, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        category = str(error)
        # Fixed job categories only (require() tokens); anything else never
        # reaches the client. SystemExit prints this to stderr.
        raise SystemExit("two_hop_exit_identity_job_failed"
                         + (":" + category if re.fullmatch(r"[a-z0-9_]+", category) else ""))
    except (OSError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError):
        raise SystemExit("two_hop_exit_identity_job_failed")
