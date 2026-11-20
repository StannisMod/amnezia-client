#!/usr/bin/env python3
"""Bound exit material initialization; never activation or profile issuance."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess

from exit_identity_job import ExitIdentityJob, validate as validate_identity
from gateway_runtime import object_pairs, private_json, require, save_private
from host_runtime import Docker, PAIR_LABEL, ROLE_LABEL
from image_job import locked
from import_staged import check_directory


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def validate(request):
    require(isinstance(request, dict) and "protocolSpec" in request,
            "invalid_exit_material_request")
    identity = {name: value for name, value in request.items() if name != "protocolSpec"}
    validate_identity(identity)
    spec = request["protocolSpec"]
    require(isinstance(spec, dict) and set(spec) == {
        "protocol", "endpoint", "port", "network", "mtu", "awg"
    } and spec["protocol"] in ("amnezia-wireguard", "amnezia-awg2")
            and len(canonical(spec)) <= 16384, "invalid_exit_material_protocol")
    require(isinstance(spec["awg"], dict) and "HeaderProtectionKey" not in spec["awg"],
            "private_awg_option_in_public_material_request")
    return hashlib.sha256(canonical(request)).hexdigest(), identity


def check_material(path, required):
    try:
        info = path.lstat()
    except FileNotFoundError:
        require(not required, "completed_exit_material_missing")
        return
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
            and info.st_mode & 0o7777 == 0o600 and info.st_size <= 131072,
            "unsafe_exit_material_file")


class ExitMaterialJob:
    def __init__(self, directory, docker=None):
        self.directory = Path(directory)
        check_directory(self.directory, 0)
        require(not any(c in str(self.directory) for c in (",", "\n", "\r", "\x00")),
                "unsafe_exit_material_mount")
        self.docker = docker or Docker()

    def run_once(self, request):
        digest, identity_request = validate(request)
        # Do not turn a pending identity into a material-generation prerequisite.
        identity = private_json(self.directory / "exit-identity-job.json", maximum=8192)
        require(identity.get("complete") is True and identity.get("request") == identity_request,
                "exit_material_identity_not_complete")
        fd = locked(self.directory / "exit-material-job.lock")
        try:
            path = self.directory / "exit-material-job.json"
            try:
                stored = private_json(path, maximum=32768)
            except FileNotFoundError:
                stored = None
            if stored is None:
                stored = {"request": request, "complete": False, "materialDigest": None}
                save_private(path, stored)
            require(set(stored) == {"request", "complete", "materialDigest"}
                    and stored["request"] == request and type(stored["complete"]) is bool,
                    "exit_material_job_conflict")
            if stored["complete"]:
                require(isinstance(stored["materialDigest"], str)
                        and len(stored["materialDigest"]) == 64
                        and all(c in "0123456789abcdef" for c in stored["materialDigest"]),
                        "invalid_completed_exit_material_digest")
            else:
                require(stored["materialDigest"] is None, "invalid_pending_exit_material_digest")
            # Recheck the current image source and the actual unchanged private
            # identity, not just a historical completed receipt.
            ExitIdentityJob(self.directory, self.docker).run_once(identity_request)
            material_directory = self.directory / "exit-material"
            if not stored["complete"]:
                try:
                    material_directory.mkdir(mode=0o700)
                except FileExistsError:
                    pass
            check_directory(material_directory, 0)
            check_material(material_directory / "material.json", stored["complete"])
            # All argv is public. The isolated container creates/reads secrets
            # only through this private exit-owned directory.
            code = (
                "import base64,json,sys;"
                "sys.path.insert(0,'/opt/amnezia/two_hop');"
                "from exit_protocol_data import initialize_wireguard;"
                "s=json.loads(base64.b64decode(sys.argv[1]));"
                "r=initialize_wireguard('/material',s,sys.argv[2]);"
                "print(json.dumps(r,sort_keys=True,separators=(',',':')))"
            )
            raw = self.docker.call([
                "run", "--rm", "--network", "none", "--read-only", "--user", "0:0",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--cpus", "1", "--memory", "64m", "--memory-swap", "64m", "--pids-limit", "64",
                "--label", PAIR_LABEL + "=" + request["pairId"],
                "--label", ROLE_LABEL + "=exit-material",
                "--mount", f"type=bind,source={material_directory},target=/material",
                "--entrypoint", "python3", request["imageId"], "-I", "-c", code,
                base64.b64encode(canonical(request["protocolSpec"])).decode(), digest,
            ])
            require(len(raw) <= 4096, "oversized_exit_material_receipt")
            receipt = json.loads(raw, object_pairs_hook=object_pairs)
            require(isinstance(receipt, dict) and set(receipt) == {
                "version", "binding", "complete", "materialDigest"
            } and type(receipt["version"]) is int and receipt["version"] == 1
                    and receipt["binding"] == digest and receipt["complete"] is True,
                    "invalid_exit_material_receipt")
            check_material(material_directory / "material.json", True)
            record = private_json(material_directory / "material.json", maximum=131072)
            require(record.get("binding") == digest and record.get("spec") == request["protocolSpec"]
                    and hashlib.sha256(canonical(record)).hexdigest() == receipt["materialDigest"],
                    "exit_material_receipt_file_mismatch")
            if stored["complete"]:
                require(stored["materialDigest"] == receipt["materialDigest"], "exit_material_digest_changed")
            else:
                stored.update(complete=True, materialDigest=receipt["materialDigest"])
                save_private(path, stored)
            return {**request, "requestDigest": digest, "complete": True,
                    "materialDigest": receipt["materialDigest"]}
        finally:
            os.close(fd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--request-base64", required=True)
    args = parser.parse_args()
    require(os.geteuid() == 0 and len(args.request_base64) <= 32768, "invalid_exit_material_arguments")
    request = json.loads(base64.b64decode(args.request_base64, validate=True), object_pairs_hook=object_pairs)
    validate(request)
    require(Path(__file__).resolve().parent.name == request["workerBundle"], "wrong_exit_material_bundle")
    require(Path(args.state_dir) == Path("/opt/amnezia/two-hop") / request["pairId"] / "state",
            "wrong_exit_material_state_directory")
    print(json.dumps(ExitMaterialJob(args.state_dir).run_once(request),
                     sort_keys=True, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError):
        raise SystemExit("two_hop_exit_material_job_failed")
