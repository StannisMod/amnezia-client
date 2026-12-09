#!/usr/bin/env python3
"""Bound exit material initialization; never activation or profile issuance."""
import argparse
import base64
import hashlib
import json
import os
import pwd
import re
from pathlib import Path
import stat
import subprocess

from exit_identity_job import ExitIdentityJob, check_identity_file, validate as validate_identity
from gateway_runtime import object_pairs, private_json, require, save_private
from host_runtime import Docker, PAIR_LABEL, ROLE_LABEL
from image_job import locked
from import_staged import check_directory
from exit_protocol_data import private_record, publish_record


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def validate(request):
    require(isinstance(request, dict) and "protocolSpec" in request,
            "invalid_exit_material_request")
    identity = {name: value for name, value in request.items() if name != "protocolSpec"}
    validate_identity(identity)
    spec = request["protocolSpec"]
    if isinstance(spec, dict) and spec.get("protocol") == "amnezia-xray":
        from xray_material import validate as validate_xray
        validate_xray(spec)
        return hashlib.sha256(canonical(request)).hexdigest(), identity
    if isinstance(spec, dict) and spec.get("protocol") == "amnezia-ssxray":
        from exit_protocol_data import validate_shadowsocks
        validate_shadowsocks(spec)
        return hashlib.sha256(canonical(request)).hexdigest(), identity
    if isinstance(spec, dict) and spec.get("protocol") == "amnezia-openvpn":
        from openvpn_material import validate as validate_openvpn
        validate_openvpn(spec)
        return hashlib.sha256(canonical(request)).hexdigest(), identity
    require(isinstance(spec, dict) and set(spec) - {"headerProtection"} == {
        "protocol", "endpoint", "port", "network", "mtu", "awg"
    } and spec["protocol"] in ("amnezia-wireguard", "amnezia-awg2")
            and len(canonical(spec)) <= 16384, "invalid_exit_material_protocol")
    require(isinstance(spec["awg"], dict) and "HeaderProtectionKey" not in spec["awg"],
             "private_awg_option_in_public_material_request")
    from exit_protocol_data import validate_wireguard
    validate_wireguard(spec)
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
    role = "exit"
    validate_request = staticmethod(validate)

    def __init__(self, directory, docker=None):
        self.directory = Path(directory)
        check_directory(self.directory, 0)
        require(not any(c in str(self.directory) for c in (",", "\n", "\r", "\x00")),
                "unsafe_exit_material_mount")
        self.docker = docker or Docker()

    def prerequisite(self, request, identity_request):
        # Do not turn a pending identity into a material-generation prerequisite.
        identity = private_json(self.directory / "exit-identity-job.json", maximum=8192)
        require(identity.get("complete") is True and identity.get("request") == identity_request,
                "exit_material_identity_not_complete")

    def recheck(self, request, identity_request):
        # The material wrapper already owns the private lifecycle lock. Taking
        # it again on another fd would reject our own nested identity recheck.
        ExitIdentityJob(self.directory, self.docker)._run_once(identity_request)

    def run_once(self, request):
        self.validate_request(request)
        from import_staged import begin_private_effect
        lifecycle = begin_private_effect(self.directory)
        try:
            return self._run_once(request)
        finally:
            os.close(lifecycle)

    def _run_once(self, request):
        digest, identity_request = self.validate_request(request)
        self.prerequisite(request, identity_request)
        fd = locked(self.directory / (self.role + "-material-job.lock"))
        try:
            path = self.directory / (self.role + "-material-job.json")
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
            self.recheck(request, identity_request)
            material_directory = self.directory / (self.role + "-material")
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
                "sys.path.insert(0,'/opt/amnezia/two_hop');" +
                ("from openvpn_material import initialize as initialize_protocol;"
                 if request["protocolSpec"]["protocol"] == "amnezia-openvpn" else
                 "from exit_protocol_data import initialize_shadowsocks as initialize_protocol;"
                 if request["protocolSpec"]["protocol"] == "amnezia-ssxray" else
                 "from xray_material import initialize as initialize_protocol;"
                 if request["protocolSpec"]["protocol"] == "amnezia-xray" else
                 "from exit_protocol_data import initialize_wireguard as initialize_protocol;") +
                "s=json.loads(base64.b64decode(sys.argv[1]));"
                "r=initialize_protocol('/material',s,sys.argv[2]);"
                "print(json.dumps(r,sort_keys=True,separators=(',',':')))"
            )
            raw = self.docker.call([
                "run", "--rm", "--network", "none", "--read-only", "--user", "0:0",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--cpus", "1", "--memory", "64m", "--memory-swap", "64m", "--pids-limit", "64",
                "--label", PAIR_LABEL + "=" + request["pairId"],
                "--label", ROLE_LABEL + "=" + self.role + "-material",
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

    def export_client(self, request, uid, root=Path("/var/lib/amnezia-two-hop-exports")):
        require(type(uid) is int and uid >= 0, "invalid_exit_export_owner")
        pwd.getpwuid(uid)
        receipt = self.run_once(request)
        # Read only after current source/image/identity/material reconciliation.
        material_path = self.directory / "exit-material/material.json"
        check_material(material_path, True)
        material = private_json(material_path, maximum=131072)
        require(hashlib.sha256(canonical(material)).hexdigest() == receipt["materialDigest"],
                "exit_export_material_changed")
        identity_path = self.directory / "exit-identity/identity.json"
        check_identity_file(identity_path, True)
        identity = private_json(identity_path, maximum=16384)
        admin = identity.get("adminKey")
        require(isinstance(admin, str) and len(base64.b64decode(admin, validate=True)) == 32
                and base64.b64encode(base64.b64decode(admin)).decode() == admin, "invalid_exit_export_admin_key")
        payload = canonical({
            "version": 1, "pairId": request["pairId"], "requestDigest": receipt["requestDigest"],
            "materialDigest": receipt["materialDigest"],
            "protocol": request["protocolSpec"]["protocol"],
            "nativeProfile": material["material"]["nativeProfile"], "adminKey": admin,
        })
        require(len(payload) <= 131072, "oversized_exit_service_client")
        return self.publish_export(request, receipt, uid, payload, root)

    def publish_export(self, request, receipt, uid, payload, root, filename="service-client.json"):
        """Private snapshot publication only; caller must independently authorize."""
        require(type(uid) is int and uid >= 0 and isinstance(payload, bytes) and 0 < len(payload) <= 131072
                and filename in ("service-client.json", "device-profile.json"), "invalid_private_snapshot")
        account = pwd.getpwuid(uid)
        payload_digest = hashlib.sha256(payload).hexdigest()
        root = Path(root)
        try:
            root.mkdir(mode=0o711)
        except FileExistsError:
            pass
        check_directory(root, 0, private=False)
        require(root.stat().st_mode & 0o022 == 0, "unsafe_exit_export_root")
        directory = root / (str(uid) + "-" + receipt["requestDigest"])
        fd = locked(self.directory / "exit-export.lock")
        target = None
        try:
            require(not os.path.lexists(self.directory / "private-export-removal.json"),
                    "private_exports_already_stopped")
            # Public ownership receipt is durable BEFORE publishing private
            # bytes. A lost SSH response must not strand a server-side snapshot
            # when the pair is later removed.
            index_path = self.directory / "private-export-receipts.json"
            try:
                index = private_record(index_path)
            except FileNotFoundError:
                index = {"version": 1, "pairId": request["pairId"], "exports": {}}
            require(isinstance(index, dict) and set(index) == {"version", "pairId", "exports"}
                    and type(index["version"]) is int and index["version"] == 1
                    and index["pairId"] == request["pairId"] and isinstance(index["exports"], dict),
                    "invalid_private_export_receipts")
            record = {"root": str(root), "uid": uid, "requestDigest": receipt["requestDigest"],
                      "sha256": payload_digest, "fileName": filename}
            record_key = hashlib.sha256(canonical(record)).hexdigest()
            index["exports"][record_key] = record
            require(len(canonical(index)) <= 131072, "private_export_receipts_full")
            publish_record(index_path, index)
            try:
                directory.mkdir(mode=0o700)
            except FileExistsError:
                pass
            target = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            info = os.fstat(target)
            require(info.st_uid in (0, uid) and info.st_mode & 0o7777 == 0o700
                    and set(os.listdir(target)) <= {filename}, "unsafe_exit_export_directory")
            try:
                source_fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW
                                    | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=target)
            except FileNotFoundError:
                source_fd = None
            if source_fd is not None:
                with os.fdopen(source_fd, "rb") as source:
                    before = os.fstat(source.fileno())
                    require(stat.S_ISREG(before.st_mode) and before.st_uid in (0, uid)
                            and before.st_nlink == 1 and before.st_mode & 0o7777 == 0o600
                            and before.st_size <= 131072, "unsafe_exit_export_file")
                    existing = source.read(131073)
                    after = os.fstat(source.fileno())
                fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_nlink")
                require(all(getattr(before, field) == getattr(after, field) for field in fields),
                        "exit_export_changed_during_read")
                if existing != payload and info.st_uid == 0 and before.st_uid == 0:
                    # Interrupted write before ownership handoff. The locked,
                    # still root-only directory has never been accessible to
                    # the requesting non-root account.
                    os.unlink(filename, dir_fd=target)
                    source_fd = None
                else:
                    require(existing == payload, "exit_export_snapshot_conflict")
            if source_fd is None:
                # Never create or overwrite files inside a previously handed-off
                # user-owned directory: only validate/reuse those snapshots.
                require(info.st_uid == 0, "exit_export_snapshot_missing")
                output_fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                                    | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=target)
                with os.fdopen(output_fd, "wb") as output:
                    output.write(payload)
                    output.flush()
                    os.fsync(output.fileno())
            if info.st_uid == 0:
                os.chown(filename, uid, account.pw_gid, dir_fd=target, follow_symlinks=False)
            os.fsync(target)
            if info.st_uid == 0:
                os.fchown(target, uid, account.pw_gid)
            os.fsync(target)
            parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
            return {"version": 1, "pairId": request["pairId"], "requestDigest": receipt["requestDigest"],
                    "materialDigest": receipt["materialDigest"], "uid": uid,
                    "path": str(directory / filename),
                    "bytes": len(payload), "sha256": payload_digest}
        finally:
            if target is not None:
                os.close(target)
            os.close(fd)

    def clean_export(self, request, uid, sha256, root=Path("/var/lib/amnezia-two-hop-exports")):
        digest, _ = validate(request)
        return self.clean_snapshot(request["pairId"], digest, uid, sha256, root)

    def forget_export_receipt(self, pair_id, digest, uid, sha256, root, filename):
        path = self.directory / "private-export-receipts.json"
        try:
            index = private_record(path)
        except FileNotFoundError:
            return
        require(isinstance(index, dict) and set(index) == {"version", "pairId", "exports"}
                and index["version"] == 1 and index["pairId"] == pair_id
                and isinstance(index["exports"], dict), "invalid_private_export_receipts")
        record = {"root": str(root), "uid": uid, "requestDigest": digest, "sha256": sha256,
                  "fileName": filename}
        index["exports"].pop(hashlib.sha256(canonical(record)).hexdigest(), None)
        publish_record(path, index)

    def clean_registered_exports(self, pair_id, roots=None):
        """Removal replay uses durable public hashes, never directory guessing."""
        roots = roots or {
            "/var/lib/amnezia-two-hop-exports": "service-client.json",
            "/var/lib/amnezia-two-hop-device-exports": "device-profile.json",
            "/var/lib/amnezia-two-hop-user-exports": "device-profile.json",
        }
        path = self.directory / "private-export-receipts.json"
        # Seal publication under the same lock as publish_export. Any in-flight
        # publisher finishes indexing first; no late export can appear after
        # removal took its cleanup snapshot.
        fd = locked(self.directory / "exit-export.lock")
        try:
            try:
                index = private_record(path)
            except FileNotFoundError:
                index = None
            if index is not None:
                require(isinstance(index, dict) and index.get("pairId") == pair_id,
                        "invalid_private_export_receipts")
            marker = self.directory / "private-export-removal.json"
            try:
                stopped = private_record(marker)
            except FileNotFoundError:
                stopped = {"version": 1, "pairId": pair_id}
                publish_record(marker, stopped)
            require(stopped == {"version": 1, "pairId": pair_id}, "private_export_removal_pair_changed")
            if index is None:
                return
        finally:
            os.close(fd)
        require(isinstance(index, dict) and set(index) == {"version", "pairId", "exports"}
                and type(index["version"]) is int and index["version"] == 1
                and index["pairId"] == pair_id and isinstance(index["exports"], dict),
                "invalid_private_export_receipts")
        for key, record in index["exports"].items():
            require(isinstance(record, dict) and set(record) == {
                "root", "uid", "requestDigest", "sha256", "fileName"
            } and record["root"] in roots and record["fileName"] == roots[record["root"]]
                and type(record["uid"]) is int and record["uid"] >= 0
                and all(isinstance(record[name], str) and re.fullmatch(r"[0-9a-f]{64}", record[name])
                        for name in ("requestDigest", "sha256"))
                and key == hashlib.sha256(canonical(record)).hexdigest(),
                "invalid_private_export_cleanup_receipt")
        for record in list(index["exports"].values()):
            root = Path(record["root"])
            if not os.path.lexists(root):
                self.forget_export_receipt(pair_id, record["requestDigest"], record["uid"],
                                           record["sha256"], root, record["fileName"])
                continue
            self.clean_snapshot(pair_id, record["requestDigest"], record["uid"], record["sha256"],
                                root, record["fileName"])

    def clean_snapshot(self, pair_id, digest, uid, sha256, root, filename="service-client.json"):
        require(type(uid) is int and uid >= 0 and isinstance(sha256, str)
                and len(sha256) == 64 and all(c in "0123456789abcdef" for c in sha256)
                and isinstance(digest, str) and len(digest) == 64
                and all(c in "0123456789abcdef" for c in digest)
                and filename in ("service-client.json", "device-profile.json"),
                "invalid_exit_export_cleanup")
        root = Path(root)
        check_directory(root, 0, private=False)
        require(root.stat().st_mode & 0o022 == 0, "unsafe_exit_export_root")
        directory = root / (str(uid) + "-" + digest)
        receipt = {"version": 1, "pairId": pair_id, "requestDigest": digest,
                   "uid": uid, "cleaned": True}
        fd = locked(self.directory / "exit-export.lock")
        target = None
        try:
            try:
                target = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            except FileNotFoundError:
                self.forget_export_receipt(pair_id, digest, uid, sha256, root, filename)
                return receipt
            info = os.fstat(target)
            require(info.st_uid in (0, uid) and info.st_mode & 0o7777 == 0o700
                    and set(os.listdir(target)) <= {filename}, "unsafe_exit_export_directory")
            try:
                source_fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW
                                    | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=target)
            except FileNotFoundError:
                source_fd = None
            if source_fd is not None:
                with os.fdopen(source_fd, "rb") as source:
                    before = os.fstat(source.fileno())
                    require(stat.S_ISREG(before.st_mode) and before.st_uid in (0, uid)
                            and before.st_nlink == 1 and before.st_mode & 0o7777 == 0o600
                            and before.st_size <= 131072, "unsafe_exit_export_file")
                    raw = source.read(131073)
                    after = os.fstat(source.fileno())
                fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_nlink")
                require(all(getattr(before, field) == getattr(after, field) for field in fields)
                        and hashlib.sha256(raw).hexdigest() == sha256, "exit_export_cleanup_conflict")
                current = os.stat(filename, dir_fd=target, follow_symlinks=False)
                require(all(getattr(after, field) == getattr(current, field) for field in fields),
                        "exit_export_cleanup_path_changed")
                os.unlink(filename, dir_fd=target)
                os.fsync(target)
            # Only this exact directory, never recursive cleanup of user files.
            os.rmdir(directory)
            parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
            self.forget_export_receipt(pair_id, digest, uid, sha256, root, filename)
            return receipt
        finally:
            if target is not None:
                os.close(target)
            os.close(fd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--request-base64", required=True)
    parser.add_argument("--export-uid", type=int)
    parser.add_argument("--clean-export-sha256")
    args = parser.parse_args()
    require(os.geteuid() == 0 and len(args.request_base64) <= 32768, "invalid_exit_material_arguments")
    request = json.loads(base64.b64decode(args.request_base64, validate=True), object_pairs_hook=object_pairs)
    validate(request)
    require(Path(__file__).resolve().parent.name == request["workerBundle"], "wrong_exit_material_bundle")
    require(Path(args.state_dir) == Path("/opt/amnezia/two-hop") / request["pairId"] / "state",
            "wrong_exit_material_state_directory")
    job = ExitMaterialJob(args.state_dir)
    if args.export_uid is not None:
        # The unprivileged SSH user may export only to itself. A root SSH
        # session (without sudo provenance) may request only root-owned output.
        original = os.environ.get("SUDO_UID", "0")
        require(original.isdecimal() and args.export_uid == int(original), "wrong_exit_export_owner")
        receipt = (job.clean_export(request, args.export_uid, args.clean_export_sha256)
                   if args.clean_export_sha256 is not None else job.export_client(request, args.export_uid))
    else:
        require(args.clean_export_sha256 is None, "missing_exit_export_cleanup_owner")
        receipt = job.run_once(request)
    print(json.dumps(receipt,
                     sort_keys=True, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        category = str(error)
        # Fixed job categories only (require() tokens); anything else never
        # reaches the client. SystemExit prints this to stderr.
        raise SystemExit("two_hop_exit_material_job_failed"
                         + (":" + category if re.fullmatch(r"[a-z0-9_]+", category) else ""))
    except (OSError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError):
        raise SystemExit("two_hop_exit_material_job_failed")
