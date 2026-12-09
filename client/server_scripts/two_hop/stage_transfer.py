#!/usr/bin/env python3
"""Trusted inline transfer recovery. No root effects and no secret argv/stdout."""
import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat

# Generated from client/server_scripts/two_hop/modules.json by scripts/sync-two-hop-modules.py; do not edit here.
FILES = {
    "client_config.py",
    "dns_runtime.py",
    "entry_material_job.py",
    "entry_user_material.py",
    "entry_users.py",
    "exit_identity_job.py",
    "exit_material_job.py",
    "exit_protocol_data.py",
    "exit_proxy_config.py",
    "exit_runtime.py",
    "gateway.pending",
    "gateway_runtime.py",
    "health.py",
    "host_job.py",
    "host_runtime.py",
    "host_service.py",
    "image_job.py",
    "import_staged.py",
    "network_policy.py",
    "openvpn_material.py",
    "request.pending",
    "runtime-context.pending",
    "xray_material.py",
}
LIMIT = 2 * 1024 * 1024


def require(condition):
    if not condition:
        raise ValueError("unsafe_transfer_staging")


def pairs(items):
    result = {}
    for name, value in items:
        require(name not in result)
        result[name] = value
    return result


def reconcile(digest, manifest, clean=False, root=Path("/tmp")):
    require(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest))
    payloads = {"gateway.pending", "request.pending", "runtime-context.pending"}
    # Installation/resume still requires the whole current worker manifest.
    # Cleanup may retire an older bound transfer after an app upgrade added
    # public modules; those modules were never part of the old transfer.
    minimum = {"gateway_runtime.py", "host_runtime.py", "host_job.py", "import_staged.py"} if clean else FILES - payloads
    require(isinstance(manifest, dict) and minimum <= set(manifest) <= FILES
            and (set(manifest) & payloads) in (
                 set(), {"gateway.pending", "request.pending"}, {"runtime-context.pending"}, payloads))
    require(all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
                for value in manifest.values()))
    require(root.is_absolute() and root == root.resolve())
    parent = root.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid in (0, os.geteuid())
            and (parent.st_mode & 0o022 == 0 or parent.st_mode & stat.S_ISVTX))
    path = root / ("amnezia-two-hop-" + str(os.geteuid()) + "-" + digest)
    if not clean:
        try:
            path.mkdir(mode=0o700)
        except FileExistsError:
            pass
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        if clean:
            return {"version": 1, "directory": str(path), "cleaned": True}
        raise
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        names = os.listdir(fd)
        require(set(names) <= set(manifest))
        complete, discard = [], []
        # Validate every object before deleting anything. Never follow symlinks,
        # read special files, or unlink outside this request's private directory.
        for name in names:
            before = os.stat(name, dir_fd=fd, follow_symlinks=False)
            require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
                    and before.st_nlink == 1 and before.st_mode & 0o777 == 0o600
                    and before.st_size <= LIMIT)
            file = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(file, "rb") as source:
                opened = os.fstat(source.fileno())
                require((before.st_dev, before.st_ino) == (opened.st_dev, opened.st_ino))
                raw = source.read(LIMIT + 1)
                after = os.fstat(source.fileno())
            fields = ("st_dev", "st_ino", "st_uid", "st_mode", "st_nlink",
                      "st_size", "st_mtime_ns", "st_ctime_ns")
            require(len(raw) <= LIMIT and all(getattr(opened, field) == getattr(after, field)
                                             for field in fields))
            if not clean and hashlib.sha256(raw).hexdigest() == manifest[name]:
                complete.append(name)
            else:
                discard.append(name)
        for name in discard:
            os.unlink(name, dir_fd=fd)
        os.fsync(fd)
        if clean:
            # Keep the lock until rmdir; a competing transfer fails rather than
            # publishing unknown bytes. Installed root files are never touched.
            os.rmdir(path)
            return {"version": 1, "directory": str(path), "cleaned": True}
        return {"version": 1, "directory": str(path), "uid": os.geteuid(),
                "complete": sorted(complete)}
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--request-digest", required=True)
    parser.add_argument("--manifest-base64", required=True)
    parser.add_argument("--clean-transfer", action="store_true")
    args = parser.parse_args()
    require(len(args.manifest_base64) <= 8192)
    manifest = json.loads(base64.b64decode(args.manifest_base64, validate=True),
                          object_pairs_hook=pairs)
    receipt = reconcile(args.request_digest, manifest, args.clean_transfer)
    print(json.dumps(receipt, sort_keys=True, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError):
        raise SystemExit("two_hop_transfer_recovery_failed")
