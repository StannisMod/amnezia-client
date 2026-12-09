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

MODULE_NAME = re.compile(r"[a-z0-9_]+\.py")
PAYLOADS = frozenset({"gateway.pending", "request.pending", "runtime-context.pending"})
# Cleanup may retire an older bound transfer after an app upgrade added
# public modules; those modules were never part of the old transfer.
CLEAN_MINIMUM = frozenset({"gateway_runtime.py", "host_runtime.py", "host_job.py",
                            "import_staged.py"})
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
    require(isinstance(manifest, dict) and bool(manifest))
    # The exact worker roster is not duplicated here: it travels inside the
    # manifest itself, built by the client from the single modules.json
    # embedded in the application. Only the shape is enforced — safe module
    # names, known transfer payloads, digest values, no path traversal.
    names = set(manifest)
    require(all(MODULE_NAME.fullmatch(name) is not None or name in PAYLOADS
                for name in names))
    require(all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
                for value in manifest.values()))
    require((names & PAYLOADS) in (
        set(), {"gateway.pending", "request.pending"}, {"runtime-context.pending"}, PAYLOADS))
    require(not clean or CLEAN_MINIMUM <= names)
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
    except ValueError as error:
        category = str(error)
        # Fixed job categories only (require() tokens); anything else never
        # reaches the client. SystemExit prints this to stderr.
        raise SystemExit("two_hop_transfer_recovery_failed"
                         + (":" + category if re.fullmatch(r"[a-z0-9_]+", category) else ""))
    except (OSError, TypeError):
        raise SystemExit("two_hop_transfer_recovery_failed")
