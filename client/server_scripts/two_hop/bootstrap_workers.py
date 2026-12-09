#!/usr/bin/env python3
"""Self-contained bootstrap for a digest-addressed, root-owned worker bundle.

The application supplies this trusted bootstrap through its authenticated SSH
command, not by executing an unverified script from user staging. Only public
module hashes/paths appear in arguments. Payload/config secrets are separate.
"""
import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import uuid

MODULE_NAME = re.compile(r"[a-z0-9_]+\.py")
MAXIMUM = 2 * 1024 * 1024


def require(condition):
    if not condition:
        raise ValueError("invalid_worker_bootstrap")


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result)
        result[key] = value
    return result


def directory(path, owner, private=True):
    require(path.is_absolute() and path == path.resolve())
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == owner
            and (not private or info.st_mode & 0o077 == 0))
    for parent in path.parents:
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, owner)
                and (info.st_mode & 0o022 == 0 or info.st_mode & stat.S_ISVTX))


def read(path, owner, expected):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as source:
        before = os.fstat(source.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid == owner
                and before.st_mode & 0o077 == 0 and before.st_nlink == 1
                and before.st_size <= MAXIMUM)
        raw = source.read(MAXIMUM + 1)
        after = os.fstat(source.fileno())
        require(len(raw) == before.st_size and len(raw) <= MAXIMUM
                and (before.st_size, before.st_mtime_ns, before.st_ctime_ns, before.st_nlink)
                == (after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_nlink)
                and hashlib.sha256(raw).hexdigest() == expected)
        return raw


def make_private(path):
    directory(path.parent, 0, private=False)
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    directory(path, 0)


def publish(path, raw):
    expected = hashlib.sha256(raw).hexdigest()
    try:
        require(read(path, 0, expected) == raw)
        return
    except FileNotFoundError:
        pass
    fd, name = tempfile.mkstemp(prefix=".worker-pending-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
        try:
            os.link(temporary, path, follow_symlinks=False)
        except FileExistsError:
            pass
    finally:
        temporary.unlink(missing_ok=True)
    require(read(path, 0, expected) == raw)


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def install(staging, source_uid, pair_id, manifest_raw, state_root=Path("/opt/amnezia/two-hop")):
    require(os.geteuid() == 0 and type(source_uid) is int and source_uid >= 0)
    require(isinstance(pair_id, str) and str(uuid.UUID(pair_id)) == pair_id and uuid.UUID(pair_id).int != 0)
    require(isinstance(manifest_raw, bytes) and len(manifest_raw) <= 8192)
    manifest = json.loads(manifest_raw, object_pairs_hook=pairs)
    # The worker roster is not duplicated here: it arrives inside the
    # manifest over the authenticated SSH channel, built by the client from
    # the single modules.json embedded in the application. Root publishes
    # only manifest-named, digest-verified, shape-checked files.
    require(isinstance(manifest, dict) and bool(manifest)
            and all(MODULE_NAME.fullmatch(name) is not None
                    and isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
                    for name, value in manifest.items()))
    staging, state_root = Path(staging), Path(state_root)
    directory(staging, source_uid)
    # Verify the whole bundle BEFORE creating any privileged destination.
    payloads = {name: read(staging / name, source_uid, manifest[name]) for name in manifest}
    bundle_digest = hashlib.sha256(manifest_raw).hexdigest()
    make_private(state_root)
    pair = state_root / pair_id
    make_private(pair)
    fd = os.open(pair / "bootstrap.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o077 == 0)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        publish(pair / "owner.json", json.dumps({"version": 1, "pairId": pair_id},
                                               sort_keys=True, separators=(",", ":")).encode())
        versions = pair / "workers"
        make_private(versions)
        bundle = versions / bundle_digest
        make_private(bundle)
        for name, raw in payloads.items():
            publish(bundle / name, raw)
        publish(bundle / "manifest.json", manifest_raw)
        state = pair / "state"
        make_private(state)
        for path in (bundle, versions, state, pair, state_root):
            sync(path)
        return {"version": 1, "pairId": pair_id, "bundleDigest": bundle_digest,
                "workersDirectory": str(bundle), "stateDirectory": str(state)}
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--staging", required=True)
    parser.add_argument("--source-uid", type=int, required=True)
    parser.add_argument("--pair-id", required=True)
    parser.add_argument("--manifest-base64", required=True)
    args = parser.parse_args()
    raw = base64.b64decode(args.manifest_base64, validate=True)
    receipt = install(args.staging, args.source_uid, args.pair_id, raw)
    print(json.dumps(receipt, sort_keys=True, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        category = str(error)
        # Fixed job categories only (require() tokens); anything else never
        # reaches the client. SystemExit prints this to stderr.
        raise SystemExit("two_hop_worker_bootstrap_failed"
                         + (":" + category if re.fullmatch(r"[a-z0-9_]+", category) else ""))
    except (OSError, TypeError, KeyError):
        raise SystemExit("two_hop_worker_bootstrap_failed")
