#!/usr/bin/env python3
"""Privileged, exclusive import of a private SSH-user staging file.

The SSH uploader never writes into root-owned state directly. This worker checks
the file owner/path/digest/schema, then atomically publishes a NEW root file.
Retries of identical bytes are idempotent; changing an installed payload requires
a separate lifecycle operation, not an implicit overwrite. No secrets on stdout.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import uuid

from gateway_runtime import Spec, object_pairs, require
from host_job import validate as validate_job

MAXIMUM = 2 * 1024 * 1024


def check_directory(path, owner, private=True):
    require(path.is_absolute() and path == path.resolve(), "unsafe_staging_directory")
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == owner
            and (not private or info.st_mode & 0o077 == 0), "unsafe_staging_directory")
    for parent in path.parents:
        ancestor = parent.lstat()
        require(stat.S_ISDIR(ancestor.st_mode) and ancestor.st_uid in (0, owner)
                and (ancestor.st_mode & 0o022 == 0 or ancestor.st_mode & stat.S_ISVTX),
                "unsafe_staging_ancestor")


def read_private(path, owner, digest):
    require(path.is_absolute() and path == path.resolve(), "unsafe_staging_path")
    check_directory(path.parent, owner)
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        before = os.fstat(source.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid == owner and before.st_nlink == 1
                and before.st_mode & 0o077 == 0 and before.st_size <= MAXIMUM, "unsafe_staging_file")
        raw = source.read(MAXIMUM + 1)
        after = os.fstat(source.fileno())
        require(len(raw) <= MAXIMUM and before.st_size == len(raw)
                and (before.st_size, before.st_mtime_ns, before.st_ctime_ns, before.st_nlink)
                == (after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_nlink),
                "staging_file_changed")
        require(hashlib.sha256(raw).hexdigest() == digest, "staging_digest_mismatch")
        return raw


def import_file(directory, source, source_uid, pair_id, kind, digest):
    require(os.geteuid() == 0, "private_import_requires_root")
    require(type(source_uid) is int and source_uid >= 0, "invalid_staging_owner")
    require(isinstance(pair_id, str) and str(uuid.UUID(pair_id)) == pair_id
            and uuid.UUID(pair_id).int != 0, "invalid_import_pair")
    require(kind in ("gateway", "request") and isinstance(digest, str)
            and re.fullmatch(r"[0-9a-f]{64}", digest), "invalid_private_import")
    directory, source = Path(directory), Path(source)
    check_directory(directory, 0)
    raw = read_private(source, source_uid, digest)
    value = json.loads(raw, object_pairs_hook=object_pairs)
    require(isinstance(value, dict) and value.get("pairId") == pair_id, "staging_pair_mismatch")
    if kind == "gateway":
        Spec(value)  # Also rejects exit signing material/unknown fields.
        destination = directory / "gateway.json"
    else:
        validate_job(value)
        destination = directory / "request.json"
    try:
        existing = read_private(destination, 0, digest)
    except FileNotFoundError:
        existing = None
    if existing is not None:
        require(existing == raw, "private_import_conflict")
    else:
        fd, temporary_name = tempfile.mkstemp(prefix=".import-", dir=directory)
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "wb") as output:
                os.fchmod(output.fileno(), 0o600)
                output.write(raw)
                output.flush()
                os.fsync(output.fileno())
            try:
                os.link(temporary, destination, follow_symlinks=False)
            except FileExistsError:
                pass  # Another importer may have won; verify instead of replacing.
        finally:
            temporary.unlink(missing_ok=True)
        require(read_private(destination, 0, digest) == raw, "private_import_verification_failed")
    parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    return {"version": 1, "pairId": pair_id, "kind": kind, "sha256": digest, "bytes": len(raw)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--directory", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--source-uid", type=int, required=True)
    parser.add_argument("--pair-id", required=True)
    parser.add_argument("--kind", required=True, choices=("gateway", "request"))
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    receipt = import_file(args.directory, args.source, args.source_uid, args.pair_id, args.kind, args.sha256)
    print(json.dumps(receipt, sort_keys=True, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, TypeError, KeyError):
        raise SystemExit("two_hop_private_import_failed")
