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
import fcntl

from gateway_runtime import Spec, object_pairs, require, private_json, save_private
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
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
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


def owned_private_input(path, uid):
    path = Path(path)
    if type(uid) is not int or uid < 0 or path.parent.parent not in (Path("/tmp"), Path("/var/tmp")):
        return False
    normal = re.fullmatch(r"amnezia-two-hop-" + str(uid) + r"-[0-9a-f]{64}", path.parent.name)
    action = re.fullmatch(r"amnezia-two-hop-user-" + str(uid) + r"-[0-9a-f]{64}", path.parent.name)
    return bool((normal and path.name in ("gateway.pending", "request.pending", "runtime-context.pending"))
                or (action and path.name == "request.json"))


def private_input_index(directory, pair_id):
    try:
        index = private_json(Path(directory) / "private-input-receipts.json", maximum=131072)
    except FileNotFoundError:
        return {"version": 1, "pairId": pair_id, "inputs": {}}
    require(set(index) == {"version", "pairId", "inputs"} and type(index["version"]) is int
            and index["version"] == 1 and index["pairId"] == pair_id and isinstance(index["inputs"], dict),
            "invalid_private_input_receipts")
    for key, record in index["inputs"].items():
        require(isinstance(record, dict) and set(record) == {"path", "uid", "sha256"}
                and owned_private_input(record["path"], record["uid"])
                and isinstance(record["sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", record["sha256"])
                and key == hashlib.sha256(json.dumps(record, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                "invalid_private_input_receipt")
    return index


def erase_private_input(record):
    path, uid = Path(record["path"]), record["uid"]
    require(owned_private_input(path, uid), "foreign_private_input_path")
    if not os.path.lexists(path.parent):
        return
    check_directory(path.parent, uid)
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            source = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        except FileNotFoundError:
            return
        with os.fdopen(source, "rb") as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_uid == uid and before.st_nlink == 1
                    and before.st_mode & 0o7777 == 0o600 and before.st_size <= MAXIMUM,
                    "unsafe_private_input_cleanup")
            raw = stream.read(MAXIMUM + 1)
            after = os.fstat(stream.fileno())
        fields = ("st_dev", "st_ino", "st_uid", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(all(getattr(before, key) == getattr(after, key) for key in fields)
                and hashlib.sha256(raw).hexdigest() == record["sha256"], "private_input_cleanup_conflict")
        current = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        require(all(getattr(after, key) == getattr(current, key) for key in fields),
                "private_input_cleanup_changed")
        os.unlink(path.name, dir_fd=parent)
        os.fsync(parent)
        # Public modules/foreign files in a transfer directory are never erased.
        if not os.listdir(parent):
            path.parent.rmdir()
            grandparent = os.open(path.parent.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                os.fsync(grandparent)
            finally:
                os.close(grandparent)
    finally:
        os.close(parent)


def remember_private_input(directory, pair_id, source, uid, digest):
    """Return a held lifecycle lock; callers release it after their effects."""
    from image_job import locked
    directory = Path(directory)
    check_directory(directory, 0)
    fd = locked(directory / "private-input-receipts.lock")
    try:
        if not owned_private_input(source, uid):
            # Serialize an administrator's import too, but never adopt/delete
            # an arbitrary source outside our reserved staging namespace.
            require(not os.path.lexists(directory / "private-export-removal.json"),
                    "private_inputs_already_stopped")
            return fd
        require(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest),
                "invalid_private_input_digest")
        index = private_input_index(directory, pair_id)
        index["inputs"] = {key: value for key, value in index["inputs"].items()
                           if os.path.lexists(value["path"])}
        record = {"path": str(source), "uid": uid, "sha256": digest}
        key = hashlib.sha256(json.dumps(record, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        index["inputs"][key] = record
        require(len(json.dumps(index)) <= 131072, "private_input_receipts_full")
        save_private(directory / "private-input-receipts.json", index)
        if os.path.lexists(directory / "private-export-removal.json"):
            require(private_json(directory / "private-export-removal.json") == {"version": 1, "pairId": pair_id},
                    "private_input_removal_pair_changed")
            erase_private_input(record)
            index["inputs"].pop(key)
            save_private(directory / "private-input-receipts.json", index)
            raise ValueError("private_inputs_already_stopped")
        return fd
    except BaseException:
        os.close(fd)
        raise


def clean_registered_private_inputs(directory, pair_id):
    from image_job import locked
    directory = Path(directory)
    fd = locked(directory / "private-input-receipts.lock")
    try:
        index = private_input_index(directory, pair_id)
        for key, record in list(index["inputs"].items()):
            erase_private_input(record)
            index["inputs"].pop(key)
            save_private(directory / "private-input-receipts.json", index)
    finally:
        os.close(fd)

def begin_private_effect(directory):
    """Serialize identity/material generation with stopped-role private cleanup."""
    from image_job import locked
    directory = Path(directory)
    check_directory(directory, 0)
    fd = locked(directory / "private-input-receipts.lock")
    try:
        require(not os.path.lexists(directory / "private-export-removal.json"),
                "private_inputs_already_stopped")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _import_file(directory, source, source_uid, pair_id, kind, digest):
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


def import_file(directory, source, source_uid, pair_id, kind, digest):
    check_directory(Path(directory), 0)
    raw = read_private(Path(source), source_uid, digest)
    value = json.loads(raw, object_pairs_hook=object_pairs)
    require(isinstance(value, dict) and value.get("pairId") == pair_id, "staging_pair_mismatch")
    require(kind in ("gateway", "request"), "invalid_private_import")
    if kind == "gateway":
        Spec(value)
    else:
        validate_job(value)
    fd = remember_private_input(directory, pair_id, Path(source), source_uid, digest)
    try:
        return _import_file(directory, source, source_uid, pair_id, kind, digest)
    finally:
        if fd is not None:
            os.close(fd)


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
    except ValueError as error:
        category = str(error)
        # Fixed job categories only (require() tokens); anything else never
        # reaches the client. SystemExit prints this to stderr.
        raise SystemExit("two_hop_private_import_failed"
                         + (":" + category if re.fullmatch(r"[a-z0-9_]+", category) else ""))
    except (OSError, RuntimeError, TypeError, KeyError):
        raise SystemExit("two_hop_private_import_failed")
