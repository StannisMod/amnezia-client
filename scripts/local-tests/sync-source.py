#!/usr/bin/env python3
"""Incrementally sync a read-only source mount into the build tree.

Copies only files whose content hash differs from the manifest, removes files
that vanished, and leaves everything else untouched so Ninja/ccache stay warm
and the SSD sees writes proportional to the actual change set. Shares the
manifest format with refresh-source-mtimes.py, so build-full.sh stays
compatible with trees prepared by this script.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil


def sync(source, dest, manifest):
    try:
        previous = json.loads(manifest.read_text())
        if not isinstance(previous, dict):
            previous = {}
    except (FileNotFoundError, ValueError):
        previous = {}
    current = {}
    copied = 0
    seen = set()
    for path in sorted(source.rglob("*")):
        relative = path.relative_to(source)
        if ".git" in relative.parts or path.is_symlink() or not path.is_file():
            continue
        key = relative.as_posix()
        seen.add(key)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        current[key] = digest
        target = dest / relative
        if previous.get(key) == digest and target.is_file():
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
        os.utime(target, None)
        copied += 1
    removed = 0
    for key in sorted(set(previous) - seen):
        target = dest / key
        if target.is_file():
            target.unlink()
            removed += 1
    # Prune directories that became empty after removals.
    for directory in sorted((p for p in dest.rglob("*") if p.is_dir()),
                            key=lambda p: len(p.parts), reverse=True):
        if ".git" in directory.relative_to(dest).parts:
            continue
        try:
            directory.rmdir()
        except OSError:
            pass
    temporary = manifest.with_suffix(".pending")
    temporary.write_text(json.dumps(current, sort_keys=True, separators=(",", ":")))
    temporary.replace(manifest)
    return copied, removed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--dest", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    args = parser.parse_args()
    copied, removed = sync(args.source, args.dest, args.manifest)
    print(f"Source sync: copied={copied} removed={removed}")


if __name__ == "__main__":
    main()
