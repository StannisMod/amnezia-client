#!/usr/bin/env python3
"""Invalidate mtime-based build caches when copied source content changes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import time


def refresh(root, manifest):
    try:
        previous = json.loads(manifest.read_text())
        if not isinstance(previous, dict):
            previous = {}
    except (FileNotFoundError, ValueError):
        previous = {}
    current, changed = {}, []
    now = time.time_ns()
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if ".git" in relative.parts or path.is_symlink() or not path.is_file():
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        current[relative.as_posix()] = digest
        if previous.get(relative.as_posix()) != digest:
            info = path.stat()
            os.utime(path, ns=(info.st_atime_ns, now))
            changed.append(relative.as_posix())
    temporary = manifest.with_suffix(".pending")
    temporary.write_text(json.dumps(current, sort_keys=True, separators=(",", ":")))
    temporary.replace(manifest)
    return changed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    args = parser.parse_args()
    print("Content-changed build inputs:", len(refresh(args.source, args.manifest)))


if __name__ == "__main__":
    main()
