#!/usr/bin/env python3
"""Conservative local-context identity; unsupported options disable fast reuse."""
import hashlib
import os
from pathlib import Path
import stat
import sys


def identity(args):
    if len(args) != 5 or args[0] != "-t" or args[2] != "-f":
        return ""
    context = Path(args[4])
    dockerfile = Path(args[3])
    if not context.is_dir() or not dockerfile.is_file():
        return ""
    h = hashlib.sha256()

    def add(data):
        h.update(len(data).to_bytes(8, "big"))
        h.update(data)

    add(b"two-hop-local-image-v1")
    add(dockerfile.read_bytes())
    # Hash even ignored files: false misses are safer than stale hits.
    for root, dirs, files in os.walk(context, followlinks=False):
        dirs.sort()
        for name in sorted(dirs + files):
            path = Path(root) / name
            info = path.lstat()
            add(os.fsencode(path.relative_to(context)))
            add(str(stat.S_IMODE(info.st_mode)).encode())
            if path.is_symlink():
                add(b"link")
                add(os.fsencode(os.readlink(path)))
            elif path.is_file():
                add(b"file")
                add(path.read_bytes())
            elif path.is_dir():
                add(b"dir")
            else:
                return ""
    return h.hexdigest()


if __name__ == "__main__":
    print(identity(sys.argv[1:]))
