#!/usr/bin/env python3
"""Deterministic, public-only Docker context embedded in application resources.

The worker roster (client/server_scripts/two_hop/modules.json) is the single
hand-edited constant: the application embeds it and reads it at runtime, this
packaging step reads it from the repository to select the runtime-context
members and to emit the embedded resource list. Nothing else duplicates the
roster; the server-side scripts enforce only name shape and digests.
"""
import argparse
import gzip
import io
import json
from pathlib import Path
import re
import tarfile
from xml.sax.saxutils import escape

PACKAGES = ("cmd/amnezia-two-hop-health", "cmd/amnezia-two-hop-bridge",
            "twohophealth", "serverbridge")
MODULE_NAME = re.compile(r"[a-z0-9_]+\.py\Z")
ROSTER_FILE = "client/server_scripts/two_hop/modules.json"


def roster(repository):
    try:
        data = json.loads((repository / ROSTER_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError) as failure:
        raise ValueError(f"unreadable_worker_roster: {failure}") from failure
    if not isinstance(data, dict) or data.get("version") != 1:
        raise ValueError("invalid_worker_roster")
    selected = {}
    for field in ("bundle", "delivery", "context"):
        names = data.get(field)
        if (not isinstance(names, list) or not names
                or not all(isinstance(name, str) and MODULE_NAME.match(name) is not None
                           for name in names)
                or len(set(names)) != len(names)):
            raise ValueError(f"invalid_worker_roster_{field}")
        for name in names:
            if not (repository / "client/server_scripts/two_hop" / name).is_file():
                raise ValueError(f"missing_roster_module_{name}")
        selected[field] = names
    if set(selected["delivery"]) & set(selected["bundle"]) \
            or set(selected["delivery"]) & set(selected["context"]):
        raise ValueError("invalid_worker_roster_delivery_overlap")
    return selected


def sources(repository, workers):
    files = {"Dockerfile": repository / "client/server_scripts/two_hop/Dockerfile.runtime"}
    files["xray-udp.patch"] = repository / "recipes/amnezia-xray-bindings/patches/0001-preserve-udp-datagrams.patch"
    routing = repository / "native/routing"
    for name in ("go.mod", "go.sum"):
        files["routing/" + name] = routing / name
    for package in PACKAGES:
        selected = [source for source in sorted((routing / package).glob("*.go"))
                    if not source.name.endswith("_test.go")]
        if not selected:
            raise ValueError("missing_runtime_package")
        for source in selected:
            if not source.name.endswith("_test.go"):
                files["routing/" + package + "/" + source.name] = source
    for worker in workers:
        files["two_hop/" + worker] = repository / "client/server_scripts/two_hop" / worker
    return files


def package(repository, workers=None):
    if workers is None:
        workers = roster(repository)["context"]
    output = io.BytesIO()
    # Neither filesystem mtimes/owners nor gzip timestamps enter the digest.
    with gzip.GzipFile(fileobj=output, mode="wb", filename="", mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name, source in sorted(sources(repository, workers).items()):
                if source.is_symlink() or not source.is_file():
                    raise ValueError("invalid_runtime_source")
                raw = source.read_bytes()
                entry = tarfile.TarInfo(name)
                entry.size, entry.mode, entry.mtime = len(raw), 0o644, 0
                archive.addfile(entry, io.BytesIO(raw))
    result = output.getvalue()
    if len(result) > 2 * 1024 * 1024:
        raise ValueError("runtime_context_exceeds_private_upload_limit")
    return result


def resources(repository, context_output, prebuilt_images):
    """Embedded resource entries for every two-hop script and the roster."""
    selected = roster(repository)
    scripts = repository / "client/server_scripts/two_hop"
    names = set(selected["bundle"]) | set(selected["delivery"]) | {"modules.json"}
    entries = "".join(
        f'<file alias="{escape(name)}">{escape(str((scripts / name).resolve()))}</file>'
        for name in sorted(names))
    entries += f'<file alias="runtime-context.tar.gz">{escape(str(context_output.resolve()))}</file>'
    if prebuilt_images is not None and prebuilt_images.is_file():
        entries += (f'<file alias="prebuilt-images.json">'
                    + escape(str(prebuilt_images.resolve())) + '</file>')
    return ('<RCC><qresource prefix="/server_scripts/two_hop">' + entries
            + '</qresource></RCC>\n')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--qrc", type=Path)
    parser.add_argument("--prebuilt-images", type=Path)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(package(args.repository))
    if args.qrc:
        args.qrc.write_text(resources(args.repository, args.output, args.prebuilt_images),
                            encoding="utf-8")


if __name__ == "__main__":
    main()
