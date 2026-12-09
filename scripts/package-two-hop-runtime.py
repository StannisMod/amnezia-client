#!/usr/bin/env python3
"""Deterministic, public-only Docker context embedded in application resources."""
import argparse
import gzip
import io
from pathlib import Path
import tarfile
from xml.sax.saxutils import escape

PACKAGES = ("cmd/amnezia-two-hop-health", "cmd/amnezia-two-hop-bridge",
            "twohophealth", "serverbridge")
# Generated from client/server_scripts/two_hop/modules.json by scripts/sync-two-hop-modules.py; do not edit here.
WORKERS = (
    "client_config.py",
    "dns_runtime.py",
    "entry_runtime.py",
    "entry_user_material.py",
    "entry_users.py",
    "exit_protocol_data.py",
    "exit_proxy_config.py",
    "exit_runtime.py",
    "gateway_runtime.py",
    "health.py",
    "host_job.py",
    "host_runtime.py",
    "import_staged.py",
    "network_policy.py",
    "openvpn_material.py",
    "xray_material.py",
)


def sources(repository):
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
    for worker in WORKERS:
        files["two_hop/" + worker] = repository / "client/server_scripts/two_hop" / worker
    return files


def package(repository):
    output = io.BytesIO()
    # Neither filesystem mtimes/owners nor gzip timestamps enter the digest.
    with gzip.GzipFile(fileobj=output, mode="wb", filename="", mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name, source in sorted(sources(repository).items()):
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
        entries = '<file alias="runtime-context.tar.gz">' + escape(str(args.output.resolve())) + '</file>'
        if args.prebuilt_images is not None and args.prebuilt_images.is_file():
            entries += ('<file alias="prebuilt-images.json">'
                        + escape(str(args.prebuilt_images.resolve())) + '</file>')
        args.qrc.write_text(
            '<RCC><qresource prefix="/server_scripts/two_hop">' + entries
            + '</qresource></RCC>\n', encoding="utf-8")


if __name__ == "__main__":
    main()
