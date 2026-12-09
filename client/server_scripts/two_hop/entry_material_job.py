#!/usr/bin/env python3
"""Entry-owned first-leg material. Completion is NOT permission to export a profile."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

from exit_material_job import ExitMaterialJob, canonical
from exit_protocol_data import validate_wireguard
from gateway_runtime import object_pairs, require
from image_job import ImageJob, REQUEST_FIELDS, SOURCE_LABEL, validate as validate_image


def validate(request):
    require(isinstance(request, dict) and set(request) == set(REQUEST_FIELDS) | {"imageId", "protocolSpec"},
            "invalid_entry_material_request")
    image = {field: request[field] for field in REQUEST_FIELDS}
    validate_image(image)
    require(request["role"] == "entry" and isinstance(request["imageId"], str)
            and re.fullmatch(r"sha256:[0-9a-f]{64}", request["imageId"]),
            "invalid_entry_material_image")
    spec = request["protocolSpec"]
    if isinstance(spec, dict) and spec.get("protocol") == "amnezia-xray":
        from xray_material import validate as validate_xray
        validate_xray(spec)
    elif isinstance(spec, dict) and spec.get("protocol") == "amnezia-ssxray":
        from exit_protocol_data import validate_shadowsocks
        validate_shadowsocks(spec)
    elif isinstance(spec, dict) and spec.get("protocol") == "amnezia-openvpn":
        from openvpn_material import validate as validate_openvpn
        validate_openvpn(spec)
    else:
        validate_wireguard(spec)
        require(spec["protocol"] in ("amnezia-wireguard", "amnezia-awg2")
                and "HeaderProtectionKey" not in spec["awg"], "unsupported_public_entry_material_spec")
    return hashlib.sha256(canonical(request)).hexdigest(), image


class EntryMaterialJob(ExitMaterialJob):
    role = "entry"
    validate_request = staticmethod(validate)

    def prerequisite(self, request, image_request):
        image = ImageJob(self.directory).status()
        require(image["complete"] is True and image["failed"] is False
                and image["imageId"] == request["imageId"]
                and all(image[field] == request[field] for field in REQUEST_FIELDS),
                "entry_material_image_job_mismatch")

    def recheck(self, request, image_request):
        self.prerequisite(request, image_request)
        inspected = json.loads(self.docker.call(["image", "inspect", request["imageId"]]))
        require(isinstance(inspected, list) and len(inspected) == 1
                and inspected[0].get("Id") == request["imageId"]
                and (inspected[0].get("Config", {}).get("Labels") or {}).get(SOURCE_LABEL)
                    == request["sourceDigest"], "entry_material_image_source_changed")

    def export_client(self, *_args, **_kwargs):
        # Device material requires a separate activation-bound export, unlike
        # the exit's internal service client. Never inherit that export API.
        raise ValueError("entry_profile_export_requires_activation")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--request-base64", required=True)
    args = parser.parse_args()
    require(os.geteuid() == 0 and len(args.request_base64) <= 32768, "invalid_entry_material_arguments")
    request = json.loads(base64.b64decode(args.request_base64, validate=True), object_pairs_hook=object_pairs)
    validate(request)
    require(args.state_dir == Path("/opt/amnezia/two-hop") / request["pairId"] / "state"
            and Path(__file__).resolve().parent.name == request["workerBundle"],
            "wrong_entry_material_location")
    print(json.dumps(EntryMaterialJob(args.state_dir).run_once(request),
                     sort_keys=True, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        category = str(error)
        # Fixed job categories only (require() tokens); anything else never
        # reaches the client. SystemExit prints this to stderr.
        raise SystemExit("two_hop_entry_material_failed"
                         + (":" + category if re.fullmatch(r"[a-z0-9_]+", category) else ""))
    except (OSError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError):
        raise SystemExit("two_hop_entry_material_failed")
