#!/usr/bin/env python3
"""Disposable installed-host fixture. Private stdin/stdout; never production RPC."""
import base64
import hashlib
import json
import os
import pwd
import re
from pathlib import Path
import subprocess
import sys
import tempfile

SCRIPTS = Path("/src/client/server_scripts/two_hop")
sys.path.insert(0, str(SCRIPTS))
from bootstrap_workers import install
from modules_roster import MODULES

FAILED_DOCKER = None
SUBPROCESS_RUN = subprocess.run


def observed_run(arguments, *args, **kwargs):
    global FAILED_DOCKER
    result = SUBPROCESS_RUN(arguments, *args, **kwargs)
    if arguments and arguments[0] == "docker" and result.returncode:
        # Only public subcommand names and a return code, never argv payloads.
        verbs = arguments[1:3]
        if all(re.fullmatch(r"[a-z-]{1,32}", verb) for verb in verbs):
            FAILED_DOCKER = "_".join(verbs).replace("-", "_") + "_rc" + str(abs(result.returncode))
    return result


subprocess.run = observed_run

def call(arguments):
    result = subprocess.run(arguments, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=90)
    if result.returncode:
        raise RuntimeError("installed_pair_host_command_failed")
    return result.stdout


def main():
    assert os.environ.get("AMNEZIA_TWO_HOP_INSTALLED_PAIR_TEST") == "1"
    value = json.load(sys.stdin)
    pair, operation, action = value["pair"], value["operation"], value["action"]
    root = Path("/opt/amnezia/two-hop") / pair
    if action == "setup":
        role = value["role"]
        with tempfile.TemporaryDirectory(prefix="pair-workers-") as temporary:
            staging = Path(temporary)
            manifest = {}
            for name in MODULES:
                raw = (SCRIPTS / name).read_bytes()
                (staging / name).write_bytes(raw)
                (staging / name).chmod(0o600)
                manifest[name] = hashlib.sha256(raw).hexdigest()
            Path("/opt/amnezia").mkdir(mode=0o755, parents=True, exist_ok=True)
            installed = install(staging, 0, pair, json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode())
        sys.path.insert(0, installed["workersDirectory"])
        # The repo copy must leave the import path: production resolves
        # modules ONLY from the staged workers dir, and keeping the repo
        # mounted silently masks unrostered imports (the entry_runtime
        # incident). bootstrap_workers/modules_roster were imported above.
        sys.path.remove(str(SCRIPTS))
        # Import ONLY after immutable installation, in this fresh interpreter.
        from exit_protocol_data import canonical, private_record, publish_record
        from exit_identity_job import ExitIdentityJob
        from exit_material_job import ExitMaterialJob
        from entry_material_job import EntryMaterialJob
        from host_service import ExitServiceJob, EntryServiceJob
        directory = Path(installed["stateDirectory"])
        image = json.loads(call(["docker", "image", "inspect", "amnezia-two-hop-server-runtime"]))[0]
        source = hashlib.sha256(Path("/fixture-context.tar.gz").read_bytes()).hexdigest()
        assert image["Config"]["Labels"]["org.amnezia.two-hop.source"] == source
        image_request = {
            "version": 1, "pairId": pair, "operationId": operation, "revision": "2" if role == "exit" else "3",
            "role": role, "topologyDigest": "1" * 64, "sourceDigest": source,
            "workerBundle": installed["bundleDigest"],
        }
        # Image build/SSH transport have separate real acceptance. This fixture
        # seeds only their exact source-bound image receipt, not VPN readiness.
        publish_record(directory / "image-job.json", {
            "request": image_request, "complete": True, "failed": False, "imageId": image["Id"],
        })
        material_request = {**image_request, "imageId": image["Id"], "protocolSpec": {
            "protocol": "amnezia-wireguard", "endpoint": value["endpoint"],
            "port": 51820 if role == "exit" else 51821, "mtu": 1380,
            "network": "10.200.0.0/24" if role == "exit" else "10.201.0.0/24", "awg": {},
        }}
        if role == "exit":
            identity_request = {**image_request, "imageId": image["Id"]}
            identity = ExitIdentityJob(directory).run_once(identity_request)
            material = ExitMaterialJob(directory).run_once(material_request)
            request = {key: image_request[key] for key in (
                "version", "pairId", "operationId", "revision", "workerBundle", "topologyDigest")}
            request.update(step="prepare-exit", imageId=image["Id"],
                materialRequestDigest=material["requestDigest"], materialDigest=material["materialDigest"],
                runtime={"version": 1, "pairId": pair, "binding": material["requestDigest"],
                    "materialDigest": material["materialDigest"], "publicKey": identity["publicKey"], "wan": "eth0",
                    "health": {"address": "172.30.255.1", "adminPort": 62000, "clientPort": 62001,
                               "resolvers": [value["resolver"]]}})
            ExitServiceJob(directory).install(request)
            exported = ExitMaterialJob(directory).export_client(material_request, 0)
            snapshot = private_record(Path(exported["path"]))
            print(json.dumps({"request": request, "snapshot": snapshot, "pin": identity["publicKey"]}))
        else:
            EntryMaterialJob(directory).run_once(material_request)
            snapshot = value["snapshot"]
            gateway = {
                "version": 1, "pairId": pair, "entryProtocol": "amnezia-wireguard",
                "exitProtocol": "amnezia-wireguard", "wan": "eth0", "nativeProfile": snapshot["nativeProfile"],
                "endpoint": value["exitEndpoint"], "mtu": 1380, "bridgeAddress": "172.31.255.1/30",
                "health": {"address": "172.30.255.1", "port": 62000, "key": snapshot["adminKey"]},
            }
            publish_record(directory / "gateway.json", gateway)
            request = {key: image_request[key] for key in (
                "version", "pairId", "operationId", "revision", "workerBundle", "topologyDigest")}
            request.update(step="prepare-entry", gatewayDigest=hashlib.sha256(canonical(gateway)).hexdigest(),
                runtime={"gatewayImage": image["Id"], "entryImage": image["Id"],
                         "entryProtocol": "amnezia-wireguard", "entryPort": 51821, "entryTransport": "udp"})
            EntryServiceJob(directory).install(request)
            print(json.dumps({"request": request}))
        return
    request = value["request"]
    sys.path.insert(0, str(root / "workers" / request["workerBundle"]))
    # Fail-closed import surface: exactly the staged workers dir, like
    # production. The repo copy stays off the path.
    if str(SCRIPTS) in sys.path:
        sys.path.remove(str(SCRIPTS))
    from exit_protocol_data import canonical, private_record
    from host_service import EntryServiceJob, ExitServiceJob
    directory = root / "state"
    job = (EntryServiceJob if value["role"] == "entry" else ExitServiceJob)(directory)
    if action == "poll":
        print(json.dumps(job.poll(request)))
    elif action == "verify-closed":
        verification = {key: request[key] for key in (
            "version", "pairId", "operationId", "workerBundle", "topologyDigest")}
        verification.update(step="verify", revision="4", planDigest=hashlib.sha256(canonical(request)).hexdigest())
        print(json.dumps(job.verify_closed(request, verification)))
    elif action == "activate":
        activation = {key: request[key] for key in (
            "version", "pairId", "operationId", "workerBundle", "topologyDigest")}
        activation.update(step="activate", revision="5", planDigest=hashlib.sha256(canonical(request)).hexdigest())
        print(json.dumps(job.activate(request, activation)))
    elif action == "export-device-profile":
        # Production activation-gated snapshot API, not a privileged material
        # read. SFTP/client composition still have separate acceptance.
        assert isinstance(job, EntryServiceJob)
        denied = subprocess.run([
            "python3", "-B", "-E", "-s", str(root / "workers" / request["workerBundle"] / "host_service.py"),
            "--entry", "--state-dir", str(directory), "--request-base64",
            base64.b64encode(canonical(request)).decode(), "--export-device",
            "--uid", str(pwd.getpwnam("nobody").pw_uid),
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        assert denied.returncode != 0 and b"nativeProfile" not in denied.stdout
        exported = job.export_device(request, 0)
        if exported.get("busy"):
            # Surface the supervisor lock competition the same way the poll
            # paths do, so the harness retries instead of key-erroring.
            raise BlockingIOError("entry service job lock held by supervisor")
        assert "nativeProfile" not in exported and "adminKey" not in exported
        snapshot_path = Path(exported["path"])
        raw = snapshot_path.read_bytes()
        assert len(raw) == exported["bytes"] and hashlib.sha256(raw).hexdigest() == exported["sha256"]
        payload = private_record(snapshot_path)
        assert set(payload) == {"version", "pairId", "requestDigest", "planDigest",
                                "materialDigest", "protocol", "nativeProfile"}
        assert payload["requestDigest"] == exported["requestDigest"]
        assert job.clean_device_export(request, 0, exported["sha256"])["cleaned"]
        print(json.dumps({"profile": payload["nativeProfile"]}))
    elif action == "stop":
        removal = {key: request[key] for key in (
            "version", "pairId", "operationId", "workerBundle", "topologyDigest")}
        removal.update(step="remove-" + value["role"], revision="7" if value["role"] == "entry" else "8",
                       planDigest=hashlib.sha256(canonical(request)).hexdigest())
        print(json.dumps(job.stop(request, removal)))
    else:
        raise ValueError("unknown_installed_pair_fixture_action")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # No request/profile/command dump on failure, even in this fixture.
        # A bare traceback (file/line only, no locals) keeps failures
        # diagnosable without exposing payloads or commands.
        import traceback
        traceback.print_exc()
        category = str(error)
        if category == "two_hop_docker_command_failed" and FAILED_DOCKER is not None:
            category += "_" + FAILED_DOCKER
        if not re.fullmatch(r"[a-z][a-z0-9_]{1,100}", category):
            category = type(error).__name__
        raise SystemExit("installed_pair_host_failed:" + category)
