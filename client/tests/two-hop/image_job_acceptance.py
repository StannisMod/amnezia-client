#!/usr/bin/env python3
"""Offline real Docker/BuildKit image-job lifecycle, not VPN provisioning."""
import base64
import fcntl
import hashlib
import io
import json
import os
import signal
import shutil
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

SCRIPTS = Path("/src/client/server_scripts/two_hop")
sys.path.insert(0, str(SCRIPTS))
from bootstrap_workers import install
from modules_roster import MODULES
from gateway_runtime import private_json
from image_job import Builder, ImageJob


class DiagnosticBuilder(Builder):
    # Used only after a failed synthetic/public-source fixture, never by the app.
    def call(self, args, data=None, missing=False):
        result = subprocess.run(["docker", *args], input=data, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=120, pass_fds=self.lock_fds)
        if result.returncode:
            if missing:
                return None
            raise RuntimeError("fixture docker " + " ".join(args) + ": " + result.stderr.decode()[-4000:])
        if args[0] == "exec" and args[-1] == "/etc/buildkit/buildkitd.toml":
            print("Fixture BuildKit config:", result.stdout.decode(), flush=True)
        return result.stdout


def call(*args, data=None, timeout=120):
    result = subprocess.run(args, input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=timeout)
    if result.returncode:
        raise RuntimeError("image_job_fixture_failed: " + args[0] + ": " + result.stderr.decode()[-2000:])
    return result.stdout


def main():
    assert os.environ.get("AMNEZIA_DISPOSABLE_NETWORK_TEST") == "1"
    daemon = subprocess.Popen(["dockerd", "--storage-driver=vfs", "--iptables=false",
                               "--ip6tables=false", "--ip-masq=false"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 30
        while subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL).returncode:
            if daemon.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("disposable_image_job_docker_unavailable")
            time.sleep(0.1)
        call("docker", "load", "--input", "/fixture-images.tar")
        with tempfile.TemporaryDirectory(prefix="amnezia-image-job-") as temporary:
            root = Path(temporary)
            staging = root / "workers"
            staging.mkdir(mode=0o700)
            manifest = {}
            for name in MODULES:
                path = staging / name
                path.write_bytes((SCRIPTS / name).read_bytes())
                path.chmod(0o600)
                manifest[name] = hashlib.sha256(path.read_bytes()).hexdigest()
            pair = str(uuid.uuid4())
            Path("/opt/amnezia").mkdir(mode=0o755, parents=True, exist_ok=True)
            installed = install(staging, 0, pair,
                                json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode())
            state = Path(installed["stateDirectory"])
            worker = str(Path(installed["workersDirectory"]) / "image_job.py")
            # No network/base pull and no compilers: test the actual durable
            # dispatcher, detached process, cgroup guard and result binding.
            context = io.BytesIO()
            files = {"Dockerfile": b"FROM scratch\nCOPY two_hop/gateway_runtime.py /fixture\n",
                     "routing/go.mod": b"module fixture\n", "routing/go.sum": b"",
                     "routing/cmd/amnezia-two-hop-health/main_linux.go": b"package main\n",
                     "routing/cmd/amnezia-two-hop-bridge/main_linux.go": b"package main\n",
                     "two_hop/gateway_runtime.py": b"# synthetic image-job fixture, not a VPN runtime\n"}
            with tarfile.open(fileobj=context, mode="w:gz") as archive:
                for name, raw in files.items():
                    entry = tarfile.TarInfo(name)
                    entry.size = len(raw)
                    archive.addfile(entry, io.BytesIO(raw))
            source = root / "context.tar.gz"
            source.write_bytes(context.getvalue())
            source.chmod(0o600)
            request = {"version": 1, "pairId": pair, "operationId": str(uuid.uuid4()),
                       "revision": "2", "sourceDigest": hashlib.sha256(source.read_bytes()).hexdigest(),
                       "workerBundle": installed["bundleDigest"], "role": "exit", "topologyDigest": "0" * 64}
            command = ["python3", "-E", "-s", worker, "--state-dir", str(state)]
            encoded = base64.b64encode(json.dumps(request).encode()).decode()
            # Gate the real Docker build client before exec, with inherited
            # operation/global descriptors still open. Kill its Python parent,
            # verify both locks remain owned, then let real BuildKit finish.
            gate = root / "gate"
            gate.mkdir(mode=0o700)
            real_docker = shutil.which("docker")
            assert real_docker
            wrapper = gate / "docker"
            wrapper.write_text(
                "#!/usr/bin/python3\nimport json,os,pathlib,sys,time\n"
                f"gate=pathlib.Path({str(gate)!r})\n"
                "if sys.argv[1:3]==['buildx','build']:\n"
                " (gate/'entering').write_text(json.dumps({'parent':os.getppid(),'client':os.getpid()}))\n"
                " (gate/'entering').replace(gate/'entered')\n"
                " deadline=time.monotonic()+90\n"
                " while not (gate/'release').exists():\n"
                "  if time.monotonic()>deadline:sys.exit(90)\n"
                "  time.sleep(0.05)\n"
                f"os.execv({real_docker!r},[{real_docker!r},*sys.argv[1:]])\n")
            wrapper.chmod(0o700)
            original_path = os.environ["PATH"]
            os.environ["PATH"] = str(gate) + os.pathsep + original_path
            try:
                pending = json.loads(call(*command, "--request-base64", encoded,
                                          "--source", str(source), "--source-uid", "0"))
            finally:
                os.environ["PATH"] = original_path
            assert pending["complete"] is False and pending["failed"] is False
            assert private_json(state / "image-job.json")["complete"] is False
            deadline = time.monotonic() + 90
            while not (gate / "entered").exists():
                assert time.monotonic() < deadline, "real_build_client_gate_timeout"
                time.sleep(0.1)
            processes = json.loads((gate / "entered").read_text())
            os.kill(processes["parent"], signal.SIGKILL)
            for lock_path in (state / "image-job.lock", Path("/opt/amnezia/two-hop/image-build.lock")):
                with lock_path.open("rb") as held:
                    try:
                        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        pass
                    else:
                        raise AssertionError("orphan Docker client lost inherited build lock")
            still_pending = json.loads(call(*command, "--poll"))
            assert still_pending["complete"] is False and still_pending["failed"] is False
            (gate / "release").touch()
            deadline = time.monotonic() + 120
            while True:
                receipt = json.loads(call(*command, "--poll"))
                if receipt["failed"]:
                    # The fixture has only synthetic public source. Re-run via
                    # the class to expose the sanitized guard/command category.
                    ImageJob(state, DiagnosticBuilder()).run(Path("/opt/amnezia/two-hop/image-build.lock"))
                    raise RuntimeError("detached_image_job_failed")
                if receipt["complete"]:
                    break
                assert time.monotonic() < deadline, "detached_image_job_timeout"
                time.sleep(0.2)
            image = json.loads(call("docker", "image", "inspect", receipt["imageId"]))[0]
            assert image["Config"]["Labels"]["org.amnezia.two-hop.source"] == request["sourceDigest"]
            assert json.loads(call(*command, "--run")) == receipt
            assert json.loads(call(*command, "--request-base64", encoded,
                                   "--source", str(source), "--source-uid", "0")) == receipt
            print("PASS: actual installed image job, detached build/poll, bounded owned BuildKit,"
                  " SIGKILL parent/inherited Docker locks, pinned image receipt"
                  " and durable completion replay", flush=True)
    finally:
        daemon.terminate()
        try:
            daemon.wait(timeout=15)
        except subprocess.TimeoutExpired:
            daemon.kill()
            daemon.wait(timeout=5)


if __name__ == "__main__":
    main()
