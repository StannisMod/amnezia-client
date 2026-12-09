#!/usr/bin/env python3
"""Durable, detached build of the app's public runtime context.

No VPN identity/configuration is accepted here. The caller binds the exact
source digest, worker bundle and pending operation before any Docker effects.
"""
import argparse
import base64
import fcntl
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

from gateway_runtime import object_pairs, private_bytes, private_json, require, save_private
from host_job import canonical_id
from import_staged import check_directory, read_private

SOURCE_LABEL = "org.amnezia.two-hop.source"
LIMIT = 2 * 1024 * 1024
BUILD_TIMEOUT = 7200
# A live build refreshes its heartbeat well inside this window; a pending
# journal older than this with a free job lock proves the worker is dead.
HEARTBEAT_INTERVAL = 15
HEARTBEAT_STALE = 300
# A failed build is retried by later polls, but never more often than this.
RETRY_BACKOFF = 600
REQUEST_FIELDS = frozenset({
    "version", "pairId", "operationId", "revision", "sourceDigest", "workerBundle", "role", "topologyDigest",
})
PREBUILT_IMAGE = re.compile(r"ghcr\.io/[a-z0-9._/-]{1,200}@sha256:[0-9a-f]{64}")
# Generated from client/server_scripts/two_hop/modules.json by scripts/sync-two-hop-modules.py; do not edit here.
CONTEXT_WORKERS = (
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


def validate(request):
    require(isinstance(request, dict) and set(request) == REQUEST_FIELDS, "invalid_image_job")
    require(type(request["version"]) is int and request["version"] == 1, "invalid_image_version")
    require(canonical_id(request["pairId"]) and canonical_id(request["operationId"]),
            "invalid_image_identity")
    revision = request["revision"]
    require(isinstance(revision, str) and re.fullmatch(r"[1-9][0-9]{0,19}", revision)
            and int(revision) < (1 << 64) - 1, "invalid_image_revision")
    require(request["role"] in ("entry", "exit"), "invalid_image_role")
    for field in ("sourceDigest", "workerBundle", "topologyDigest"):
        require(isinstance(request[field], str) and re.fullmatch(r"[0-9a-f]{64}", request[field]),
                "invalid_image_digest")
    return hashlib.sha256(json.dumps(request, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def validate_context(raw):
    require(len(raw) <= LIMIT, "image_context_too_large")
    names, total = set(), 0
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as zipped:
        expanded = zipped.read(16 * LIMIT + 1)
    require(len(expanded) <= 16 * LIMIT, "image_context_expansion_limit")
    with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as archive:
        for item in archive:
            name = item.name
            allowed = name in ("Dockerfile", "xray-udp.patch", "routing/go.mod", "routing/go.sum") \
                or re.fullmatch(r"routing/(?:cmd/amnezia-two-hop-(?:health|bridge)|twohophealth|serverbridge)"
                                r"/[a-zA-Z0-9_]+\.go", name) \
                or name in {"two_hop/" + file for file in CONTEXT_WORKERS}
            require(allowed and item.isfile() and name not in names and 0 <= item.size <= LIMIT,
                    "unsafe_image_context_member")
            require(not name.endswith("_test.go"), "unexpected_image_test_source")
            names.add(name)
            total += item.size
            require(total <= 16 * LIMIT and len(names) <= 128, "image_context_expansion_limit")
            # Force bounded decompression now, before any privileged publication.
            source = archive.extractfile(item)
            require(source is not None and len(source.read(item.size + 1)) == item.size,
                    "truncated_image_context")
    require({"Dockerfile", "routing/go.mod", "routing/go.sum",
             "routing/cmd/amnezia-two-hop-health/main_linux.go",
             "routing/cmd/amnezia-two-hop-bridge/main_linux.go",
             "two_hop/gateway_runtime.py"} <= names, "incomplete_image_context")


def locked(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_nlink == 1 and info.st_mode & 0o077 == 0, "unsafe_image_lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BaseException:
        os.close(fd)
        raise
    return fd


def serial_builder_config(raw):
    # Buildx can re-serialize the supplied TOML, adding the parent [worker]
    # table and indentation. Validate its narrow semantics, not byte identity.
    if not isinstance(raw, bytes) or len(raw) > 4096:
        return False
    section, count = None, 0
    try:
        for line in raw.decode("ascii").splitlines():
            line = line.strip()
            if not line:
                continue
            if line in ("[worker]", "[worker.oci]"):
                section = line
            elif section == "[worker.oci]" and re.fullmatch(r"max-parallelism\s*=\s*1", line):
                count += 1
            else:
                return False
    except UnicodeError:
        return False
    return count == 1


class Builder:
    lock_fds = ()
    # Optional callable refreshed while a build runs; the job uses it to prove
    # liveness so a lost worker is distinguishable from a slow build.
    heartbeat = None

    def call(self, args, data=None, missing=False):
        result = subprocess.run(["docker", *args], input=data, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=7200 if data else 120, check=False,
                                pass_fds=self.lock_fds)
        if result.returncode:
            if missing:
                return None
            raise RuntimeError("runtime_image_build_failed")
        require(len(result.stdout) <= 65536, "oversized_image_build_reply")
        return result.stdout

    def pull(self, ref, digest):
        # A CI-published image is admissible only when its source label proves
        # it was built from this exact public context; anything else falls
        # back to the local build. The result is used by immutable image ID.
        result = subprocess.run(["docker", "pull", "--quiet", ref], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=1800, check=False,
                                pass_fds=self.lock_fds)
        if result.returncode or len(result.stdout) > 65536:
            raise RuntimeError("prebuilt_image_pull_failed")
        inspected = json.loads(self.call(["image", "inspect", ref]))
        require(isinstance(inspected, list) and len(inspected) == 1, "invalid_prebuilt_image")
        image = inspected[0].get("Id")
        require(isinstance(image, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", image),
                "invalid_prebuilt_image")
        require((inspected[0].get("Config", {}).get("Labels") or {}).get(SOURCE_LABEL) == digest,
                "prebuilt_image_source_mismatch")
        return image

    def builder_running(self, name):
        result = subprocess.run(["docker", "container", "inspect", "-f", "{{.State.Running}}",
                                 "buildx_buildkit_" + name + "0"], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=60, check=False,
                                pass_fds=self.lock_fds)
        return result.returncode == 0 and result.stdout.strip() == b"true"

    def build_call(self, name, digest, result_path, raw):
        # A dead builder must not leave the client (and this job) pending until
        # the full build timeout: watch its container and fail within seconds.
        client = subprocess.Popen(["docker", "buildx", "build", "--builder", name, "--load",
                                   "--quiet", "--label", SOURCE_LABEL + "=" + digest,
                                   "--iidfile", str(result_path), "-"], stdin=subprocess.PIPE,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  pass_fds=self.lock_fds)
        try:
            try:
                client.stdin.write(raw)
                client.stdin.close()
            except BrokenPipeError:
                pass
            deadline = time.monotonic() + BUILD_TIMEOUT
            while client.poll() is None:
                if time.monotonic() > deadline:
                    raise RuntimeError("runtime_image_build_failed")
                if self.heartbeat is not None:
                    self.heartbeat()
                time.sleep(HEARTBEAT_INTERVAL)
                if client.poll() is None and not self.builder_running(name):
                    raise RuntimeError("runtime_image_builder_lost")
            if client.returncode:
                raise RuntimeError("runtime_image_build_failed")
        finally:
            if client.poll() is None:
                client.kill()
            client.wait()

    def build(self, raw, digest, directory):
        # Never --use a builder or alter the operator's selected Docker context.
        # One host-wide owned builder also bounds orphaned builds after the
        # SSH/job process dies. max-parallelism=1 prevents overlapping Go RUNs.
        name = "amnezia-two-hop-runtime-v1"
        config = b"[worker.oci]\n  max-parallelism = 1\n"
        config_path = directory / "buildkitd.toml"
        try:
            config_fd = os.open(config_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            require(private_bytes(config_path, maximum=4096) == config, "image_builder_config_conflict")
        else:
            with os.fdopen(config_fd, "wb") as output:
                output.write(config)
                output.flush()
                os.fsync(output.fileno())
        created = self.call(["buildx", "inspect", name], missing=True) is None
        if created:
            self.call(["buildx", "create", "--name", name, "--driver", "docker-container",
                       "--buildkitd-config", str(config_path),
                       "--driver-opt", "memory=4g,memory-swap=4g,cpu-period=100000,cpu-quota=200000,"
                       "env.GOMAXPROCS=2,env.AMNEZIA_TWO_HOP_BUILDER=1"])
            self.call(["buildx", "inspect", name, "--bootstrap"])
        containers = json.loads(self.call(["container", "inspect", "buildx_buildkit_" + name + "0"]))
        require(isinstance(containers, list) and len(containers) == 1, "invalid_image_builder")
        host = containers[0].get("HostConfig", {})
        require((host.get("Memory"), host.get("MemorySwap"), host.get("CpuQuota"), host.get("CpuPeriod"))
                == (4 * 1024**3, 4 * 1024**3, 200000, 100000), "unbounded_image_builder")
        require("AMNEZIA_TWO_HOP_BUILDER=1" in containers[0].get("Config", {}).get("Env", []),
                "foreign_image_builder")
        if not created:
            self.call(["buildx", "inspect", name, "--bootstrap"])
        require(serial_builder_config(self.call(["exec", "buildx_buildkit_" + name + "0",
                                                 "cat", "/etc/buildkit/buildkitd.toml"])),
                "parallel_image_builder")
        result_path = directory / "image-id.pending"
        try:
            result_path.unlink(missing_ok=True)
            self.build_call(name, digest, result_path, raw)
            # Docker creates the public IID file; it is not a VPN secret.
            fd = os.open(result_path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as source:
                info = os.fstat(source.fileno())
                require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                        and info.st_nlink == 1 and info.st_size <= 128, "unsafe_image_id_file")
                image = source.read(129).decode("ascii").strip()
            require(re.fullmatch(r"sha256:[0-9a-f]{64}", image), "invalid_runtime_image_id")
            inspected = json.loads(self.call(["image", "inspect", image]))
            require(isinstance(inspected, list) and len(inspected) == 1
                    and inspected[0].get("Id") == image
                    and (inspected[0].get("Config", {}).get("Labels") or {}).get(SOURCE_LABEL) == digest,
                    "runtime_image_receipt_mismatch")
            return image
        finally:
            self.call(["buildx", "stop", name])
            result_path.unlink(missing_ok=True)


class ImageJob:
    def __init__(self, directory, builder=None):
        self.directory = Path(directory)
        check_directory(self.directory, os.geteuid())
        self.builder = builder or Builder()

    def receipt(self, stored):
        request = stored["request"]
        digest = validate(request)
        require({"request", "complete", "imageId", "failed"} <= set(stored)
                <= {"request", "complete", "imageId", "failed", "heartbeatAt", "failedAt",
                    "prebuiltImage"}
                and type(stored["complete"]) is bool and type(stored["failed"]) is bool,
                "invalid_image_journal")
        for field in ("heartbeatAt", "failedAt"):
            require(field not in stored
                    or (type(stored[field]) is int and 0 <= stored[field] < 1 << 63),
                    "invalid_image_journal")
        require("prebuiltImage" not in stored
                or (isinstance(stored["prebuiltImage"], str)
                    and PREBUILT_IMAGE.fullmatch(stored["prebuiltImage"]) is not None),
                "invalid_image_journal")
        image = stored["imageId"]
        require((not stored["complete"] and image is None)
                or (stored["complete"] and not stored["failed"] and isinstance(image, str)
                    and re.fullmatch(r"sha256:[0-9a-f]{64}", image)), "invalid_image_journal_result")
        return {"version": 1, **request, "requestDigest": digest, "complete": stored["complete"],
                "failed": stored["failed"], "imageId": image}

    def stage(self, request, source, uid, prebuilt=None):
        validate(request)
        if prebuilt is not None:
            require(isinstance(prebuilt, str) and PREBUILT_IMAGE.fullmatch(prebuilt) is not None,
                    "invalid_prebuilt_image")
        raw = read_private(Path(source), uid, request["sourceDigest"])
        validate_context(raw)
        fd = locked(self.directory / "image-job.lock")
        try:
            require(not os.path.lexists(self.directory / "private-export-removal.json"),
                    "image_job_already_stopped")
            path = self.directory / "image-job.json"
            try:
                stored = private_json(path, maximum=8192)
            except FileNotFoundError:
                stored = None
            if stored is not None:
                self.receipt(stored)
                require(stored["request"] == request, "image_job_conflict")
                require(stored.get("prebuiltImage") == prebuilt, "image_job_conflict")
                return self.receipt(stored)
            # Source and pending record are durable before spawning or Docker.
            destination = self.directory / "runtime-context.tar.gz"
            try:
                existing = private_bytes(destination)
            except FileNotFoundError:
                existing = None
            if existing is not None:
                require(existing == raw, "image_source_conflict")
            else:
                temporary_fd, temporary_name = tempfile.mkstemp(prefix=".image-source-", dir=self.directory)
                try:
                    with os.fdopen(temporary_fd, "wb") as output:
                        output.write(raw)
                        output.flush()
                        os.fsync(output.fileno())
                    os.link(temporary_name, destination, follow_symlinks=False)
                finally:
                    os.unlink(temporary_name)
            stored = {"request": request, "complete": False, "failed": False, "imageId": None,
                      "heartbeatAt": int(time.time())}
            if prebuilt is not None:
                stored["prebuiltImage"] = prebuilt
            save_private(path, stored)  # fsyncs the directory, including source publication.
            return self.receipt(stored)
        finally:
            os.close(fd)

    def status(self):
        return self.receipt(private_json(self.directory / "image-job.json", maximum=8192))

    def poll_respawn(self):
        """Decide whether a poll should (re)spawn a detached --run worker.

        A pending journal whose heartbeat is stale while the job lock is free
        proves the worker died without recording failure (lost SSH session,
        killed builder): record the failure so the caller sees it, then let a
        later poll retry after the backoff instead of pending forever.
        """
        path = self.directory / "image-job.json"
        stored = private_json(path, maximum=8192)
        self.receipt(stored)
        if stored["complete"]:
            return False
        now = int(time.time())
        if stored["failed"]:
            return now - stored.get("failedAt", 0) >= RETRY_BACKOFF
        if now - stored.get("heartbeatAt", 0) < HEARTBEAT_STALE:
            return True  # Fresh or live pending job; duplicate children exit on the lock.
        try:
            fd = locked(self.directory / "image-job.lock")
        except OSError:
            return True  # A live worker holds the lock; duplicate exits harmlessly.
        try:
            stored["failed"] = True
            stored["failedAt"] = now
            save_private(path, stored)
        finally:
            os.close(fd)
        return False  # Report the loss first; retry after the backoff.

    def run(self, global_lock):
        fd = locked(self.directory / "image-job.lock")
        shared = None
        try:
            require(not os.path.lexists(self.directory / "private-export-removal.json"),
                    "image_job_already_stopped")
            stored = private_json(self.directory / "image-job.json", maximum=8192)
            receipt = self.receipt(stored)
            if receipt["complete"]:
                return receipt
            raw = private_bytes(self.directory / "runtime-context.tar.gz")
            require(hashlib.sha256(raw).hexdigest() == stored["request"]["sourceDigest"],
                    "installed_image_source_changed")
            validate_context(raw)
            # Also serialize builds from different pairs on the same host.
            shared = locked(global_lock)
            # Docker clients retain both locks if this Python parent is killed.
            # A retry cannot race an orphan client from the same/another pair.
            self.builder.lock_fds = (fd, shared)
            stored["failed"] = False
            stored.pop("failedAt", None)
            stored["heartbeatAt"] = int(time.time())
            save_private(self.directory / "image-job.json", stored)

            def beat():
                stored["heartbeatAt"] = int(time.time())
                save_private(self.directory / "image-job.json", stored)

            self.builder.heartbeat = beat
            try:
                image = None
                prebuilt = stored.get("prebuiltImage")
                if prebuilt is not None:
                    try:
                        beat()
                        image = self.builder.pull(prebuilt, stored["request"]["sourceDigest"])
                    except Exception:
                        image = None  # The verified local build remains the fallback.
                if image is None:
                    image = self.builder.build(raw, stored["request"]["sourceDigest"], self.directory)
                require(isinstance(image, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", image),
                        "invalid_image_builder_result")
            except Exception:
                stored["failed"] = True
                stored["failedAt"] = int(time.time())
                save_private(self.directory / "image-job.json", stored)
                raise
            finally:
                self.builder.heartbeat = None
            stored.update(complete=True, failed=False, imageId=image)
            save_private(self.directory / "image-job.json", stored)
            return self.receipt(stored)
        finally:
            if shared is not None:
                os.close(shared)
            os.close(fd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--request-base64")
    parser.add_argument("--source")
    parser.add_argument("--source-uid", type=int)
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--poll", action="store_true")
    parser.add_argument("--prebuilt")
    args = parser.parse_args()
    require(os.geteuid() == 0, "image_job_requires_root")
    job = ImageJob(args.state_dir)
    if args.request_base64 is not None:
        require(not args.run and not args.poll and len(args.request_base64) <= 8192
                and args.source is not None and args.source_uid is not None and args.source_uid >= 0,
                "invalid_image_job_arguments")
        request = json.loads(base64.b64decode(args.request_base64, validate=True), object_pairs_hook=object_pairs)
        validate(request)
        require(Path(__file__).resolve().parent.name == request["workerBundle"], "wrong_image_worker_bundle")
        require(job.directory == Path("/opt/amnezia/two-hop") / request["pairId"] / "state",
                "wrong_image_state_directory")
        receipt = job.stage(request, args.source, args.source_uid, args.prebuilt)
    else:
        require(args.run != args.poll and args.source is None and args.source_uid is None
                and args.prebuilt is None, "invalid_image_job_arguments")
        receipt = job.status()
        require(Path(__file__).resolve().parent.name == receipt["workerBundle"], "wrong_image_worker_bundle")
        require(job.directory == Path("/opt/amnezia/two-hop") / receipt["pairId"] / "state",
                "wrong_image_state_directory")
        receipt = job.run(Path("/opt/amnezia/two-hop/image-build.lock")) if args.run else receipt
    # A pending poll also recovers a lost worker/process or waits for another
    # pair's global build lock without re-uploading the public context. Existing
    # worker/Docker clients hold the locks, so duplicate children exit harmlessly.
    if args.run or args.request_base64 is not None:
        spawn = not receipt["complete"] and (args.run is False)
    else:
        spawn = job.poll_respawn()
        receipt = job.status()  # A reaped lost worker must be reported as failed now.
    if spawn:
        subprocess.Popen([sys.executable, "-E", "-s", str(Path(__file__).resolve()),
                          "--state-dir", str(job.directory), "--run"],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True)
    print(json.dumps(receipt, sort_keys=True, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, tarfile.TarError,
            subprocess.SubprocessError):
        raise SystemExit("two_hop_image_job_failed")
