import copy
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest

from gateway_runtime import private_json, save_private
from image_job import Builder, ImageJob, serial_builder_config, validate, validate_context
from test_runtime_package import runtime_package, REPOSITORY


class ImageJobTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.source = self.directory / "source.tar.gz"
        self.raw = runtime_package.package(REPOSITORY)
        self.source.write_bytes(self.raw)
        self.source.chmod(0o600)
        self.request = {
            "version": 1, "pairId": "11223344-5566-7788-9900-aabbccddeeff",
            "operationId": "a1223344-5566-7788-9900-aabbccddeeff", "revision": "2",
            "sourceDigest": hashlib.sha256(self.raw).hexdigest(), "workerBundle": "a" * 64,
            "role": "exit", "topologyDigest": "0" * 64,
        }

    def stage(self, job):
        return job.stage(self.request, self.source, os.geteuid())

    def test_durable_pending_before_build_and_completion_replay(self):
        calls = []
        directory = self.directory
        class Builder:
            def build(self, raw, digest, path):
                calls.append(digest)
                assert private_json(directory / "image-job.json")["complete"] is False
                assert raw == (directory / "runtime-context.tar.gz").read_bytes()
                return "sha256:" + "b" * 64
        job = ImageJob(self.directory, Builder())
        self.assertFalse(self.stage(job)["complete"])
        result = job.run(self.directory / "global.lock")
        self.assertTrue(result["complete"])
        self.assertEqual(job.run(self.directory / "global.lock"), result)
        self.assertEqual(self.stage(job), result)
        self.assertEqual(calls, [self.request["sourceDigest"]])

    def test_failure_retains_pending_and_can_retry(self):
        class Failing:
            def build(self, *args):
                raise RuntimeError("must-not-appear-in-receipt")
        job = ImageJob(self.directory, Failing())
        self.stage(job)
        with self.assertRaises(RuntimeError):
            job.run(self.directory / "global.lock")
        receipt = job.status()
        self.assertTrue(receipt["failed"])
        self.assertFalse(receipt["complete"])
        self.assertNotIn("must-not-appear", str(receipt))
        self.assertIsInstance(private_json(self.directory / "image-job.json")["failedAt"], int)
        class Success:
            def build(self, *args):
                return "sha256:" + "c" * 64
        self.assertTrue(ImageJob(self.directory, Success()).run(self.directory / "global.lock")["complete"])
        self.assertNotIn("failedAt", private_json(self.directory / "image-job.json"))

    def test_run_publishes_heartbeat_during_build(self):
        directory = self.directory
        class Builder:
            heartbeat = None
            def build(self, raw, digest, path):
                stored = private_json(directory / "image-job.json")
                assert isinstance(stored["heartbeatAt"], int)
                if self.heartbeat is not None:
                    self.heartbeat()
                return "sha256:" + "d" * 64
        job = ImageJob(self.directory, Builder())
        self.stage(job)
        self.assertTrue(job.run(self.directory / "global.lock")["complete"])

    def test_lost_worker_is_reaped_and_retried_with_backoff(self):
        import time as clock
        from image_job import HEARTBEAT_STALE, RETRY_BACKOFF
        job = ImageJob(self.directory, None)
        self.stage(job)
        path = self.directory / "image-job.json"
        # Fresh pending job: poll keeps (re)spawning, nothing is reaped.
        self.assertTrue(job.poll_respawn())
        self.assertFalse(job.status()["failed"])
        # Stale heartbeat with a free lock proves the worker died unrecorded.
        stored = private_json(path)
        stored["heartbeatAt"] = int(clock.time()) - HEARTBEAT_STALE - 1
        save_private(path, stored)
        self.assertFalse(job.poll_respawn())
        receipt = job.status()
        self.assertTrue(receipt["failed"])
        self.assertFalse(receipt["complete"])
        # Failure is retried only after the backoff window.
        self.assertFalse(job.poll_respawn())
        stored = private_json(path)
        stored["failedAt"] = int(clock.time()) - RETRY_BACKOFF - 1
        save_private(path, stored)
        self.assertTrue(job.poll_respawn())

    def test_live_worker_lock_is_never_reaped(self):
        import time as clock
        from image_job import HEARTBEAT_STALE
        from image_job import locked
        job = ImageJob(self.directory, None)
        self.stage(job)
        path = self.directory / "image-job.json"
        stored = private_json(path)
        stored["heartbeatAt"] = int(clock.time()) - HEARTBEAT_STALE - 1
        save_private(path, stored)
        fd = locked(self.directory / "image-job.lock")
        try:
            self.assertTrue(job.poll_respawn())
            self.assertFalse(job.status()["failed"])
        finally:
            os.close(fd)

    def test_prebuilt_image_pull_verified_and_build_fallback(self):
        ref = "ghcr.io/example/amnezia-two-hop-runtime@sha256:" + "e" * 64
        calls = []
        class Pulling:
            heartbeat = None
            def pull(self, image_ref, digest):
                calls.append(("pull", image_ref, digest))
                return "sha256:" + "f" * 64
            def build(self, *args):
                calls.append(("build",))
                return "sha256:" + "0" * 64
        job = ImageJob(self.directory, Pulling())
        receipt = job.stage(self.request, self.source, os.geteuid(), ref)
        self.assertNotIn("prebuiltImage", receipt)  # Never echoed into the public receipt.
        self.assertEqual(receipt["requestDigest"], job.status()["requestDigest"])
        result = job.run(self.directory / "global.lock")
        self.assertTrue(result["complete"])
        self.assertEqual(result["imageId"], "sha256:" + "f" * 64)
        self.assertEqual(calls, [("pull", ref, self.request["sourceDigest"])])
        self.assertEqual(job.stage(self.request, self.source, os.geteuid(), ref), result)
        with self.assertRaises(ValueError):
            job.stage(self.request, self.source, os.geteuid(), None)  # Conflicting channel.
        # A pull failure (network, missing image, wrong source label) must
        # silently fall back to the verified local build.
        class FailingPull:
            heartbeat = None
            def pull(self, *args):
                raise RuntimeError("prebuilt_image_source_mismatch")
            def build(self, raw, digest, path):
                return "sha256:" + "1" * 64
        other = Path(self.temporary.name) / "other"
        other.mkdir(mode=0o700)
        fallback = ImageJob(other, FailingPull())
        fallback.stage(self.request, self.source, os.geteuid(), ref)
        self.assertEqual(fallback.run(other / "global.lock")["imageId"], "sha256:" + "1" * 64)

    def test_prebuilt_image_reference_is_strictly_validated(self):
        job = ImageJob(self.directory, None)
        for bad in ("", "docker.io/library/alpine@sha256:" + "e" * 64,
                    "ghcr.io/example/img:latest", "ghcr.io/example/img@sha256:" + "E" * 64,
                    "ghcr.io/example/img@sha256:" + "e" * 63, None):
            if bad is None:
                continue  # None means "no prebuilt image", a valid stage.
            with self.assertRaises(ValueError):
                job.stage(self.request, self.source, os.geteuid(), bad)



    def test_conflicting_or_corrupt_pending_never_changes_source(self):
        job = ImageJob(self.directory)
        self.stage(job)
        for changes in ({"revision": "3"}, {"workerBundle": "b" * 64},
                        {"role": "entry"}, {"topologyDigest": "1" * 64}):
            request = {**self.request, **changes}
            with self.assertRaises(ValueError):
                job.stage(request, self.source, os.geteuid())
        save_private(self.directory / "image-job.json", {"unexpected": True})
        with self.assertRaises((ValueError, KeyError)):
            self.stage(job)
        self.assertEqual((self.directory / "runtime-context.tar.gz").read_bytes(), self.raw)

    def test_source_digest_and_link_checks_precede_journal(self):
        job = ImageJob(self.directory)
        self.source.write_bytes(b"partial")
        with self.assertRaises(ValueError):
            self.stage(job)
        self.assertFalse((self.directory / "image-job.json").exists())

    def test_changed_installed_source_prevents_builder(self):
        job = ImageJob(self.directory)
        self.stage(job)
        (self.directory / "runtime-context.tar.gz").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            job.run(self.directory / "global.lock")
        self.assertFalse(job.status()["complete"])

    def test_strict_request_validation(self):
        for changes in ({"revision": 2}, {"revision": "02"}, {"version": True},
                        {"sourceDigest": "bad"}, {"workerBundle": "bad"}, {"extra": 1}):
            with self.assertRaises(ValueError):
                validate({**self.request, **changes})

    def test_foreign_or_unbounded_existing_builder_is_not_started_or_stopped(self):
        for foreign in (True, False):
            calls = []
            class Existing(Builder):
                def call(self, args, data=None, missing=False):
                    calls.append(args)
                    if args[:2] == ["container", "inspect"]:
                        return json.dumps([{
                            "HostConfig": {"Memory": 4 * 1024**3 if foreign else 0,
                                           "MemorySwap": 4 * 1024**3,
                                           "CpuQuota": 200000, "CpuPeriod": 100000},
                            "Config": {"Env": [] if foreign else ["AMNEZIA_TWO_HOP_BUILDER=1"]},
                        }]).encode()
                    return b"existing"
            with self.assertRaises(ValueError):
                Existing().build(self.raw, self.request["sourceDigest"], self.directory)
            self.assertFalse(any("--bootstrap" in command or "stop" in command or "build" in command
                                 for command in calls))

    def test_buildx_toml_normalization_preserves_serial_guard(self):
        self.assertTrue(serial_builder_config(b"[worker.oci]\n max-parallelism=1\n"))
        self.assertTrue(serial_builder_config(b"[worker]\n  [worker.oci]\n    max-parallelism = 1\n"))
        for raw in (b"", b"max-parallelism = 1", b"[worker.oci]\nmax-parallelism = 2",
                    b"[worker.containerd]\nmax-parallelism = 1",
                    b"[worker.oci]\nmax-parallelism = 1\nmax-parallelism = 2"):
            self.assertFalse(serial_builder_config(raw))

    def test_foreign_archive_member_link_duplicate_and_expansion_are_rejected(self):
        for kind in ("foreign", "link", "duplicate"):
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode="w:gz") as archive:
                item = tarfile.TarInfo("../../escape" if kind == "foreign" else "Dockerfile")
                if kind == "link":
                    item.type, item.linkname = tarfile.SYMTYPE, "/etc/shadow"
                archive.addfile(item)
                if kind == "duplicate":
                    archive.addfile(copy.copy(item))
            with self.assertRaises(ValueError):
                validate_context(stream.getvalue())
        with self.assertRaises(ValueError):
            validate_context(gzip.compress(bytes(32 * 1024 * 1024 + 1)))
