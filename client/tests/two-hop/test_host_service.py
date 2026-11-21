import json
import os
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))

import test_exit_host_runtime as fixtures
from exit_protocol_data import private_record
from host_runtime import ExitRuntime
from host_service import ExitServiceJob, Systemd, validate


@unittest.skipUnless(os.geteuid() == 0, "private root service fixture")
class HostServiceTest(unittest.TestCase):
    def setUp(self):
        self.base = fixtures.ExitHostRuntimeTest()
        self.base.setUp()
        self.addCleanup(self.base.doCleanups)
        self.directory = self.base.directory
        material = self.base.request
        self.request = {key: material[key] for key in (
            "version", "pairId", "operationId", "revision", "workerBundle", "topologyDigest", "imageId")}
        self.request.update(step="prepare-exit", materialRequestDigest=self.base.config["binding"],
                            materialDigest=self.base.config["materialDigest"], runtime=self.base.config)
        test = self

        class Manager:
            active_state = False
            def __init__(self):
                self.directory = test.directory / "units"
                self.directory.mkdir(mode=0o700)
                self.calls = []
            def guard(self, name, missing=False):
                self.calls.append(("guard", name))
            def reload(self):
                self.calls.append(("reload",))
            def enable(self, name):
                control = private_record(test.directory / "exit-service-control.json")
                assert control["running"] is True
                assert (self.directory / name).exists()
                self.calls.append(("enable", name))
                self.active_state = True
            def disable(self, name):
                control = private_record(test.directory / "exit-service-control.json")
                assert control["running"] is False
                self.calls.append(("disable", name))
                self.active_state = False
            def active(self, name):
                return self.active_state

        class Factory:
            def __call__(self, directory, image, config):
                stored = private_record(test.directory / "exit-service-job.json")
                assert stored["request"] == test.request
                return test.base.runtime
            def for_removal(self, directory, image, config):
                return ExitRuntime.for_removal(directory, image, config, test.base.docker)

        self.manager = Manager()
        self.job = ExitServiceJob(self.directory, self.manager, Factory())

    def removal(self):
        return {**{key: self.request[key] for key in (
            "version", "pairId", "operationId", "workerBundle", "topologyDigest")},
            "revision": "3", "step": "remove-exit", "planDigest": validate(self.request)}

    def test_pending_before_effects_process_ack_is_not_readiness(self):
        receipt = self.job.install(self.request)
        self.assertFalse(receipt["complete"])
        self.assertFalse(receipt["processesRunning"])
        self.assertTrue(receipt["unitActive"])
        self.assertNotIn("ready", receipt)
        self.assertNotIn("admitted", receipt)
        self.assertTrue(self.job.tick(self.request))
        self.assertTrue(self.job.tick(self.request))
        receipt = self.job.poll(self.request)
        self.assertTrue(receipt["complete"])
        self.assertTrue(receipt["processesRunning"])
        self.base.write_status(observedMonotonicMs=0)
        receipt = self.job.poll(self.request)
        self.assertTrue(receipt["complete"])  # historical installation acknowledgement
        self.assertFalse(receipt["processesRunning"])
        unit = self.job.unit(self.request).decode()
        self.assertIn("Restart=on-failure", unit)
        self.assertIn("CapabilityBoundingSet=\n", unit)
        self.assertIn("RestrictAddressFamilies=AF_UNIX", unit)
        self.assertNotIn("signingKey", unit)
        self.assertNotIn("PrivateKey", unit)

    def test_install_during_supervisor_reconcile_observes_bound_job(self):
        self.job.install(self.request)
        expected = self.job.poll(self.request)
        calls = list(self.manager.calls)
        with patch("host_service.locked", side_effect=BlockingIOError):
            self.assertEqual(self.job.install(self.request), expected)
            changed = dict(self.request, revision="9")
            with self.assertRaises(ValueError):
                self.job.install(changed)
        self.assertEqual(self.manager.calls, calls + [
            ("guard", self.job.paths(self.request)[0]),
            ("guard", self.job.paths(self.request)[0]),
        ])

    def test_stop_is_durable_before_disable_and_cannot_resurrect(self):
        self.job.install(self.request)
        self.job.tick(self.request)
        self.job.tick(self.request)
        self.assertTrue(self.job.stop(self.request, self.removal())["complete"])
        self.assertIsNone(self.base.docker.container)
        self.assertFalse(self.job.control(self.request)["running"])
        self.assertFalse(self.job.tick(self.request))
        with self.assertRaises(ValueError):
            self.job.install(self.request)
        self.assertTrue(self.job.stop(self.request, self.removal())["complete"])

    def test_remove_still_works_after_private_key_loss(self):
        self.job.install(self.request)
        self.job.tick(self.request)
        self.job.tick(self.request)
        (self.directory / "exit-material/material.json").unlink()
        (self.directory / "exit-identity/identity.json").unlink()
        self.assertTrue(self.job.stop(self.request, self.removal())["complete"])
        self.assertIsNone(self.base.docker.container)
        self.assertTrue(self.job.stop(self.request, self.removal())["complete"])

    def test_foreign_unit_file_preserved(self):
        name, _, _ = self.job.paths(self.request)
        path = self.manager.directory / name
        path.write_bytes(b"[Service]\nExecStart=/unrelated\n")
        with self.assertRaises(ValueError):
            self.job.install(self.request)
        self.assertEqual(path.read_bytes(), b"[Service]\nExecStart=/unrelated\n")
        self.assertFalse(any(call[0] == "enable" for call in self.manager.calls))

    def test_stale_removal_and_changed_plan_refused(self):
        self.job.install(self.request)
        removal = self.removal()
        removal["revision"] = self.request["revision"]
        with self.assertRaises(ValueError):
            self.job.stop(self.request, removal)
        changed = {**self.request, "topologyDigest": "e" * 64}
        with self.assertRaises(ValueError):
            self.job.install(changed)

    def test_foreign_systemd_fragment_or_dropin_rejected(self):
        manager = Systemd(self.manager.directory)
        name, _, _ = self.job.paths(self.request)
        expected = str(manager.directory / name)
        for fragment, dropin in (("/run/foreign.service", ""), (expected, "/run/override.conf")):
            result = SimpleNamespace(returncode=0, stdout=(
                "LoadState=loaded\nFragmentPath=" + fragment + "\nDropInPaths=" + dropin + "\n").encode())
            with patch.object(manager, "call", return_value=result):
                with self.assertRaises(ValueError):
                    manager.guard(name)
        absent = SimpleNamespace(returncode=1, stdout=b"LoadState=not-found\nFragmentPath=\nDropInPaths=\n")
        with patch.object(manager, "call", return_value=absent):
            manager.guard(name, missing=True)
            with self.assertRaises(ValueError):
                manager.guard(name)


if __name__ == "__main__":
    unittest.main()
