import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))

from gateway_runtime import private_json, save_private
from host_runtime import PAIR_LABEL, ROLE_LABEL
from host_service import PartialRoleRollback
from image_job import ImageJob, REQUEST_FIELDS, locked
from import_staged import begin_private_effect
from test_exit_protocol_data import spec


@unittest.skipUnless(os.geteuid() == 0, "private root rollback fixture")
class PartialRoleRollbackTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.units = self.directory / "units"
        self.units.mkdir(mode=0o700)
        test = self

        class Manager:
            directory = test.units
            def guard(self, name, missing=False):
                pass
            def active(self, name):
                return False

        class Docker:
            def __init__(self):
                self.owned = {}
                self.removed = []
            def inspect(self, identifier):
                return copy.deepcopy(self.owned.get(identifier))
            def call(self, args):
                if args[:3] == ["container", "ls", "-aq"]:
                    return "\n".join(self.owned).encode()
                if args[:3] == ["container", "rm", "--force"]:
                    self.removed.append(args[3])
                    self.owned.pop(args[3])
                    return b""
                raise AssertionError(args)

        self.docker = Docker()
        self.job = PartialRoleRollback(self.directory, Manager(), self.docker)

    def preparation(self, role="exit"):
        image = {
            "version": 1, "pairId": "11223344-5566-7788-9900-aabbccddeeff",
            "operationId": "a1223344-5566-7788-9900-aabbccddeeff", "revision": "2",
            "role": role, "topologyDigest": "0" * 64, "workerBundle": "c" * 64,
            "sourceDigest": "a" * 64,
        }
        identity = {**image, "imageId": "sha256:" + "b" * 64}
        material = {**identity, "protocolSpec": spec()}
        plans = {"image": image, "material": material}
        save_private(self.directory / "image-job.json", {
            "request": image, "complete": False, "failed": False, "imageId": None})
        save_private(self.directory / (role + "-material-job.json"), {
            "request": material, "complete": False, "materialDigest": None})
        private = self.directory / (role + "-material")
        private.mkdir(mode=0o700)
        save_private(private / "material.json", {"private": "SYNTHETIC-PRIVATE-MATERIAL"})
        if role == "exit":
            plans["identity"] = identity
            save_private(self.directory / "exit-identity-job.json", {
                "request": identity, "complete": False, "publicKey": None})
            private = self.directory / "exit-identity"
            private.mkdir(mode=0o700)
            save_private(private / "identity.pending", {"private": "SYNTHETIC-PRIVATE-IDENTITY"})
        return {**{key: image[key] for key in (
            "version", "pairId", "operationId", "workerBundle", "topologyDigest")},
            "revision": "3", "step": "remove-" + role, "plans": plans}

    def test_partial_exit_erased_with_exact_public_replay_and_no_resurrection(self):
        request = self.preparation()
        first = self.job.run_once(request)
        self.assertTrue(first["complete"])
        self.assertEqual(first, self.job.run_once(request))
        self.assertFalse((self.directory / "exit-material/material.json").exists())
        self.assertFalse((self.directory / "exit-identity/identity.pending").exists())
        self.assertTrue((self.directory / "exit-material-job.json").exists())
        self.assertNotIn("SYNTHETIC-PRIVATE", json.dumps(first))
        with self.assertRaisesRegex(ValueError, "private_inputs_already_stopped"):
            begin_private_effect(self.directory)
        with self.assertRaisesRegex(ValueError, "image_job_already_stopped"):
            ImageJob(self.directory).run(self.directory / "unused-build.lock")

    def test_partial_entry_does_not_need_or_create_an_exit_identity(self):
        request = self.preparation("entry")
        self.assertTrue(self.job.run_once(request)["complete"])
        self.assertFalse((self.directory / "entry-material/material.json").exists())
        self.assertFalse((self.directory / "exit-identity").exists())

    def test_live_generation_returns_pending_without_erasing_its_files(self):
        request = self.preparation()
        fd = locked(self.directory / "private-input-receipts.lock")
        try:
            self.assertFalse(self.job.run_once(request)["complete"])
            self.assertTrue((self.directory / "exit-material/material.json").exists())
            self.assertFalse((self.directory / "private-export-removal.json").exists())
        finally:
            os.close(fd)
        self.assertTrue(self.job.run_once(request)["complete"])

    def test_live_public_build_is_sealed_and_pending_then_reconciled(self):
        request = self.preparation()
        fd = locked(self.directory / "image-job.lock")
        try:
            self.assertFalse(self.job.run_once(request)["complete"])
            self.assertTrue((self.directory / "private-export-removal.json").exists())
            self.assertTrue((self.directory / "exit-material/material.json").exists())
        finally:
            os.close(fd)
        self.assertTrue(self.job.run_once(request)["complete"])
        changed = dict(request, revision="4")
        with self.assertRaisesRegex(ValueError, "partial_rollback_replay_conflict"):
            self.job.run_once(changed)

    def test_changed_binding_and_missing_plan_cannot_delete_private_material(self):
        request = self.preparation()
        changed = copy.deepcopy(request)
        changed["plans"]["material"]["operationId"] = "b1223344-5566-7788-9900-aabbccddeeff"
        with self.assertRaises(ValueError):
            self.job.run_once(changed)
        changed = copy.deepcopy(request)
        changed["plans"].pop("material")
        with self.assertRaises(ValueError):
            self.job.run_once(changed)
        self.assertFalse((self.directory / "private-export-removal.json").exists())
        self.assertTrue((self.directory / "exit-material/material.json").exists())

    def test_symlink_does_not_erase_any_private_leaf_or_follow_target(self):
        request = self.preparation()
        target = self.directory / "unrelated"
        target.write_text("must remain")
        material = self.directory / "exit-material/material.json"
        material.unlink()
        material.symlink_to(target)
        with self.assertRaisesRegex(ValueError, "unsafe_private_cleanup_file"):
            self.job.run_once(request)
        self.assertEqual(target.read_text(), "must remain")
        self.assertTrue((self.directory / "exit-identity/identity.pending").exists())

    def test_only_exact_inspected_orphan_crypto_is_removed(self):
        request = self.preparation()
        identifier = "123456789abc"
        image = request["plans"]["material"]["imageId"]
        container = {
            "Image": image,
            "Config": {"Image": image, "Labels": {
                PAIR_LABEL: request["pairId"], ROLE_LABEL: "exit-material"}},
            "HostConfig": {"NetworkMode": "none", "Privileged": False,
                           "ReadonlyRootfs": True, "CapDrop": ["ALL"]},
            "Mounts": [{"Type": "bind", "Source": str(self.directory / "exit-material"),
                        "Destination": "/material", "RW": True}],
        }
        self.docker.owned[identifier] = container
        container["Image"] = "sha256:" + "f" * 64
        with self.assertRaisesRegex(ValueError, "foreign_partial_crypto"):
            self.job.run_once(request)
        self.assertEqual([], self.docker.removed)
        container["Image"] = image
        self.assertTrue(self.job.run_once(request)["complete"])
        self.assertEqual([identifier], self.docker.removed)

    def test_foreign_material_without_any_plan_is_not_adopted(self):
        request = self.preparation()
        request["plans"] = {}
        for name in ("image-job.json", "exit-material-job.json", "exit-identity-job.json"):
            (self.directory / name).unlink()
        with self.assertRaisesRegex(ValueError, "unbound_partial_private_material"):
            self.job.run_once(request)
        self.assertTrue((self.directory / "exit-material/material.json").exists())

    def test_partial_service_unit_stops_without_finishing_prepare(self):
        import test_host_service as fixtures
        base = fixtures.HostServiceTest()
        base.setUp()
        self.addCleanup(base.doCleanups)
        self.assertFalse(base.job.install(base.request)["complete"])
        material = private_json(base.directory / "exit-material-job.json")["request"]
        identity = private_json(base.directory / "exit-identity-job.json")["request"]
        request = {**{key: base.request[key] for key in (
            "version", "pairId", "operationId", "workerBundle", "topologyDigest")},
            "revision": "3", "step": "remove-exit",
            "plans": {"material": material, "identity": identity, "service": base.request}}
        rollback = PartialRoleRollback(base.directory, base.manager, self.docker)
        self.assertTrue(rollback.run_once(request)["complete"])
        self.assertFalse(base.manager.active_state)
        self.assertFalse((base.directory / "exit-material/material.json").exists())
        self.assertFalse((base.directory / "exit-identity/identity.json").exists())
        with self.assertRaises(ValueError):
            base.job.install(base.request)
        self.assertTrue(rollback.run_once(request)["complete"])
