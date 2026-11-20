#!/usr/bin/env python3
import copy
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from gateway_runtime import private_json, save_private
from host_job import HostJob, validate

PAIR = "11223344-5566-7788-9900-aabbccddeeff"
OPERATION = "a1223344-5566-7788-9900-aabbccddeeff"


def request():
    image = "registry.test/amnezia@sha256:" + "a" * 64
    return {"version": 1, "pairId": PAIR, "operationId": OPERATION, "revision": "3",
            "workerBundle": "0" * 64,
            "gatewayDigest": hashlib.sha256(b"{}").hexdigest(),
            "topologyDigest": "0" * 64,
            "step": "prepare-entry", "runtime": {
                "gatewayImage": image, "entryImage": image, "entryProtocol": "amnezia-wireguard",
                "entryPort": 51820, "entryTransport": "udp",
            }}


class HostJobTest(unittest.TestCase):
    def job(self, directory, factory):
        path = Path(directory) / "gateway.json"
        if not path.exists():
            save_private(path, {})
        return HostJob(directory, factory)

    def test_persist_before_effect_and_resume_pending(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            calls = []
            class Runtime:
                def __init__(self, *args):
                    pass
                def reconcile_closed(self):
                    stored = private_json(directory / "host-job.json")
                    self_test.assertFalse(stored["complete"])
                    calls.append(1)
                    return len(calls) > 1
            self_test = self
            job = self.job(directory, Runtime)
            self.assertFalse(job.run_once(request())["complete"])
            # Constructing a new worker proves resumption does not depend on
            # process-local memory.
            receipt = self.job(directory, Runtime).run_once(request())
            self.assertTrue(receipt["complete"])
            self.assertEqual(receipt["operationId"], OPERATION)
            self.assertEqual(receipt["revision"], "3")
            self.assertEqual(len(calls), 2)

    def test_lost_completion_reply_returns_same_receipt_without_repeating_effect(self):
        with tempfile.TemporaryDirectory() as temporary:
            calls = []
            class Runtime:
                def __init__(self, *args):
                    pass
                def reconcile_closed(self):
                    calls.append(1)
                    return True
            receipt = self.job(temporary, Runtime).run_once(request())
            self.assertEqual(self.job(temporary, Runtime).run_once(request()), receipt)
            self.assertEqual(calls, [1])

    def test_unknown_effect_result_remains_pending(self):
        with tempfile.TemporaryDirectory() as temporary:
            class Runtime:
                def __init__(self, *args):
                    pass
                def reconcile_closed(self):
                    raise RuntimeError("synthetic SSH/process loss after effect")
            with self.assertRaises(RuntimeError):
                self.job(temporary, Runtime).run_once(request())
            self.assertFalse(private_json(Path(temporary) / "host-job.json")["complete"])

    def test_different_identity_revision_or_payload_is_never_silently_replayed(self):
        with tempfile.TemporaryDirectory() as temporary:
            calls = []
            class Runtime:
                def __init__(self, *args):
                    pass
                def reconcile_closed(self):
                    calls.append(1)
                    return False
            job = self.job(temporary, Runtime)
            job.run_once(request())
            for changes in ({"operationId": PAIR}, {"revision": "4"},
                            {"workerBundle": "1" * 64}, {"topologyDigest": "1" * 64},
                            {"runtime": {**request()["runtime"], "entryPort": 51821}}):
                with self.assertRaises(ValueError):
                    job.run_once({**request(), **changes})
            self.assertEqual(calls, [1])

    def test_gateway_bytes_are_bound_before_any_remote_effect(self):
        with tempfile.TemporaryDirectory() as temporary:
            calls = []
            class Runtime:
                def __init__(self, *args):
                    pass
                def reconcile_closed(self):
                    calls.append(1)
                    return False
            job = self.job(temporary, Runtime)
            job.run_once(request())
            save_private(Path(temporary) / "gateway.json", {"changed": True})
            with self.assertRaises(ValueError):
                job.run_once(request())
            self.assertEqual(calls, [1])
            self.assertFalse(private_json(Path(temporary) / "host-job.json")["complete"])

    def test_invalid_requests_fail_before_factory_or_journal(self):
        for changes in ({"version": True}, {"revision": 3}, {"revision": "03"},
                        {"revision": "0"}, {"revision": str((1 << 64) - 1)},
                        {"step": "activate"}, {"pairId": "bad"}, {"extra": True},
                        {"workerBundle": "bad"}, {"gatewayDigest": "bad"}, {"topologyDigest": "bad"}):
            with self.assertRaises((ValueError, TypeError)):
                validate({**request(), **changes})
        value = copy.deepcopy(request())
        value["runtime"]["secret"] = "must-not-be-in-job"
        with self.assertRaises(ValueError):
            validate(value)


if __name__ == "__main__":
    unittest.main()
