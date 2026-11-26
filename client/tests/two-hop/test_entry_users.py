import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from entry_users import EntryUsers
from exit_protocol_data import canonical, create_wireguard, private_record
from test_exit_protocol_data import spec


class EntryUsersTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.keys = 0
        def crypto(args, data=None):
            self.keys += 1
            return base64.b64encode(bytes([self.keys]) * 32) + b"\n"
        self.crypto = crypto
        self.spec = spec("amnezia-awg2") | {"headerProtection": True}
        self.material = create_wireguard(self.spec, self.crypto)
        self.binding = hashlib.sha256(canonical({"spec": self.spec, "material": self.material})).hexdigest()
        self.owner = EntryUsers(self.directory, self.spec, self.material, self.binding, self.crypto)

    def request(self, action="issue", identifier=None, revision="0"):
        return {"version": 1, "baseDigest": self.binding, "operationId": str(uuid.uuid4()),
                "expectedRevision": revision, "action": action,
                "userId": identifier or str(uuid.uuid4()), "name": "Synthetic user"}

    def test_pending_precedes_keys_and_replay_survives_new_owner(self):
        request = self.request()
        def crypto(args, data=None):
            state = private_record(self.directory / "users.json")
            self.assertEqual(state["pending"]["request"], request)
            self.assertEqual(state["revision"], "0")
            return self.crypto(args, data)
        self.owner.run = crypto
        receipt = self.owner.apply(request)
        before = (self.directory / "users.json").read_bytes()
        owner = EntryUsers(self.directory, self.spec, self.material, self.binding,
                           lambda *_: self.fail("replay regenerated keys"))
        self.assertEqual(owner.apply(request), receipt)
        self.assertEqual((self.directory / "users.json").read_bytes(), before)
        profile = owner.private_profile(request["userId"], "1")
        self.assertIn("Address = 10.200.0.3/32", profile)
        for line in profile.splitlines():
            if line.startswith(("PrivateKey = ", "PresharedKey = ", "HeaderProtectionKey = ")):
                self.assertNotIn(line.split(" = ", 1)[1], json.dumps(receipt))
        self.assertEqual(owner.desired(), owner.desired())
        self.assertEqual((self.directory / "users.json").stat().st_mode & 0o777, 0o600)

    def test_lost_generation_reply_keeps_old_desired_and_allows_same_retry(self):
        request = self.request()
        def fail(*_):
            raise RuntimeError("synthetic_crypto_failure")
        self.owner.run = fail
        with self.assertRaises(RuntimeError):
            self.owner.apply(request)
        self.assertEqual(self.owner.desired()["revision"], "0")
        self.assertEqual(self.owner.desired()["serverConfig"], self.material["serverConfig"])
        with self.assertRaises(ValueError):
            self.owner.apply(self.request())
        self.owner.run = self.crypto
        self.assertEqual(self.owner.apply(request)["revision"], "1")

    def test_revocation_erases_profile_and_psk_without_reusing_address(self):
        first = self.request()
        self.owner.apply(first)
        native = self.owner.private_profile(first["userId"], "1")
        psk = next(line.split(" = ", 1)[1] for line in native.splitlines()
                   if line.startswith("PresharedKey = "))
        revoke = self.request("revoke", first["userId"], "1")
        receipt = self.owner.apply(revoke)
        self.assertEqual(self.owner.apply(revoke), receipt)
        state = private_record(self.directory / "users.json")
        self.assertTrue(state["users"][first["userId"]]["revoked"])
        self.assertNotIn(psk, json.dumps(state))
        self.assertNotIn("AllowedIPs = 10.200.0.3/32", self.owner.desired()["serverConfig"])
        with self.assertRaises(ValueError):
            self.owner.private_profile(first["userId"], "2")
        # An old successful issue acknowledgement cannot resurrect/re-export it.
        self.assertEqual(self.owner.apply(first)["revision"], "1")
        with self.assertRaises(ValueError):
            self.owner.private_profile(first["userId"], "1")
        second = self.request(revision="2")
        self.owner.apply(second)
        self.assertIn("Address = 10.200.0.4/32", self.owner.private_profile(second["userId"], "3"))
        with self.assertRaises(ValueError):
            self.owner.apply(self.request(identifier=first["userId"], revision="3"))

    def test_cas_drift_and_changed_operation_rejected_without_writes(self):
        request = self.request()
        self.owner.apply(request)
        before = (self.directory / "users.json").read_bytes()
        changed = copy.deepcopy(request)
        changed["name"] = "Different request"
        with self.assertRaises(ValueError):
            self.owner.apply(changed)
        with self.assertRaises(ValueError):
            self.owner.apply(self.request())
        with self.assertRaises(ValueError):
            self.owner.private_profile(request["userId"], "0")
        changed_material = copy.deepcopy(self.material)
        changed_material["nativeProfile"] += "\n"
        with self.assertRaises(ValueError):
            EntryUsers(self.directory, self.spec, changed_material, self.binding, self.crypto)
        self.assertEqual((self.directory / "users.json").read_bytes(), before)

    def test_symlink_store_and_insecure_lock_rejected(self):
        target = self.directory / "unrelated"
        target.write_bytes(b"preserve")
        (self.directory / "users.json").symlink_to(target)
        with self.assertRaises(OSError):
            self.owner.apply(self.request())
        self.assertEqual(target.read_bytes(), b"preserve")
        (self.directory / "users.json").unlink()
        os.chmod(self.directory / "users.lock", 0o644)
        with self.assertRaises(ValueError):
            self.owner.apply(self.request())

    def test_shadowsocks_is_an_explicit_shared_rotation_not_fake_per_user_revoke(self):
        from exit_protocol_data import create_shadowsocks
        value = {"protocol": "amnezia-ssxray", "endpoint": "192.0.2.10", "port": 443,
                 "network": "10.201.0.0/24", "mtu": 1280, "transport": "tcp+udp"}
        material = create_shadowsocks(value)
        before = copy.deepcopy(material)
        binding = hashlib.sha256(canonical({"spec": value, "material": material})).hexdigest()
        owner = EntryUsers(self.directory, value, material, binding)
        initial = owner.private_profile(owner.shared_id, "0")
        request = {"version": 1, "baseDigest": binding, "operationId": str(uuid.uuid4()),
                   "expectedRevision": "0", "action": "rotate-shared", "userId": owner.shared_id, "name": ""}
        receipt = owner.apply(request)
        current = owner.private_profile(owner.shared_id, "1")
        self.assertNotEqual(initial, current)
        secret = json.loads(current)["outbounds"][0]["settings"]["servers"][0]["password"]
        self.assertNotIn(secret, json.dumps(receipt))
        self.assertNotIn(secret, json.dumps(owner.summary()))
        self.assertIn(secret, owner.desired()["serverConfig"])
        self.assertEqual(owner.apply(request), receipt)
        self.assertEqual(owner.private_profile(owner.shared_id, "1"), current)
        for action in ("issue", "revoke"):
            with self.assertRaises(ValueError):
                owner.apply({**request, "operationId": str(uuid.uuid4()),
                             "expectedRevision": "1", "action": action})
        self.assertEqual(material, before)


if __name__ == "__main__":
    unittest.main()
