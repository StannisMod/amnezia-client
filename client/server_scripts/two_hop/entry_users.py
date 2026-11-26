"""Durable desired entry membership; callers own admission and private delivery.

Only public management IDs enter requests/receipts. Issued profiles and protocol
credentials remain in the root-only store. No protocol effects occur here.
"""
import copy
import fcntl
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import stat
import json
import uuid

from entry_user_material import issue, render_server, user_id
from exit_protocol_data import canonical, command, private_record, publish_record
from gateway_runtime import require
from import_staged import check_directory


class EntryUsers:
    def __init__(self, directory, spec, material, base_digest, run=command):
        self.directory = Path(directory)
        check_directory(self.directory, os.geteuid())
        require(isinstance(base_digest, str) and re.fullmatch(r"[0-9a-f]{64}", base_digest),
                "invalid_entry_users_binding")
        require(hashlib.sha256(canonical({"spec": spec, "material": material})).hexdigest() == base_digest,
                "entry_users_base_material_changed")
        require(spec["protocol"] in ("amnezia-wireguard", "amnezia-awg2",
                                     "amnezia-xray", "amnezia-openvpn", "amnezia-ssxray"),
                "entry_protocol_has_no_individual_users")
        self.spec, self.material = copy.deepcopy(spec), copy.deepcopy(material)
        self.binding, self.run = base_digest, run
        self.shared_id = str(uuid.UUID(bytes=bytes.fromhex(self.binding[:32]), version=4)) \
            if self.spec["protocol"] == "amnezia-ssxray" else None

    def _publish(self, state):
        require(len(canonical(state)) <= 131072, "entry_user_private_store_full")
        publish_record(self.directory / "users.json", state)

    def _load(self):
        try:
            state = private_record(self.directory / "users.json")
        except FileNotFoundError:
            users = {}
            if self.shared_id is not None:
                password = json.loads(self.material["nativeProfile"])["outbounds"][0]["settings"]["servers"][0]["password"]
                users[self.shared_id] = {"name": "Shared Shadowsocks identity", "revoked": False,
                    "nativeProfile": self.material["nativeProfile"], "membership": {"password": password}}
            return {"version": 1, "baseDigest": self.binding, "revision": "0",
                    "users": users, "receipts": {}, "pending": None,
                    "serverConfig": self.material["serverConfig"],
                    "configDigest": hashlib.sha256(self.material["serverConfig"].encode()).hexdigest(),
                    "configHistory": {"0": hashlib.sha256(self.material["serverConfig"].encode()).hexdigest()}}
        require(set(state) == {"version", "baseDigest", "revision", "users", "receipts", "pending",
                              "serverConfig", "configDigest", "configHistory"}
                and type(state["version"]) is int and state["version"] == 1
                and state["baseDigest"] == self.binding
                and isinstance(state["revision"], str) and re.fullmatch(r"0|[1-9][0-9]{0,17}", state["revision"])
                and isinstance(state["users"], dict) and len(state["users"]) <= 1024
                and isinstance(state["receipts"], dict) and len(state["receipts"]) <= 4096
                and isinstance(state["serverConfig"], str)
                and hashlib.sha256(state["serverConfig"].encode()).hexdigest() == state["configDigest"]
                and isinstance(state["configHistory"], dict) and len(state["configHistory"]) <= 4097
                and state["configHistory"].get(state["revision"]) == state["configDigest"]
                and all(isinstance(revision, str) and re.fullmatch(r"0|[1-9][0-9]{0,17}", revision)
                        and int(revision) <= int(state["revision"]) and isinstance(digest, str)
                        and re.fullmatch(r"[0-9a-f]{64}", digest)
                        for revision, digest in state["configHistory"].items()),
                "invalid_entry_users_state")
        for identifier, record in state["users"].items():
            user_id(identifier)
            require(isinstance(record, dict) and isinstance(record.get("revoked"), bool)
                    and isinstance(record.get("name"), str), "invalid_entry_user_record")
            fields = {"name", "revoked", "membership"}
            if not record["revoked"]:
                fields.add("nativeProfile")
            require(set(record) == fields
                    and (record["revoked"] or isinstance(record["nativeProfile"], str)),
                    "invalid_entry_user_private_record")
        return state

    def _lock(self):
        fd = os.open(self.directory / "users.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW
                     | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and info.st_nlink == 1 and info.st_mode & 0o7777 == 0o600,
                    "unsafe_entry_users_lock")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BaseException:
            os.close(fd)
            raise

    def _validate_request(self, request):
        require(isinstance(request, dict) and set(request) == {
            "version", "baseDigest", "operationId", "expectedRevision", "action", "userId", "name"
        } and type(request["version"]) is int and request["version"] == 1
                and request["baseDigest"] == self.binding
                and request["action"] in ("issue", "revoke", "rotate-shared")
                and isinstance(request["expectedRevision"], str)
                and re.fullmatch(r"0|[1-9][0-9]{0,17}", request["expectedRevision"])
                and isinstance(request["name"], str) and len(request["name"]) <= 128
                and all(ord(character) >= 32 and ord(character) != 127 for character in request["name"]),
                "invalid_entry_users_request")
        user_id(request["operationId"])
        user_id(request["userId"])
        if self.shared_id is not None:
            require(request["action"] == "rotate-shared" and request["userId"] == self.shared_id,
                    "shadowsocks_requires_explicit_shared_rotation")
        else:
            require(request["action"] != "rotate-shared", "shared_rotation_on_individual_protocol")
        return hashlib.sha256(canonical(request)).hexdigest()

    def _allocate(self, state):
        network = ipaddress.ip_network(self.spec["network"])
        used = {record["membership"]["address"] for record in state["users"].values()}
        for offset in range(3, network.num_addresses - 1):
            candidate = str(network[offset])
            if candidate not in used:
                return candidate
        raise ValueError("entry_user_address_pool_full")

    def apply(self, request):
        """Persist pending intent, private membership, then an idempotent receipt."""
        digest = self._validate_request(request)
        fd = self._lock()
        try:
            state = self._load()
            receipt = state["receipts"].get(request["operationId"])
            if receipt is not None:
                require(receipt["requestDigest"] == digest, "entry_user_operation_changed")
                return copy.deepcopy(receipt)
            require(len(state["receipts"]) < 4096, "entry_user_receipts_full")
            require(request["expectedRevision"] == state["revision"], "entry_user_revision_changed")
            pending = {"request": request, "requestDigest": digest}
            require(state["pending"] is None or state["pending"] == pending, "entry_user_operation_pending")
            identifier = request["userId"]
            previous = state["users"].get(identifier)
            if request["action"] == "issue":
                require(previous is None and len(state["users"]) < 1024, "entry_user_id_already_used")
                # Reserve space before credential generation; existing revocations
                # remain possible even when issuing another profile is refused.
                require(len(canonical(state)) + 65536 <= 131072, "entry_user_private_store_full")
                address = self._allocate(state) if self.spec["protocol"] in (
                    "amnezia-wireguard", "amnezia-awg2") else None
            else:
                require(previous is not None and not previous["revoked"], "entry_user_not_active")
                if request["action"] == "rotate-shared":
                    require(len(canonical(state)) + 8192 <= 131072, "entry_user_private_store_full")
            state["pending"] = copy.deepcopy(pending)
            self._publish(state)
            if request["action"] == "issue":
                issued = issue(self.spec, self.material, identifier, self.directory, address, self.run)
                require(len(issued["nativeProfile"].encode()) <= 32768, "entry_user_profile_too_large")
                state["users"][identifier] = {"name": request["name"], "revoked": False, **issued}
            elif request["action"] == "rotate-shared":
                from exit_protocol_data import create_shadowsocks
                generated = create_shadowsocks(self.spec)
                password = json.loads(generated["nativeProfile"])["outbounds"][0]["settings"]["servers"][0]["password"]
                state["users"][identifier] = {"name": previous["name"], "revoked": False,
                    "nativeProfile": generated["nativeProfile"], "membership": {"password": password}}
            else:
                member = previous["membership"]
                if self.spec["protocol"] in ("amnezia-wireguard", "amnezia-awg2"):
                    member = {name: member[name] for name in ("publicKey", "address")}
                elif self.spec["protocol"] == "amnezia-xray":
                    member = {}  # Erase the bearer credential, including tombstones.
                state["users"][identifier] = {"name": previous["name"], "revoked": True, "membership": member}
            state["revision"] = str(int(state["revision"]) + 1)
            receipt = {"version": 1, "baseDigest": self.binding, "revision": state["revision"],
                       "operationId": request["operationId"], "requestDigest": digest,
                       "userId": identifier, "action": request["action"]}
            state["receipts"][request["operationId"]] = receipt
            state["pending"] = None
            active = [record["membership"] for record in state["users"].values() if not record["revoked"]]
            revoked = [record["membership"] for record in state["users"].values() if record["revoked"]]
            config = render_server(self.spec, self.material, active, revoked, self.directory, self.run)
            state["serverConfig"] = config
            state["configDigest"] = hashlib.sha256(config.encode()).hexdigest()
            state["configHistory"][state["revision"]] = state["configDigest"]
            self._publish(state)
            return copy.deepcopy(receipt)
        finally:
            os.close(fd)

    def desired(self):
        state = self._load()
        return {"revision": state["revision"], "baseDigest": self.binding,
                "configDigest": state["configDigest"], "serverConfig": state["serverConfig"]}

    def private_profile(self, identifier, revision):
        """Private data accessor, not authorization to export it to a device."""
        user_id(identifier)
        state = self._load()
        record = state["users"].get(identifier)
        require(state["revision"] == revision and record is not None and not record["revoked"],
                "entry_user_export_state_changed")
        return record["nativeProfile"]

    def recognizes_config(self, config):
        """Recognize owned stale staging bytes without ever applying them."""
        return hashlib.sha256(config.encode()).hexdigest() in self._load()["configHistory"].values()

    def summary(self):
        state = self._load()
        return {"version": 1, "baseDigest": self.binding, "revision": state["revision"],
                "usersConfigDigest": state["configDigest"],
                "users": [{"id": identifier, "name": record["name"], "revoked": record["revoked"]}
                          for identifier, record in state["users"].items()]}

    def has_operation(self, identifier):
        user_id(identifier)
        return identifier in self._load()["receipts"]
