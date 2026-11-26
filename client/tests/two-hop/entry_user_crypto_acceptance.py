#!/usr/bin/env python3
"""Actual pinned-image key/CRL tools without requiring host WG/AWG binaries."""
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import uuid
import subprocess

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server_scripts/two_hop"))
from entry_users import EntryUsers
from exit_protocol_data import canonical, create_wireguard, private_record
from host_runtime import Docker, MaterialEntryRuntime, PAIR_LABEL, ROLE_LABEL
from openvpn_material import initialize


def main():
    assert os.geteuid() == 0
    image = sys.argv[1]
    # Must have root-owned ancestors for production's private-directory checks.
    # The caller bind-mounts this root-owned host parent at the identical path,
    # so nested Docker mounts see the exact scratch files, not substitutes.
    with tempfile.TemporaryDirectory(prefix="amnezia-crypto-fixture-", dir="/var/tmp") as temporary:
        root = Path(temporary)
        for protocol, transport in (("amnezia-wireguard", "udp"), ("amnezia-awg2", "udp"),
                                    ("amnezia-openvpn", "udp"), ("amnezia-openvpn", "tcp")):
            directory = root / (protocol + "-" + transport)
            directory.mkdir(mode=0o700)
            runtime = MaterialEntryRuntime.__new__(MaterialEntryRuntime)
            runtime.pair_id = str(uuid.uuid4())
            runtime.entry_image = image
            runtime.users_directory = directory
            spec = {"protocol": protocol, "endpoint": "192.0.2.100", "port": 51820,
                    "network": "10.201.0.0/24", "mtu": 1280}
            if protocol == "amnezia-openvpn":
                spec["transport"] = transport
                base = directory / "base"
                base.mkdir(mode=0o700)
                initialize(base, spec, "a" * 64)
                material = private_record(base / "material.json")["material"]
            else:
                spec["awg"] = {}
                if protocol == "amnezia-awg2":
                    spec["headerProtection"] = True
                material = create_wireguard(spec, runtime.run_user_crypto)
            binding = hashlib.sha256(canonical({"spec": spec, "material": material})).hexdigest()
            owner = EntryUsers(directory, spec, material, binding, runtime.run_user_crypto)
            action = {"version": 1, "baseDigest": binding, "operationId": str(uuid.uuid4()),
                      "expectedRevision": "0", "action": "issue", "userId": str(uuid.uuid4()),
                      "name": "private crypto fixture"}
            assert owner.apply(action)["revision"] == "1"
            assert owner.private_profile(action["userId"], "1") != material["nativeProfile"]
            assert owner.apply({**action, "operationId": str(uuid.uuid4()), "expectedRevision": "1",
                                "action": "revoke"})["revision"] == "2"
            assert all(row["revoked"] for row in owner.summary()["users"])
            if protocol == "amnezia-openvpn":
                assert "<crl-verify>" in owner.desired()["serverConfig"]
            print("PASS: pinned-image private issue/revoke crypto " + protocol + "/" + transport, flush=True)
        # An interrupted SSH issuer can leave a still-running bounded crypto
        # child. Actual removal must find only this pair/role/image sandbox.
        runtime.docker = Docker()
        name = "amnezia-crypto-fixture-" + uuid.uuid4().hex
        subprocess.run(["docker", "run", "--detach", "--name", name, "--network", "none",
                        "--read-only", "--cap-drop", "ALL", "--cpus", "1", "--memory", "128m",
                        "--memory-swap", "128m", "--label", PAIR_LABEL + "=" + runtime.pair_id,
                        "--label", ROLE_LABEL + "=entry-user-crypto", "--entrypoint", "sleep", image, "30"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
        try:
            runtime.remove_user_crypto()
            assert runtime.docker.inspect(name) is None
            print("PASS: interrupted pinned-image crypto child removed by exact ownership", flush=True)
        finally:
            subprocess.run(["docker", "rm", "--force", name], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=20)


if __name__ == "__main__":
    main()
