#!/usr/bin/env python3
"""Pair DNS state unit acceptance: records, service reconciliation, host toggle.

No Docker, network or root required. dnsmasq is replaced by a PATH stub so the
 DnsService process management is exercised end to end.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import uuid

sys.path.insert(0, "/src/client/server_scripts/two_hop")
from exit_protocol_data import canonical
from gateway_runtime import save_private
from dns_runtime import DnsService, validate_record
from host_service import set_dns

PAIR = str(uuid.uuid4())
EXIT_HEALTH = "10.202.0.1"
RESOLVERS = ["1.1.1.1", "8.8.8.8"]


def record(enabled, pair=PAIR):
    return {"version": 1, "pairId": pair, "enabled": enabled,
            "digest": hashlib.sha256(canonical({"version": 1, "pairId": pair,
                                                "enabled": enabled})).hexdigest()}


def expect_error(fn, label):
    try:
        fn()
    except (ValueError, RuntimeError):
        return
    raise AssertionError(label + " did not fail closed")


def expect_value_error(fn, label):
    try:
        fn()
    except (ValueError, TypeError):
        return
    raise AssertionError(label + " did not raise ValueError")


def main():
    scratch = Path(tempfile.mkdtemp(prefix="two-hop-dns-"))
    stub_dir = scratch / "bin"
    stub_dir.mkdir()
    log = scratch / "stub.log"
    stub = stub_dir / "dnsmasq"
    stub.write_text("#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + str(log) + "\nwhile :; do sleep 3600; done\n")
    stub.chmod(0o755)
    os.environ["PATH"] = str(stub_dir) + os.pathsep + os.environ["PATH"]

    # --- validate_record ---------------------------------------------------
    assert validate_record(record(True), PAIR) is True
    assert validate_record(record(False), PAIR) is False
    broken = record(True)
    broken["digest"] = "0" * 64
    expect_error(lambda: validate_record(broken, PAIR), "digest mismatch")
    wrong_pair = record(True, pair=str(uuid.uuid4()))
    expect_error(lambda: validate_record(wrong_pair, PAIR), "pair mismatch")
    expect_error(lambda: validate_record({"version": 1, "pairId": PAIR, "enabled": True}, PAIR), "fields")

    # --- DnsService ---------------------------------------------------------
    state = scratch / "state"
    state.mkdir(mode=0o700)
    service = DnsService(PAIR, state, RESOLVERS, listen=EXIT_HEALTH)
    service.sync()
    assert not service.running and service.applied is False
    save_private(state / "dns.json", record(True))
    service.sync()
    assert service.running and service.last_error is None
    deadline = time.monotonic() + 5
    while not log.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert log.exists() and "-k" in log.read_text()
    config = (state / "dnsmasq.conf").read_text()
    assert "cache-size=10000" in config
    assert "listen-address=" + EXIT_HEALTH in config
    for resolver in RESOLVERS:
        assert "server=" + resolver in config
    save_private(state / "dns.json", record(False))
    service.sync()
    assert not service.running
    assert not (state / "dnsmasq.conf").exists()
    # Invalid record reads as disabled, never crashes the owner loop.
    save_private(state / "dns.json", {"version": 1, "pairId": PAIR, "enabled": True})
    service.sync()
    assert not service.running and service.last_error is None
    # Missing binary is observable but non-fatal.
    os.environ["PATH"] = "/nonexistent"
    save_private(state / "dns.json", record(True))
    service.sync()
    assert not service.running and service.last_error == "dns_process_start_failed"
    service.stop()

    # Constructor validation.
    expect_value_error(lambda: DnsService(PAIR, state, ["127.0.0.1"]), "loopback upstream")
    expect_value_error(lambda: DnsService(PAIR, state, ["not-an-ip"]), "bad upstream")
    expect_value_error(lambda: DnsService(PAIR, state, RESOLVERS, listen="8.8.8.8"), "public listen")

    # --- set_dns (host toggle) ----------------------------------------------
    for role in ("exit", "entry"):
        root = scratch / role
        runtime = root / ("exit-runtime-state" if role == "exit" else "gateway-runtime-state")
        runtime.mkdir(mode=0o700, parents=True)
        save_private(root / (role + "-service.json"),
                     {"version": 1, "pairId": PAIR, "operationId": str(uuid.uuid4())})
        request = {"version": 1, "pairId": PAIR, "operationId": str(uuid.uuid4()),
                   "revision": "1", "action": "dns-enable"}
        receipt = set_dns(root, role, request)
        assert receipt["enabled"] is True and receipt["pairId"] == PAIR
        assert receipt["requestDigest"] == hashlib.sha256(canonical(request)).hexdigest()
        assert validate_record(json.loads((runtime / "dns.json").read_text()), PAIR) is True
        request["action"] = "dns-disable"
        receipt = set_dns(root, role, request)
        assert receipt["enabled"] is False
        assert validate_record(json.loads((runtime / "dns.json").read_text()), PAIR) is False
        # Fail-closed argument validation.
        bad = dict(request, action="dns-wipe")
        expect_error(lambda: set_dns(root, role, bad), "bad action")
        bad = dict(request, pairId=str(uuid.uuid4()))
        expect_error(lambda: set_dns(root, role, bad), "pair mismatch")
        bad = dict(request, revision="0")
        expect_error(lambda: set_dns(root, role, bad), "bad revision")

    print("dns_service_acceptance: OK", flush=True)


if __name__ == "__main__":
    main()
