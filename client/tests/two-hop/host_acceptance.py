#!/usr/bin/env python3
"""Actual nested-Docker namespace lifecycle; NOT a VPN/deployment acceptance.

The fixture image only sleeps. Health receipts are synthetic. No host Docker
socket, network or credentials are mounted into this disposable container.
"""
import base64
import json
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

sys.path.insert(0, "/src/client/server_scripts/two_hop")
from gateway_runtime import save_private
from status_rpc import SOCKET_NAME, StatusServer, decode_key
from host_runtime import Docker, EntryRuntime, PAIR_LABEL, ROLE_LABEL
from host_job import HostJob


def call(*arguments, data=None):
    result = subprocess.run(arguments, input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=90, check=False)
    if result.returncode:
        raise RuntimeError("host_fixture_command_failed: " + arguments[0])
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
                raise RuntimeError("disposable_nested_docker_unavailable")
            time.sleep(0.1)
        call("docker", "load", "--input", "/fixture-image.tar")
        with tempfile.TemporaryDirectory(prefix="amnezia-host-fixture-") as temporary:
            root = Path(temporary)
            context = root / "image"
            context.mkdir()
            (context / "gateway_runtime.py").write_text("import time\ntime.sleep(3600)\n")
            (context / "Dockerfile").write_text(
                "FROM amnezia-two-hop-runtime-tests\n"
                "COPY gateway_runtime.py /opt/amnezia/two_hop/gateway_runtime.py\n"
                'ENTRYPOINT ["sh","-c","exec sleep 3600"]\n')
            # Legacy local builder needs no registry or separate builder daemon;
            # its entire process tree stays inside the outer 2 CPU / 4 GiB cap.
            environment = {**os.environ, "DOCKER_BUILDKIT": "0"}
            result = subprocess.run(["docker", "build", "--network=none", "-t", "host-lifecycle-fixture",
                                     str(context)], env=environment, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=90)
            assert result.returncode == 0, "offline lifecycle fixture image failed"
            image = json.loads(call("docker", "image", "inspect", "host-lifecycle-fixture"))[0]["Id"]
            pair = str(uuid.uuid4())
            state = root / "state"
            state.mkdir(mode=0o700)
            runtime = EntryRuntime(pair, state, image, image, "amnezia-wireguard", 51820)
            docker = Docker()
            call("docker", "volume", "create", "--label", PAIR_LABEL + "=" + pair,
                 "--label", ROLE_LABEL + "=entry-data", runtime.volume)

            health_key = base64.b64encode(bytes(range(32))).decode()
            save_private(state / "gateway.json", {"health": {"key": health_key}})
            # The in-container runtime publishes status to memory and serves
            # it from an authenticated socket; a stopped owner leaves no
            # readable record, so readiness fail-closes instead of going stale.
            status_server = StatusServer(state / SOCKET_NAME, decode_key(health_key))
            server_online = False

            def ready():
                nonlocal server_online
                if not server_online:
                    status_server.start()
                    server_online = True
                status_server.publish({
                    "version": 1, "pairId": pair, "instanceId": str(uuid.uuid4()),
                    "observedMonotonicMs": int(time.monotonic() * 1000),
                    "hopHealthy": True, "admitted": False,
                })

            def dead():
                nonlocal server_online
                status_server.stop()
                server_online = False

            # Gateway creation never starts a listener or activates admission.
            request = {"version": 1, "pairId": pair, "operationId": str(uuid.uuid4()),
                       "workerBundle": "0" * 64,
                       "gatewayDigest": hashlib.sha256(
                           (state / "gateway.json").read_bytes()).hexdigest(),
                       "topologyDigest": "0" * 64,
                       "revision": "3", "step": "prepare-entry", "runtime": {
                           "gatewayImage": image, "entryImage": image,
                           "entryProtocol": "amnezia-wireguard", "entryPort": 51820,
                           "entryTransport": "udp",
                       }}
            assert HostJob(state).run_once(request)["complete"] is False
            assert docker.inspect(runtime.entry_name) is None
            ready()
            assert HostJob(state).run_once(request)["complete"] is False
            receipt = HostJob(state).run_once(request)
            assert receipt["complete"] is True
            # A new worker recovers a lost completion reply from disk.
            assert HostJob(state).run_once(request) == receipt
            gateway = docker.inspect(runtime.gateway_name)
            listener = docker.inspect(runtime.entry_name)
            assert docker.namespace(gateway) == docker.namespace(listener)
            call("docker", "exec", runtime.entry_name, "sh", "-c",
                 "echo synthetic-persistent-state > /opt/amnezia/wireguard/fixture")
            old_gateway_id = gateway["Id"]
            # A graceful runtime shutdown closes its status socket; readiness
            # must fail closed while the owner is gone.
            dead()
            call("docker", "stop", "--time", "1", runtime.gateway_name)
            # The listener still owns the old netns: restarting only the owner
            # with its unchanged container ID cannot repair this dependency.
            assert docker.inspect(runtime.entry_name)["State"]["Running"]
            assert runtime.reconcile_closed() is False
            assert docker.inspect(runtime.entry_name) is None
            assert not (state / SOCKET_NAME).exists()
            gateway = docker.inspect(runtime.gateway_name)
            assert gateway["Id"] == old_gateway_id
            ready()
            assert runtime.reconcile_closed() is False
            assert runtime.reconcile_closed() is True
            listener = docker.inspect(runtime.entry_name)
            assert docker.namespace(gateway) == docker.namespace(listener)
            assert call("docker", "exec", runtime.entry_name, "cat",
                        "/opt/amnezia/wireguard/fixture").strip() == b"synthetic-persistent-state"
            # Remove/recreate the owner as well; the stale listener must again
            # be stopped before the new namespace can be used.
            call("docker", "rm", "-f", runtime.gateway_name)
            assert runtime.reconcile_closed() is False
            assert docker.inspect(runtime.entry_name) is None
            ready()
            assert runtime.reconcile_closed() is False
            assert runtime.reconcile_closed() is True
            gateway, listener = docker.inspect(runtime.gateway_name), docker.inspect(runtime.entry_name)
            assert gateway["Id"] != old_gateway_id
            assert docker.namespace(gateway) == docker.namespace(listener)
            assert not json.loads((state / "control.json").read_text())["admit"]
            print("PASS: actual nested Docker owner restart/recreation, listener netns binding,"
                  " persistent pair volume and closed-only staging")
    finally:
        daemon.terminate()
        try:
            daemon.wait(timeout=15)
        except subprocess.TimeoutExpired:
            daemon.kill()
            daemon.wait(timeout=5)


if __name__ == "__main__":
    main()
