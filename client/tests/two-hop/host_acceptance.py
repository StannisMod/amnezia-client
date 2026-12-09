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
from entry_material_job import EntryMaterialJob
from exit_protocol_data import private_record
from host_runtime import Docker, EntryRuntime, MaterialEntryRuntime, PAIR_LABEL, ROLE_LABEL
from host_job import HostJob


def call(*arguments, data=None):
    result = subprocess.run(arguments, input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=90, check=False)
    if result.returncode:
        raise RuntimeError("host_fixture_command_failed: " + arguments[0])
    return result.stdout


def main():
    assert os.environ.get("AMNEZIA_DISPOSABLE_NETWORK_TEST") == "1"
    # cgroup v2 nesting, same as the dind entrypoint: without enabling the
    # controllers, the nested daemon cannot create resource-limited
    # containers (the material job runs --cpus/--memory constrained runs).
    # Controllers are enabled one per write: a single multi-controller write
    # fails with EINVAL on this kernel, and processes are moved one pid per
    # write (an empty list write is itself EINVAL).
    controllers = Path("/sys/fs/cgroup/cgroup.controllers")
    if controllers.is_file():
        init = Path("/sys/fs/cgroup/init")
        init.mkdir(parents=True, exist_ok=True)
        for _ in range(50):
            try:
                procs = Path("/sys/fs/cgroup/cgroup.procs").read_text().split()
                for pid in procs:
                    (init / "cgroup.procs").write_text(pid + "\n")
                enabled = []
                for name in controllers.read_text().split():
                    Path("/sys/fs/cgroup/cgroup.subtree_control").write_text("+" + name)
                    enabled.append(name)
                if enabled:
                    break
            except OSError:
                continue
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
            # The material job generates the native profile INSIDE the image
            # at /opt/amnezia/two_hop and the listener container runs the real
            # entry_runtime.py, exactly like the production runtime image. The
            # base must be the production runtime image (no VOLUME directive):
            # the dind test base declares VOLUME /var/lib/docker, and every
            # container would grow an anonymous third mount that owned()
            # correctly rejects. The gateway owner is replaced with a sleeping
            # stub at the canonical path (this lane is a lifecycle test; the
            # gateway's status is served by the host-side fixture below), while
            # roster modules that import gateway_runtime utilities are served
            # by the untouched real implementation under an alternate name.
            roster = json.loads(Path("/src/client/server_scripts/two_hop/modules.json").read_text())
            modules = context / "two_hop"
            modules.mkdir()
            for name in roster["context"]:
                (modules / name).write_bytes(
                    Path("/src/client/server_scripts/two_hop", name).read_bytes())
            (modules / "gateway_runtime_impl.py").write_bytes(
                Path("/src/client/server_scripts/two_hop/gateway_runtime.py").read_bytes())
            (modules / "gateway_runtime.py").write_text(
                '"""Sleeping owner stub for the nested lifecycle fixture."""\n'
                "if __name__ == \"__main__\":\n"
                "    import time\n"
                "    time.sleep(3600)\n"
                "else:\n"
                "    from gateway_runtime_impl import *  # noqa: F401,F403\n"
                "    from gateway_runtime_impl import (ENTRY_INTERFACES, Spec, object_pairs,\n"
                "        private_bytes, private_json, private_v4, proxy_target_rules,\n"
                "        require, save_private, spawn_bound)  # noqa: F401\n")
            (context / "Dockerfile").write_text(
                "FROM amnezia-two-hop-server-runtime\n"
                "COPY two_hop/ /opt/amnezia/two_hop/\n"
                "LABEL org.amnezia.two-hop.source=1111111111111111111111111111111111111111111111111111111111111111\n"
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

            # Stage genuine bound entry material first: MaterialEntryRuntime
            # refuses to construct without a completed entry-material job, so
            # the HostJob flow below runs against the real journal contract.
            operation_id = str(uuid.uuid4())
            image_request = {"version": 1, "pairId": pair, "operationId": operation_id,
                             "revision": "3", "sourceDigest": "1" * 64,
                             "workerBundle": "0" * 64, "role": "entry",
                             "topologyDigest": "0" * 64}
            save_private(state / "image-job.json",
                         {"request": image_request, "complete": True, "failed": False,
                          "imageId": image})
            material_request = {**image_request, "imageId": image, "protocolSpec": {
                "protocol": "amnezia-wireguard", "endpoint": "192.0.2.2", "port": 51820,
                "network": "10.201.0.0/24", "mtu": 1380, "awg": {}}}
            material = EntryMaterialJob(state, Docker()).run_once(material_request)
            assert material["complete"] is True, "fixture entry material job incomplete"
            native = private_record(state / "entry-material" / "material.json")["material"]["nativeProfile"]
            health_key = base64.b64encode(bytes(range(32))).decode()
            save_private(state / "gateway.json", {
                "version": 1, "pairId": pair, "entryProtocol": "amnezia-wireguard",
                "exitProtocol": "amnezia-wireguard", "wan": "eth0", "nativeProfile": native,
                "endpoint": "192.0.2.2", "mtu": 1380, "bridgeAddress": "172.31.255.1/30",
                "health": {"address": "172.30.255.1", "port": 62000, "key": health_key}})
            # The in-container runtime publishes status to memory and serves
            # it from an authenticated socket; a stopped owner leaves no
            # readable record, so readiness fail-closes instead of going stale.
            # Two readers with different sockets must both be served: HostJob
            # drives MaterialEntryRuntime (socket in gateway-runtime-state,
            # record bound to the gateway container's instance label) while
            # the direct reconcile_closed calls below drive the host-adapter
            # EntryRuntime (socket in the pair root, field-wise checks only).
            gateway_state = state / "gateway-runtime-state"
            gateway_state.mkdir(mode=0o700)
            status_servers = [StatusServer(gateway_state / SOCKET_NAME, decode_key(health_key)),
                              StatusServer(state / SOCKET_NAME, decode_key(health_key))]
            server_online = False

            def ready():
                nonlocal server_online
                if not server_online:
                    for server in status_servers:
                        server.start()
                    server_online = True
                # The instance label exists only on MaterialEntryRuntime
                # gateways; the host-adapter reader just needs a non-empty id.
                gateway = docker.inspect(runtime.gateway_name)
                record = {
                    "version": 1, "pairId": pair,
                    "instanceId": gateway["Config"]["Labels"].get(
                        MaterialEntryRuntime.GATEWAY_INSTANCE_LABEL, str(uuid.uuid4())),
                    "observedMonotonicMs": int(time.monotonic() * 1000),
                    "adapterGeneration": 0, "hopHealthy": True, "admitted": False,
                }
                for server in status_servers:
                    server.publish(record)

            def dead():
                nonlocal server_online
                for server in status_servers:
                    server.stop()
                server_online = False

            # Gateway creation never starts a listener or activates admission.
            request = {"version": 1, "pairId": pair, "operationId": operation_id,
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
            assert not any((path / SOCKET_NAME).exists() for path in (gateway_state, state))
            gateway = docker.inspect(runtime.gateway_name)
            assert gateway["Id"] == old_gateway_id
            ready()
            assert runtime.reconcile_closed() is False
            assert runtime.reconcile_closed() is True
            listener = docker.inspect(runtime.entry_name)
            assert docker.namespace(gateway) == docker.namespace(listener)
            # The host-adapter listener mounts the pair data volume; state
            # written there must survive every later listener recreation.
            call("docker", "exec", runtime.entry_name, "sh", "-c",
                 "echo synthetic-persistent-state > /opt/amnezia/wireguard/fixture")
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
