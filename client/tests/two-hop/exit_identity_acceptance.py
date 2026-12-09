#!/usr/bin/env python3
"""Real exit-only key initialization with a synthetic completed-image journal."""
import base64
import hashlib
import json
import os
import pwd
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

SCRIPTS = Path("/src/client/server_scripts/two_hop")
sys.path.insert(0, str(SCRIPTS))
from bootstrap_workers import install
from modules_roster import MODULES
from gateway_runtime import private_json, save_private
import status_rpc


def call(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90)
    if result.returncode:
        # Surface only fixed failure categories from the failing command's
        # stderr; arbitrary text, tool output and secrets stay discarded.
        import re
        if b"Traceback" in result.stderr:
            # Local synthetic fixture: a payload-free traceback (file/line
            # only) keeps failures diagnosable without exposing material.
            print(result.stderr.decode(errors="replace"), flush=True)
        tokens = re.findall(rb"two_hop_[a-z0-9_]+(?::[a-z0-9_]+)?", result.stderr)
        category = ":" + tokens[-1].decode() if tokens else ":" + args[0]
        raise RuntimeError("exit_identity_fixture_command_failed" + category)
    return result.stdout


def main():
    assert os.environ.get("AMNEZIA_DISPOSABLE_NETWORK_TEST") == "1"
    systemd_case = os.environ.get("AMNEZIA_TWO_HOP_SYSTEMD_TEST") == "1"
    daemon = None if systemd_case else subprocess.Popen(["dockerd", "--storage-driver=vfs", "--iptables=false",
                               "--ip6tables=false", "--ip-masq=false"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 30
        while subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL).returncode:
            if (daemon is not None and daemon.poll() is not None) or time.monotonic() > deadline:
                raise RuntimeError("disposable_exit_identity_docker_unavailable")
            if systemd_case:
                subprocess.run(["systemctl", "start", "docker.service"], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=15, check=False)
            time.sleep(0.1)
        call("docker", "load", "--input", "/fixture-images.tar")
        image = json.loads(call("docker", "image", "inspect", "amnezia-two-hop-server-runtime"))[0]
        digest = hashlib.sha256(Path("/fixture-context.tar.gz").read_bytes()).hexdigest()
        assert image["Config"]["Labels"]["org.amnezia.two-hop.source"] == digest
        with tempfile.TemporaryDirectory(prefix="amnezia-exit-identity-") as temporary:
            staging = Path(temporary) / "workers"
            staging.mkdir(mode=0o700)
            manifest = {}
            for name in MODULES:
                source = staging / name
                source.write_bytes((SCRIPTS / name).read_bytes())
                source.chmod(0o600)
                manifest[name] = hashlib.sha256(source.read_bytes()).hexdigest()
            # Independent entry image receipt: first-leg keys are entry-owned,
            # not derived from exit identity and never exported by this job.
            entry_pair = str(uuid.uuid4())
            Path("/opt/amnezia").mkdir(mode=0o755, parents=True, exist_ok=True)
            entry_installed = install(staging, 0, entry_pair,
                json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode())
            entry_state = Path(entry_installed["stateDirectory"])
            entry_image_request = {
                "version": 1, "pairId": entry_pair, "operationId": str(uuid.uuid4()),
                "revision": "3", "role": "entry", "topologyDigest": "1" * 64,
                "sourceDigest": digest, "workerBundle": entry_installed["bundleDigest"],
            }
            save_private(entry_state / "image-job.json", {
                "request": entry_image_request, "complete": True, "failed": False, "imageId": image["Id"],
            })
            entry_material_request = {**entry_image_request, "imageId": image["Id"], "protocolSpec": {
                "protocol": "amnezia-wireguard", "endpoint": "192.0.2.2", "port": 51821,
                "network": "10.201.0.0/24", "mtu": 1380, "awg": {},
            }}
            entry_command = ["python3", "-B", "-E", "-s",
                str(Path(entry_installed["workersDirectory"]) / "entry_material_job.py"),
                "--state-dir", str(entry_state), "--request-base64",
                base64.b64encode(json.dumps(entry_material_request).encode()).decode()]
            entry_raw = call(*entry_command)
            assert json.loads(entry_raw)["complete"] is True
            entry_material_path = entry_state / "entry-material/material.json"
            entry_bytes = entry_material_path.read_bytes()
            assert call(*entry_command) == entry_raw and entry_material_path.read_bytes() == entry_bytes
            assert b"PrivateKey" not in entry_raw and b"nativeProfile" not in entry_raw
            assert not (entry_state / "exit-identity").exists()
            pending_entry = private_json(entry_state / "entry-material-job.json")
            pending_entry.update(complete=False, materialDigest=None)
            save_private(entry_state / "entry-material-job.json", pending_entry)
            assert call(*entry_command) == entry_raw and entry_material_path.read_bytes() == entry_bytes
            entry_native = private_json(entry_material_path)["material"]["nativeProfile"]
            save_private(entry_state / "gateway.json", {
                "version": 1, "pairId": entry_pair, "entryProtocol": "amnezia-wireguard",
                "exitProtocol": "amnezia-wireguard", "wan": "eth0", "nativeProfile": entry_native,
                "endpoint": "192.0.2.2", "mtu": 1380, "bridgeAddress": "172.31.255.1/30",
                "health": {"address": "172.30.255.1", "port": 62000,
                           "key": base64.b64encode(bytes(range(32))).decode()},
            })
            entry_host_request = {key: entry_image_request[key] for key in (
                "version", "pairId", "operationId", "revision", "workerBundle", "topologyDigest")}
            entry_host_request.update(step="prepare-entry", gatewayDigest=hashlib.sha256(
                (entry_state / "gateway.json").read_bytes()).hexdigest(), runtime={
                    "gatewayImage": image["Id"], "entryImage": image["Id"],
                    "entryProtocol": "amnezia-wireguard", "entryPort": 51821, "entryTransport": "udp",
                })
            # Listener-owner acceptance only: no readiness/admission is inferred
            # from this isolated namespace holder, which publishes no public port.
            gateway_id = call("docker", "run", "--detach", "--entrypoint", "sleep", image["Id"], "infinity").decode().strip()
            entry_owner_code = """
import base64,json,sys
sys.path.insert(0,sys.argv[1])
from host_runtime import MaterialEntryRuntime
request=json.loads(base64.b64decode(sys.argv[3]))
owner=MaterialEntryRuntime(request,sys.argv[2])
action=sys.argv[5]
if action=='create':
    owner.create_entry({'Id':sys.argv[4]})
    owner.docker.call(['container','start',owner.entry_name])
elif action=='remove':
    owner.remove_entry()
container=owner.owned(owner.entry_name,'entry')
print(json.dumps({'running':container is not None and container['State']['Running'],
                  'observed':container is not None and owner.listener_running(container)}))
"""
            def entry_owner(action):
                return json.loads(call("python3", "-B", "-E", "-s", "-c", entry_owner_code,
                    entry_installed["workersDirectory"], str(entry_state),
                    base64.b64encode(json.dumps(entry_host_request).encode()).decode(), gateway_id, action))
            entry_name = "amnezia-two-hop-" + entry_pair + "-entry"
            entry_owner("create")
            deadline = time.monotonic() + 30
            while not entry_owner("poll")["observed"]:
                assert time.monotonic() < deadline, "installed entry listener timeout"
                time.sleep(0.2)
            first_entry = json.loads(call("docker", "inspect", entry_name))[0]
            call("docker", "kill", entry_name)
            assert entry_owner("remove") == {"running": False, "observed": False}
            entry_owner("create")
            deadline = time.monotonic() + 30
            while not entry_owner("poll")["observed"]:
                assert time.monotonic() < deadline, "installed entry listener recovery timeout"
                time.sleep(0.2)
            assert json.loads(call("docker", "inspect", entry_name))[0]["Id"] != first_entry["Id"]
            assert entry_material_path.read_bytes() == entry_bytes
            entry_owner("remove")
            call("docker", "rm", "--force", gateway_id)
            print("PASS: installed material-backed entry container, hardened mounts/security,"
                  " instance-bound status and SIGKILL/recreation with unchanged native keys", flush=True)
            if systemd_case:
                entry_service = str(Path(entry_installed["workersDirectory"]) / "host_service.py")
                entry_service_command = ["python3", "-B", "-E", "-s", entry_service, "--entry",
                    "--state-dir", str(entry_state), "--request-base64",
                    base64.b64encode(json.dumps(entry_host_request).encode()).decode()]
                started_entry_service = json.loads(call(*entry_service_command, "--install"))
                assert started_entry_service["desiredRunning"] and not started_entry_service["complete"]
                entry_unit = "amnezia-two-hop-" + entry_pair + "-entry.service"
                gateway_name = "amnezia-two-hop-" + entry_pair + "-gateway"
                gateway_key = base64.b64decode(json.loads(
                    (entry_state / "gateway.json").read_bytes())["health"]["key"])
                deadline = time.monotonic() + 40
                while True:
                    observed_entry = status_rpc.query(
                        entry_state / "gateway-runtime-state" / status_rpc.SOCKET_NAME, gateway_key)
                    if observed_entry is not None and observed_entry.get("hopHealthy") is False \
                            and observed_entry.get("admitted") is False:
                        break
                    assert time.monotonic() < deadline, "entry supervisor did not reach closed unhealthy state"
                    time.sleep(0.2)
                assert not private_json(entry_state / "gateway-runtime-state/control.json")["admit"]
                assert not call("docker", "ps", "-a", "--filter", "name=" + entry_name, "--format", "{{.ID}}").strip()
                gateway_before = json.loads(call("docker", "inspect", gateway_name))[0]
                call("docker", "kill", gateway_name)
                deadline = time.monotonic() + 30
                while True:
                    current_gateway = json.loads(call("docker", "inspect", gateway_name))[0]
                    if current_gateway["State"]["Running"] and current_gateway["State"]["StartedAt"] \
                            != gateway_before["State"]["StartedAt"]:
                        break
                    assert time.monotonic() < deadline, "entry service did not recover killed gateway"
                    time.sleep(0.2)
                entry_main_pid = call("systemctl", "show", "--property=MainPID", "--value", entry_unit).strip()
                call("systemctl", "kill", "--signal=SIGKILL", "--kill-whom=main", entry_unit)
                deadline = time.monotonic() + 30
                while True:
                    entry_new_pid = call("systemctl", "show", "--property=MainPID", "--value", entry_unit).strip()
                    if entry_new_pid not in (b"0", entry_main_pid):
                        break
                    assert time.monotonic() < deadline, "entry supervisor restart timeout"
                    time.sleep(0.2)
                assert not private_json(entry_state / "gateway-runtime-state/control.json")["admit"]
                entry_removal = {key: entry_host_request[key] for key in (
                    "version", "pairId", "operationId", "workerBundle", "topologyDigest")}
                entry_removal.update(step="remove-entry", revision="7", planDigest=hashlib.sha256(
                    json.dumps(entry_host_request, sort_keys=True, separators=(",", ":")).encode()).hexdigest())
                # Broken-pair cleanup must not require surviving private bytes
                # or silently recreate keys/config merely to stop containers.
                entry_material_path.unlink()
                (entry_state / "gateway.json").unlink()
                entry_stopped = json.loads(call("python3", "-B", "-E", "-s", entry_service, "--entry",
                    "--state-dir", str(entry_state), "--request-base64",
                    base64.b64encode(json.dumps(entry_removal).encode()).decode(), "--stop"))
                assert entry_stopped["complete"] is True
                assert not Path("/etc/systemd/system", entry_unit).exists()
                assert not private_json(entry_state / "entry-service-control.json")["running"]
                assert not entry_material_path.exists() and not (entry_state / "gateway.json").exists()
                call("python3", "-B", "-E", "-s", entry_service, "--entry",
                     "--state-dir", str(entry_state), "--serve")
                print("PASS: installed systemd entry service, closed unhealthy gateway, gateway/supervisor"
                      " SIGKILL recovery and durable stop after private material/config loss", flush=True)
            entry_material_path.unlink(missing_ok=True)
            denied_entry = subprocess.run(entry_command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
            assert denied_entry.returncode != 0 and not entry_material_path.exists()
            print("PASS: installed entry material, independent native keys, stable pending replay,"
                  " no profile export or exit identity and no completed-key regeneration", flush=True)
            pair = str(uuid.uuid4())
            Path("/opt/amnezia").mkdir(mode=0o755, parents=True, exist_ok=True)
            installed = install(staging, 0, pair,
                json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode())
            state = Path(installed["stateDirectory"])
            image_request = {"version": 1, "pairId": pair, "operationId": str(uuid.uuid4()),
                             "revision": "2", "role": "exit", "topologyDigest": "0" * 64,
                             "sourceDigest": digest, "workerBundle": installed["bundleDigest"]}
            # This fixture tests identity initialization, not the image builder.
            # The separately tested image-job is represented by its bound receipt.
            save_private(state / "image-job.json", {
                "request": image_request, "complete": True, "failed": False, "imageId": image["Id"],
            })
            request = {**image_request, "imageId": image["Id"]}
            encoded = base64.b64encode(json.dumps(request).encode()).decode()
            command = ["python3", "-E", "-s", str(Path(installed["workersDirectory"]) / "exit_identity_job.py"),
                       "--state-dir", str(state), "--request-base64", encoded]
            raw = call(*command)
            receipt = json.loads(raw)
            assert receipt["complete"] is True and receipt["role"] == "exit"
            identity_path = state / "exit-identity/identity.json"
            private_bytes = identity_path.read_bytes()
            identity = private_json(identity_path)
            assert len(base64.b64decode(identity["adminKey"], validate=True)) == 32
            secret = base64.b64decode(identity["signingKey"], validate=True)
            assert len(secret) == 64
            assert base64.b64decode(receipt["publicKey"], validate=True) == secret[32:]
            assert identity_path.stat().st_mode & 0o777 == 0o600 and identity_path.stat().st_nlink == 1
            assert b"signingKey" not in raw and b"adminKey" not in raw
            assert identity["signingKey"].encode() not in raw and identity["adminKey"].encode() not in raw
            assert call(*command) == raw and identity_path.read_bytes() == private_bytes
            # Simulate a lost completion publication after private key creation.
            save_private(state / "exit-identity-job.json", {
                "request": request, "complete": False, "publicKey": None,
            })
            assert call(*command) == raw and identity_path.read_bytes() == private_bytes
            material_request = {**request, "protocolSpec": {
                "protocol": "amnezia-wireguard", "endpoint": "192.0.2.100", "port": 51820,
                "network": "10.200.0.0/24", "mtu": 1420, "awg": {},
            }}
            if os.environ.get("AMNEZIA_TWO_HOP_TEST_EXIT_MATERIAL") == "openvpn":
                material_request["protocolSpec"] = {
                    "protocol": "amnezia-openvpn", "endpoint": "192.0.2.100", "port": 1194,
                    "network": "10.200.0.0/24", "mtu": 1280, "transport": "tcp"}
            material_command = ["python3", "-E", "-s",
                str(Path(installed["workersDirectory"]) / "exit_material_job.py"),
                "--state-dir", str(state), "--request-base64",
                base64.b64encode(json.dumps(material_request).encode()).decode()]
            material_raw = call(*material_command)
            material_receipt = json.loads(material_raw)
            assert material_receipt["complete"] is True
            material_path = state / "exit-material/material.json"
            material_bytes = material_path.read_bytes()
            assert call(*material_command) == material_raw and material_path.read_bytes() == material_bytes
            export_raw = call(*material_command, "--export-uid", "0")
            exported = json.loads(export_raw)
            snapshot_path = Path(exported["path"])
            snapshot = private_json(snapshot_path)
            assert set(snapshot) == {"version", "pairId", "requestDigest", "materialDigest",
                                     "protocol", "nativeProfile", "adminKey"}
            assert snapshot["adminKey"] == identity["adminKey"]
            if material_request["protocolSpec"]["protocol"] == "amnezia-openvpn":
                assert "proto tcp4-client" in snapshot["nativeProfile"]
                assert private_json(material_path)["material"]["caPrivateKey"] not in snapshot["nativeProfile"]
            else:
                assert "PrivateKey = " in snapshot["nativeProfile"]
            assert b"adminKey" not in export_raw and b"PrivateKey" not in export_raw
            assert identity["signingKey"].encode() not in snapshot_path.read_bytes()
            assert call(*material_command, "--export-uid", "0") == export_raw
            assert snapshot_path.stat().st_mode & 0o777 == 0o600
            assert snapshot_path.parent.stat().st_mode & 0o777 == 0o700
            user = pwd.getpwnam("nobody")
            denied_export = subprocess.run([*material_command, "--export-uid", str(user.pw_uid)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
            assert denied_export.returncode != 0, "root SSH session exported to arbitrary uid"
            user_export = json.loads(call("env", "SUDO_UID=" + str(user.pw_uid),
                                         *material_command, "--export-uid", str(user.pw_uid)))
            readable = subprocess.run(["python3", "-c",
                "import hashlib,pathlib,sys;"
                "print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest());"
                "\ntry:pathlib.Path(sys.argv[2]).read_bytes()\n"
                "except PermissionError:pass\nelse:raise SystemExit(3)\n",
                user_export["path"], str(identity_path)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10,
                preexec_fn=lambda: os.setuid(user.pw_uid))
            assert readable.returncode == 0 and readable.stdout.strip().decode() == user_export["sha256"], (
                "designated non-root user could not read export, or could read private identity")
            clean_command = [*material_command, "--export-uid", "0",
                             "--clean-export-sha256", exported["sha256"]]
            assert json.loads(call(*clean_command))["cleaned"] is True
            assert not snapshot_path.parent.exists()
            assert json.loads(call(*clean_command))["cleaned"] is True
            assert call(*material_command, "--export-uid", "0") == export_raw
            assert material_path.read_bytes() == material_bytes and identity_path.read_bytes() == private_bytes
            assert json.loads(call("env", "SUDO_UID=" + str(user.pw_uid), *material_command,
                                   "--export-uid", str(user.pw_uid), "--clean-export-sha256",
                                   user_export["sha256"]))["cleaned"] is True
            assert not Path(user_export["path"]).parent.exists()
            assert b"PrivateKey" not in material_raw and b"signingKey" not in material_raw
            assert identity_path.read_bytes() == private_bytes
            save_private(state / "exit-material-job.json", {
                "request": material_request, "complete": False, "materialDigest": None,
            })
            assert call(*material_command) == material_raw and material_path.read_bytes() == material_bytes
            host_config = {
                "version": 1, "pairId": pair, "binding": material_receipt["requestDigest"],
                "materialDigest": material_receipt["materialDigest"], "publicKey": receipt["publicKey"],
                "wan": "eth0", "health": {"address": "172.30.255.1", "adminPort": 62000,
                                         "clientPort": 62001, "resolvers": ["198.18.0.2"]},
            }
            driver = """
import base64,json,pathlib,re,subprocess,sys
sys.path.insert(0,sys.argv[1])
from host_runtime import ExitRuntime
try:
    owner=ExitRuntime(pathlib.Path(sys.argv[2]),sys.argv[3],json.loads(base64.b64decode(sys.argv[4])))
    if sys.argv[5]=='remove':
        owner.remove()
        print(json.dumps({'removed':True}))
    else:
        previous=owner.owned()
        if previous and not previous['State']['Running'] and previous['State'].get('ExitCode') not in (0,137):
            # The container logs are disabled (--log-driver none); the fatal
            # category survives only in the runtime's one-time crash record.
            category='exit_runtime_boot_failed'
            try:
                crash=json.loads(pathlib.Path(sys.argv[2],'crash.json').read_bytes())
                if isinstance(crash,dict) and re.fullmatch('two_hop_exit_runtime_failed(?::[a-z_]+)?',str(crash.get('category',''))):
                    category=crash['category']
            except (OSError,ValueError):
                pass
            print(json.dumps({'error':category}))
            raise SystemExit(0)
        running=owner.reconcile_processes()
        current=owner.owned()
        print(json.dumps({'processesRunning':running,'containerId':current['Id'],
                          'instanceId':current['Config']['Labels'][owner.INSTANCE_LABEL]}))
except (OSError,ValueError,TypeError,KeyError,RuntimeError) as error:
    text=str(error)
    result={'error':text if re.fullmatch('[a-z_]+',text) else type(error).__name__}
    if text=='exit_host_container_security_changed':
        current=owner.docker.inspect(owner.name)
        settings=current.get('HostConfig',{})
        result['security']={key:settings.get(key) for key in
            ('Privileged','ReadonlyRootfs','NetworkMode','RestartPolicy','CapDrop','CapAdd',
             'SecurityOpt','PidMode','IpcMode')}
    print(json.dumps(result))
"""
            def host(action="poll"):
                return json.loads(call("python3", "-I", "-c", driver, installed["workersDirectory"],
                    str(state), image["Id"], base64.b64encode(json.dumps(host_config).encode()).decode(), action))

            def running():
                value = host()
                assert "error" not in value, "installed exit host owner failed: " + json.dumps(value, sort_keys=True)
                return value if value["processesRunning"] else None

            deadline = time.monotonic() + 30
            first_host = None
            while not first_host:
                first_host = running()
                assert time.monotonic() < deadline, "installed exit host startup timeout"
                time.sleep(0.1)
            assert set(first_host) == {"processesRunning", "containerId", "instanceId"}
            call("docker", "container", "kill", first_host["containerId"])
            deadline = time.monotonic() + 30
            restored_host = None
            while not restored_host:
                restored_host = running()
                assert time.monotonic() < deadline, "installed exit host recreation timeout"
                time.sleep(0.1)
            assert restored_host["containerId"] != first_host["containerId"]
            assert restored_host["instanceId"] != first_host["instanceId"]
            assert material_path.read_bytes() == material_bytes and identity_path.read_bytes() == private_bytes
            assert host("remove") == {"removed": True}
            assert material_path.read_bytes() == material_bytes and identity_path.read_bytes() == private_bytes
            foreign_name = "amnezia-two-hop-" + pair + "-exit"
            foreign_id = call("docker", "container", "create", "--name", foreign_name,
                              "--entrypoint", "sleep", image["Id"], "60").strip().decode()
            assert host().get("error") == "foreign_exit_host_container"
            assert json.loads(call("docker", "inspect", foreign_name))[0]["Id"] == foreign_id
            call("docker", "container", "rm", foreign_name)
            if systemd_case:
                service_request = {key: image_request[key] for key in (
                    "version", "pairId", "operationId", "revision", "workerBundle", "topologyDigest")}
                service_request.update(step="prepare-exit", imageId=image["Id"],
                    materialRequestDigest=material_receipt["requestDigest"],
                    materialDigest=material_receipt["materialDigest"], runtime=host_config)
                service_worker = str(Path(installed["workersDirectory"]) / "host_service.py")
                service_encoded = base64.b64encode(json.dumps(service_request).encode()).decode()
                service_command = ["python3", "-B", "-E", "-s", service_worker, "--state-dir", str(state),
                                   "--request-base64", service_encoded]
                service_name = "amnezia-two-hop-" + pair + "-exit.service"
                call(*service_command, "--install")

                def service_running():
                    observed = json.loads(call(*service_command, "--poll"))
                    assert "ready" not in observed and "admitted" not in observed
                    return observed["complete"] and observed["unitActive"] and observed["processesRunning"]

                def wait_service():
                    deadline = time.monotonic() + 45
                    while not service_running():
                        assert time.monotonic() < deadline, "installed systemd exit service timeout"
                        time.sleep(0.2)
                    return json.loads(call("docker", "inspect", foreign_name))[0]

                first_service = wait_service()
                call("docker", "kill", first_service["Id"])
                restarted_service = wait_service()
                assert restarted_service["Id"] != first_service["Id"]
                main_pid = call("systemctl", "show", "--property=MainPID", "--value", service_name).strip()
                call("systemctl", "kill", "--signal=SIGKILL", "--kill-whom=main", service_name)
                deadline = time.monotonic() + 30
                while True:
                    observed_pid = call("systemctl", "show", "--property=MainPID", "--value", service_name).strip()
                    if observed_pid not in (b"0", main_pid) and service_running():
                        break
                    assert time.monotonic() < deadline, "systemd did not restart killed exit supervisor"
                    time.sleep(0.2)
                call("systemctl", "restart", "docker.service")
                after_daemon_restart = wait_service()
                assert after_daemon_restart["Id"] != restarted_service["Id"]
                assert material_path.read_bytes() == material_bytes and identity_path.read_bytes() == private_bytes
                removal = {key: service_request[key] for key in (
                    "version", "pairId", "operationId", "workerBundle", "topologyDigest")}
                removal.update(revision="3", step="remove-exit", planDigest=hashlib.sha256(
                    json.dumps(service_request, sort_keys=True, separators=(",", ":")).encode()).hexdigest())
                stopped = json.loads(call("python3", "-B", "-E", "-s", service_worker, "--state-dir", str(state),
                    "--request-base64", base64.b64encode(json.dumps(removal).encode()).decode(), "--stop"))
                assert stopped["complete"] is True
                assert not Path("/etc/systemd/system", service_name).exists()
                assert private_json(state / "exit-service-control.json")["running"] is False
                call("python3", "-B", "-E", "-s", service_worker, "--state-dir", str(state), "--serve")
                assert not call("docker", "ps", "-a", "--filter", "name=" + foreign_name,
                                "--format", "{{.ID}}").strip(), "stopped service resurrected its container"
                print("PASS: actual systemd exit unit, container SIGKILL recovery, supervisor SIGKILL recovery,"
                      " Docker-service restart, unchanged keys and durable no-resurrection stop", flush=True)
            material_path.unlink()
            missing_material = subprocess.run(material_command, stdout=subprocess.PIPE,
                                               stderr=subprocess.PIPE, timeout=60)
            assert missing_material.returncode != 0 and not material_path.exists(), (
                "completed service-client material was regenerated")
            identity_path.unlink()
            missing = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            assert missing.returncode != 0 and not identity_path.exists(), "completed private identity was rotated"
            assert private_json(state / "exit-identity-job.json")["publicKey"] == receipt["publicKey"]
            assert call("docker", "container", "ls", "-a", "--filter",
                        "label=org.amnezia.two-hop.pair=" + pair, "--format", "{{.Names}}").strip() == b""
            print("PASS: installed exit identity job, real native key generation, private seed stays on exit,"
                  f" stable public pin, bound installed {material_request['protocolSpec']['protocol']} material job, native service-client keys,"
                  " private export without signing/server keys, pending replay"
                  " no completed-key regeneration, installed hardened exit host owner,"
                  " SIGKILL/recreation with unchanged keys and foreign-container rejection", flush=True)
    finally:
        if daemon is not None:
            daemon.terminate()
            try:
                daemon.wait(timeout=15)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=5)


if __name__ == "__main__":
    main()
