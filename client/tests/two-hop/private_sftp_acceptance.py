#!/usr/bin/env python3
"""Private-upload acceptance on a disposable loopback OpenSSH server."""
import os
import hashlib
import base64
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, "/src/client/server_scripts/two_hop")
from test_gateway_runtime import config, PAIR
from bootstrap_workers import MODULES


def call(*args):
    return subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=30)


def main():
    assert os.environ.get("AMNEZIA_DISPOSABLE_NETWORK_TEST") == "1"
    children = []
    with tempfile.TemporaryDirectory(prefix="amnezia-sftp-", dir="/root") as temporary:
        root = Path(temporary)
        host_key, client_key = root / "host", root / "client"
        for key in (host_key, client_key):
            call("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key))
        pin = (root / "host.pub").read_text().split()[1]
        authorized = root / "authorized_keys"
        authorized.write_bytes((root / "client.pub").read_bytes())
        authorized.chmod(0o600)
        private = root / "private"
        private.mkdir(mode=0o700)

        def start(port, subsystem):
            config = root / ("sshd-" + str(port))
            config.write_text(
                f"Port {port}\nListenAddress 127.0.0.1\nHostKey {host_key}\n"
                f"AuthorizedKeysFile {authorized}\nPidFile {root / ('pid-' + str(port))}\n"
                "PermitRootLogin yes\nPubkeyAuthentication yes\nPasswordAuthentication no\n"
                "KbdInteractiveAuthentication no\nUsePAM no\nStrictModes yes\n"
                f"Subsystem sftp {subsystem}\nLogLevel VERBOSE\n")
            process = subprocess.Popen(["/usr/sbin/sshd", "-D", "-E", str(root / "sshd.log"), "-f", str(config)],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            children.append(process)
            deadline = time.monotonic() + 5
            while True:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                        return
                except OSError:
                    assert process.poll() is None and time.monotonic() < deadline, "sshd fixture unavailable"
                    time.sleep(0.05)

        def upload(*paths, payload=b"synthetic-private-data\0binary" * 2000, port=2222, timeout=40):
            return subprocess.run(["/build/private_sftp_client", str(port), str(client_key), pin,
                                   *map(str, paths)], input=payload, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=timeout)
        try:
            start(2222, "internal-sftp")
            first, second = private / "first.pending", private / "second.pending"
            payload = b"synthetic-private-data\0binary" * 2000
            # Both uploads reuse one authenticated SSH connection.
            result = upload(first, second, payload=payload)
            if result.returncode != 0:
                print((root / "sshd.log").read_text()[-2000:], flush=True)
            assert result.returncode == 0 and result.stdout.splitlines() == [b"0", b"0"], (
                f"private upload failed: code={result.returncode}, stages={result.stdout!r}")
            for path in (first, second):
                assert path.read_bytes() == payload and path.stat().st_mode & 0o777 == 0o600
            assert upload(first, payload=b"replacement").returncode != 0
            assert first.read_bytes() == payload, "existing secret overwritten"
            link = private / "link.pending"
            link.symlink_to(first)
            assert upload(link).returncode != 0 and first.read_bytes() == payload
            public = root / "public"
            public.mkdir(mode=0o755)
            assert upload(public / "payload").returncode != 0
            assert not (public / "payload").exists()
            parent_link = root / "alias"
            parent_link.symlink_to(private)
            assert upload(parent_link / "alias.pending").returncode != 0
            assert not (private / "alias.pending").exists()
            unsafe = root / "unsafe"
            unsafe.mkdir(mode=0o777)
            unsafe.chmod(0o777)
            child = unsafe / "private"
            child.mkdir(mode=0o700)
            assert upload(child / "payload").returncode != 0
            assert upload(private / "oversize", payload=b"x" * (2 * 1024 * 1024 + 1)).returncode != 0
            assert not (private / "oversize").exists()
            def download(path, size=len(payload), digest=hashlib.sha256(payload).hexdigest(), port=2222):
                return upload("--download", path, size, digest, port=port, payload=b"")
            assert download(first).returncode == 0
            assert download(first, size=len(payload) - 1).returncode != 0
            assert download(first, digest="0" * 64).returncode != 0
            assert download(first, digest="invalid").returncode != 0
            assert download(first, size=2 * 1024 * 1024 + 1).returncode != 0
            assert download(link).returncode != 0
            assert download(parent_link / first.name).returncode != 0
            first.chmod(0o644)
            assert download(first).returncode != 0
            first.chmod(0o600)
            assert download(first).returncode == 0
            empty = private / "empty"
            empty.touch(mode=0o600)
            assert download(empty, size=0, digest=hashlib.sha256(b"").hexdigest()).returncode == 0
            staged_config = private / "gateway.pending"
            gateway_payload = json.dumps(config(), sort_keys=True).encode()
            assert upload(staged_config, payload=gateway_payload).returncode == 0
            manifest = {}
            scripts = Path("/src/client/server_scripts/two_hop")
            for name in MODULES:
                manifest[name] = hashlib.sha256((scripts / name).read_bytes()).hexdigest()
            transfer_manifest = {**manifest, "gateway.pending": hashlib.sha256(gateway_payload).hexdigest(),
                                 "request.pending": hashlib.sha256(b"{}").hexdigest()}
            transfer_code = base64.b64encode((scripts / "stage_transfer.py").read_bytes()).decode()
            transfer = ["python3", "-I", "-c", f"exec(__import__('base64').b64decode('{transfer_code}'))",
                        "--request-digest", "c" * 64, "--manifest-base64",
                        base64.b64encode(json.dumps(transfer_manifest).encode()).decode()]
            def recover(clean=False):
                result = subprocess.run(transfer + (["--clean-transfer"] if clean else []),
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
                assert result.returncode == 0, "private transfer recovery failed"
                return json.loads(result.stdout)
            module_staging = Path(recover()["directory"])
            assert upload(module_staging / "health.py", payload=(scripts / "health.py").read_bytes()).returncode == 0
            assert upload(module_staging / "gateway.pending", payload=b"interrupted").returncode == 0
            recovered = recover()
            assert recovered["complete"] == ["health.py"]
            assert not (module_staging / "gateway.pending").exists()
            for name in MODULES:
                if name not in recovered["complete"]:
                    assert upload(module_staging / name, payload=(scripts / name).read_bytes()).returncode == 0
            raw_manifest = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
            Path("/opt/amnezia").mkdir(mode=0o755, parents=True, exist_ok=True)
            bootstrap_code = base64.b64encode((scripts / "bootstrap_workers.py").read_bytes()).decode()
            bootstrap = ["python3", "-I", "-c", f"exec(__import__('base64').b64decode('{bootstrap_code}'))",
                         "--staging", str(module_staging), "--source-uid", "0", "--pair-id", PAIR,
                         "--manifest-base64", base64.b64encode(raw_manifest).decode()]
            bootstrapped = subprocess.run(bootstrap, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
            assert bootstrapped.returncode == 0, "trusted inline worker bootstrap failed"
            installed = json.loads(bootstrapped.stdout)
            assert installed["bundleDigest"] == hashlib.sha256(raw_manifest).hexdigest()
            repeated = subprocess.run(bootstrap, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
            assert repeated.returncode == 0 and repeated.stdout == bootstrapped.stdout
            state = Path(installed["stateDirectory"])
            workers = Path(installed["workersDirectory"])
            importer = ["python3", "-E", "-s", str(workers / "import_staged.py"),
                        "--directory", str(state), "--source", str(staged_config),
                        "--source-uid", "0", "--pair-id", PAIR, "--kind", "gateway",
                        "--sha256", hashlib.sha256(gateway_payload).hexdigest()]
            receipt = subprocess.run(importer, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
            assert receipt.returncode == 0 and json.loads(receipt.stdout)["pairId"] == PAIR
            retry = subprocess.run(importer, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
            assert retry.returncode == 0 and retry.stdout == receipt.stdout
            assert (state / "gateway.json").read_bytes() == gateway_payload
            assert (state / "gateway.json").stat().st_mode & 0o777 == 0o600
            assert recover(clean=True)["cleaned"] is True
            assert not module_staging.exists() and (state / "gateway.json").read_bytes() == gateway_payload
            start(2223, "/bin/sleep 60")
            began = time.monotonic()
            stalled = upload(private / "stalled", port=2223, timeout=40)
            assert stalled.returncode != 0 and time.monotonic() - began < 35, "stalled SFTP was not bounded"
            began = time.monotonic()
            assert download(first, port=2223).returncode != 0
            assert time.monotonic() - began < 35, "stalled private download was not bounded"
            began = time.monotonic()
            command = upload("--stall-command", timeout=40)
            duration = time.monotonic() - began
            assert command.returncode == 3 and duration < 35, (
                f"stalled SSH command was not bounded: code={command.returncode}, duration={duration:.1f}")
            pinned_file = private / "pinned.pending"
            pinned = upload("--pinned-upload", pinned_file, payload=payload)
            assert pinned.returncode == 0 and pinned_file.read_bytes() == payload, "pinned private upload failed"
            assert upload("--pinned-download", pinned_file, len(payload),
                          hashlib.sha256(payload).hexdigest(), payload=b"").returncode == 0
            assert upload("--pinned-download", pinned_file, len(payload),
                          "0" * 64, payload=b"").returncode == 25
            assert upload("--pinned-download", link, len(payload),
                          hashlib.sha256(payload).hexdigest(), payload=b"").returncode == 25
            command = upload("--pinned-command", "stderr", payload=b"")
            assert command.returncode == 0 and json.loads(command.stdout)["complete"] is True, (
                "pinned command did not drain stderr/collect exact JSON")
            command = upload("--pinned-command", "encoded-public-python", payload=b"")
            assert command.returncode == 0 and json.loads(command.stdout) == {"complete": True}, (
                "encoded public Python failed or literal-newline rejection was weakened")
            began = time.monotonic()
            command = upload("--pinned-command", "stall", payload=b"", timeout=40)
            assert command.returncode != 0 and time.monotonic() - began < 35, "pinned command deadline failed"
            bad_pin = base64.b64encode(b"wrong-reviewed-host-identity").decode()
            denied = subprocess.run(
                ["/build/private_sftp_client", "2222", str(client_key), bad_pin,
                 "--pinned-upload", str(private / "wrong-host")], input=b"must-not-be-uploaded",
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
            assert denied.returncode == 21 and not (private / "wrong-host").exists()
            print("PASS: real SSH/SFTP private uploads/downloads, exact size/hash, cleared failure output,"
                  " same-session reuse, 0600, no overwrite/symlink,"
                  " private paths, size bound, immutable worker bootstrap, atomic host import"
                  " resumable private staging, pinned-session upload/host-key checks"
                  " and stalled SFTP/SSH-command deadlines")
        finally:
            for child in children:
                child.terminate()
            for child in children:
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)


if __name__ == "__main__":
    main()
