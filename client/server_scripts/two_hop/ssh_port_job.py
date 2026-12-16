#!/usr/bin/env python3
"""Move this host's reviewed sshd listener to a deployment-chosen port.

Vanilla servers ship sshd on port 22 under constant internet scanner noise;
measured 2026-12-16, that noise intermittently blackholed new TCP flows to a
deployment exit host for hours while established sessions kept working. The
two-hop installer therefore moves both nodes' SSH listener to a high port as
part of the deployment, in the only safe order:

  dual     - listen on currentPort AND targetPort (nothing is lost yet);
  finalize - after the client verified targetPort from outside, drop
             currentPort (the scanner-exposed port);
  rollback - restore the exact override state captured before the first
             dual of this operation, so the port the client connected on
             keeps answering no matter where the sequence aborted.

Ubuntu owns the listener through ssh.socket (socket activation passes the
fds and sshd_config Port lines are ignored), so both a socket-unit override
and an sshd_config drop-in are written: whichever model the distro uses - or
switches to later - honors the intended port set. Every restart is preceded
by sshd -t and followed by a listening check; a phase whose verification
fails restores the pre-phase overrides before returning complete=false, so a
bug here can never leave the host without a working SSH listener. Receipts
are durable and idempotent like the other host jobs: a lost reply is retried
with the same request and reconciles actual listener state.
"""
import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess

from gateway_runtime import private_json, require, save_private

SOCKET_DIR = Path("/etc/systemd/system/ssh.socket.d")
SOCKET_OVERRIDE = SOCKET_DIR / "50-amnezia-two-hop.conf"
CONFIG_DIR = Path("/etc/ssh/sshd_config.d")
CONFIG_OVERRIDE = CONFIG_DIR / "50-amnezia-two-hop.conf"
OVERRIDE_PATHS = (SOCKET_OVERRIDE, CONFIG_OVERRIDE)
PHASES = ("dual", "finalize", "rollback")


def canonical_id(value):
    return isinstance(value, str) and re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", value) is not None


def validate(request):
    require(isinstance(request, dict) and set(request) == {
        "version", "pairId", "operationId", "revision", "step", "workerBundle",
        "role", "phase", "currentPort", "targetPort",
    }, "invalid_ssh_port_job_fields")
    require(type(request["version"]) is int and request["version"] == 1, "invalid_ssh_port_job_version")
    require(canonical_id(request["pairId"]) and canonical_id(request["operationId"]),
            "invalid_ssh_port_job_identity")
    revision = request["revision"]
    require(isinstance(revision, str) and re.fullmatch(r"[1-9][0-9]{0,19}", revision)
            and int(revision) < (1 << 64) - 1, "invalid_ssh_port_job_revision")
    require(request["step"] in ("prepare-entry", "prepare-exit"), "unsupported_ssh_port_job_step")
    require(request["role"] in ("entry", "exit"), "invalid_ssh_port_job_role")
    require(request["phase"] in PHASES, "invalid_ssh_port_job_phase")
    require(isinstance(request["workerBundle"], str)
            and re.fullmatch(r"[0-9a-f]{64}", request["workerBundle"]), "invalid_worker_bundle")
    current, target = request["currentPort"], request["targetPort"]
    require(type(current) is int and 1 <= current <= 65535, "invalid_ssh_port_job_current_port")
    require(type(target) is int and 1024 <= target <= 65535 and target != current,
            "invalid_ssh_port_job_target_port")
    return hashlib.sha256(json.dumps(request, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def resolve(name, candidates):
    # sudo -E preserves the invoking user's PATH, which for a non-interactive
    # SSH session may lack /usr/sbin; never depend on it.
    for candidate in [name] + candidates:
        found = shutil.which(candidate)
        if found:
            return found
    require(False, "ssh_port_binary_missing_" + re.sub(r"[^a-z0-9_]", "_", name))


def binaries():
    return {
        "systemctl": resolve("systemctl", ["/usr/bin/systemctl", "/bin/systemctl"]),
        "ss": resolve("ss", ["/usr/bin/ss", "/bin/ss", "/usr/sbin/ss"]),
        "sshd": resolve("sshd", ["/usr/sbin/sshd", "/usr/bin/sshd"]),
    }


def run(command, token):
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        require(False, token)
    require(result.returncode == 0, token)
    return result.stdout


def try_run(command):
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=60).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def listening_ports(tools):
    ports = set()
    for line in run([tools["ss"], "-tlnH"], "ssh_port_ss_failed").splitlines():
        columns = line.split()
        if len(columns) < 4:
            continue
        local = columns[3]
        if ":" not in local:
            continue
        tail = local.rsplit(":", 1)[1]
        if tail.isdigit():
            ports.add(int(tail))
    return ports


def write_private_file(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    require(not path.is_symlink(), "unsafe_override_path")
    path.write_bytes(content)
    os.chmod(path, 0o600)


def snapshot_overrides():
    snapshot = {}
    for path in OVERRIDE_PATHS:
        require(not path.is_symlink(), "unsafe_override_path")
        snapshot[str(path)] = path.read_bytes() if path.exists() else None
    return snapshot


def restore_overrides(snapshot):
    for name, raw in snapshot.items():
        path = Path(name)
        if raw is None:
            if path.exists() or path.is_symlink():
                require(not path.is_symlink(), "unsafe_override_path")
                path.unlink()
        else:
            write_private_file(path, raw)


def write_overrides(current, target):
    # Socket-activation model: ListenStream= (empty) resets the unit's own
    # streams, then ours apply. Config model: Port lines accumulate. Writing
    # both keeps either model correct.
    socket_lines = ["[Socket]", "ListenStream="]
    config_lines = []
    for port in (current, target):
        if port is not None:
            socket_lines.append("ListenStream=%d" % port)
            config_lines.append("Port %d\n" % port)
    write_private_file(SOCKET_OVERRIDE, ("\n".join(socket_lines) + "\n").encode())
    write_private_file(CONFIG_OVERRIDE, "".join(config_lines).encode())


def remove_overrides():
    for path in OVERRIDE_PATHS:
        if path.exists() or path.is_symlink():
            require(not path.is_symlink(), "unsafe_override_path")
            path.unlink()


def restart_ssh(tools):
    run([tools["sshd"], "-t"], "ssh_port_config_invalid")
    run([tools["systemctl"], "daemon-reload"], "ssh_port_systemctl_failed")
    if try_run([tools["systemctl"], "is-active", "--quiet", "ssh.socket"]):
        run([tools["systemctl"], "restart", "ssh.socket"], "ssh_port_systemctl_failed")
    run([tools["systemctl"], "restart", ssh_service_name(tools)], "ssh_port_systemctl_failed")


def open_firewall(port):
    # ufw (persistent) and a DROP/REJECT INPUT policy (live rule) are the two
    # common blockers for a fresh port. A managed nftables ruleset is left
    # alone: the client's outside verification catches a miss non-fatally,
    # because the dual phase keeps the current port listening.
    if shutil.which("ufw") is not None:
        status = subprocess.run(["ufw", "status"], capture_output=True, text=True, timeout=60)
        if status.returncode == 0 and "Status: active" in status.stdout:
            run(["ufw", "allow", "%d/tcp" % port], "ssh_port_ufw_failed")
    if shutil.which("iptables") is not None:
        rules = subprocess.run(["iptables", "-S", "INPUT"], capture_output=True, text=True, timeout=60)
        if rules.returncode == 0 and ("-P INPUT DROP" in rules.stdout
                                      or "-P INPUT REJECT" in rules.stdout):
            # Live only; the socket/config overrides persist, a reboot with a
            # DROP policy re-needs it and the outside verification notices.
            try_run(["iptables", "-I", "INPUT", "-p", "tcp", "--dport", str(port), "-j", "ACCEPT"])


def apply_phase(request, snapshot, tools):
    phase, current, target = request["phase"], request["currentPort"], request["targetPort"]
    try:
        if phase == "dual":
            open_firewall(target)
            write_overrides(current, target)
            restart_ssh(tools)
            ports = listening_ports(tools)
            if current in ports and target in ports:
                return True, sorted(ports)
        elif phase == "finalize":
            write_overrides(None, target)
            restart_ssh(tools)
            ports = listening_ports(tools)
            if target in ports and current not in ports:
                return True, sorted(ports)
        else:  # rollback: restore the state captured before this operation's dual
            restore_overrides(snapshot or {str(path): None for path in OVERRIDE_PATHS})
            restart_ssh(tools)
            ports = listening_ports(tools)
            if current in ports:
                return True, sorted(ports)
    except ValueError:
        pass  # A require() token: fall through to the self-heal restore.
    # Self-heal before reporting failure: never leave the host without the
    # port the client is connected on. The restored state is SAFE, but the
    # phase did not achieve its goal, so complete stays false - the client
    # must never read a restored host as a successful finalize.
    restore_overrides(snapshot or {str(path): None for path in OVERRIDE_PATHS})
    try:
        restart_ssh(tools)
    except ValueError:
        pass
    ports = listening_ports(tools)
    return False, sorted(ports)


class SshPortJob:
    def __init__(self, directory):
        self.directory = Path(directory)

    def run_once(self, request):
        digest = validate(request)
        fd = os.open(self.directory / "ssh-port-job.lock",
                     os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and info.st_mode & 0o077 == 0, "unsafe_ssh_port_job_lock")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            path = self.directory / "ssh-port-job.json"
            receipt = {
                "version": 1, "pairId": request["pairId"], "operationId": request["operationId"],
                "revision": request["revision"], "step": request["step"], "phase": request["phase"],
                "requestDigest": digest,
            }
            try:
                stored = private_json(path, maximum=65536)
            except FileNotFoundError:
                stored = None
            snapshot = None
            if stored is not None:
                require(set(stored) == {"request", "receipt", "complete", "snapshot"}
                        and type(stored["complete"]) is bool
                        and isinstance(stored["snapshot"], dict), "ssh_port_job_conflict_corrupt_state")
                if stored["request"] == request:
                    # Idempotent replay: reconcile the listener again so a
                    # drifted state heals instead of trusting the old reply.
                    snapshot = stored["snapshot"]
                else:
                    prior = stored["request"]
                    require(prior["pairId"] == request["pairId"], "ssh_port_job_conflict_pair")
                    require(prior["workerBundle"] == request["workerBundle"],
                            "ssh_port_job_conflict_bundle")
                    if request["phase"] == "dual":
                        # Additive by construction: a new operation may start
                        # over whatever listener set is currently active.
                        snapshot = None
                    else:
                        # finalize continues only this operation's own dual (a
                        # finalize with no prior dual could point the host at a
                        # port nobody verified from outside); rollback may heal
                        # after either the dual or the finalize of this op.
                        require(prior["operationId"] == request["operationId"]
                                and prior["targetPort"] == request["targetPort"],
                                "ssh_port_job_conflict_sequence")
                        require(prior["phase"] == "dual"
                                or (request["phase"] == "rollback" and prior["phase"] == "finalize"),
                                "ssh_port_job_conflict_sequence")
                        snapshot = stored["snapshot"]
            elif request["phase"] != "dual":
                require(False, "ssh_port_job_conflict_sequence")
            if snapshot is None:
                snapshot = snapshot_overrides()
            save_private(path, {"request": request, "receipt": receipt,
                                 "complete": False, "snapshot": snapshot})
            complete, ports = apply_phase(request, snapshot, binaries())
            save_private(path, {"request": request, "receipt": receipt,
                                 "complete": complete, "snapshot": snapshot})
            return {**receipt, "complete": complete, "ports": ports}
        finally:
            os.close(fd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--request-base64", required=True)
    parser.add_argument("--state-dir", required=True)
    args = parser.parse_args()
    require(os.geteuid() == 0, "ssh_port_job_requires_root")
    require(len(args.request_base64) < 32768, "invalid_ssh_port_job_request_size")
    raw = base64.b64decode(args.request_base64, validate=True)
    request = json.loads(raw.decode("utf-8"))
    require(isinstance(request, dict), "invalid_ssh_port_job_request")
    validate(request)
    require(Path(__file__).resolve().parent.name == request["workerBundle"], "wrong_ssh_worker_bundle")
    receipt = SshPortJob(args.state_dir).run_once(request)
    print(json.dumps(receipt, sort_keys=True, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        category = str(error)
        # Fixed job categories only (require() tokens); anything else never
        # reaches the client. SystemExit prints this to stderr.
        raise SystemExit("two_hop_ssh_port_job_failed"
                         + (":" + category if re.fullmatch(r"[a-z0-9_]+", category) else ""))
    except (OSError, RuntimeError, TypeError, KeyError, subprocess.SubprocessError):
        # Never forward tool output, paths or credentials.
        raise SystemExit("two_hop_ssh_port_job_failed")
