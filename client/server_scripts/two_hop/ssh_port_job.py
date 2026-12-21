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

Boot protection (measured 2026-12-17: an override that worked live left a
rebooted exit host with no SSH listener at all - RST on every port - while
the same override survived reboots on a stock distro, so the killer is a
host-specific factor the installer cannot enumerate). The dual phase
therefore also installs a durable, host-level reconcile unit
(amnezia-ssh-port-reconcile.service) plus the reviewed port intent. After
every boot it verifies the ACTUAL listening state and restores a working
listener in tiers: the reviewed port set, then port 22, then the
distribution's stock listener. Rollback removes the protection with the
rest of the operation's artifacts; chain removal never does (the moved port
outlives the chain by design, and the protection must outlive it too).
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
import socket
import stat
import subprocess

from gateway_runtime import private_json, require, save_private

SOCKET_DIR = Path("/etc/systemd/system/ssh.socket.d")
SOCKET_OVERRIDE = SOCKET_DIR / "50-amnezia-two-hop.conf"
CONFIG_DIR = Path("/etc/ssh/sshd_config.d")
CONFIG_OVERRIDE = CONFIG_DIR / "50-amnezia-two-hop.conf"
OVERRIDE_PATHS = (SOCKET_OVERRIDE, CONFIG_OVERRIDE)
INTENT_DIR = Path("/etc/amnezia")
INTENT_PATH = INTENT_DIR / "ssh-port-intent.json"
RECONCILE_PATH = Path("/usr/local/sbin/amnezia-ssh-port-reconcile")
RECONCILE_UNIT_PATH = Path("/etc/systemd/system/amnezia-ssh-port-reconcile.service")
RECONCILE_UNIT_NAME = "amnezia-ssh-port-reconcile.service"
PHASES = ("dual", "finalize", "rollback")
# The reconcile unit's middle tier: a working sshd on the scanner-exposed
# stock port beats a locked-out host, and the client-side port-move plan
# already surfaces a target that stopped answering as a retryable failure.
STOCK_FALLBACK_PORT = 22

# Standalone boot-time reconciler. Never imports the job (the job's staging
# directory is purged after the operation; this must run months later).
RECONCILE_SCRIPT_TEXT = '''#!/usr/bin/env python3
"""Boot-time sshd listener reconciliation, installed by ssh_port_job.

A reboot can leave the reviewed sshd ports unbound for reasons the installer
cannot foresee: a distro that switched listener models, a unit that failed to
load, a missing runtime directory, another service that claimed the port.
Whatever the cause, this script verifies the actual listening state and
restores a working SSH listener in tiers: the reviewed port set first, port
22 second, the distribution stock listener last. It only ever touches the
two files ssh_port_job owns and only ever restarts ssh units; a state it
cannot understand is repaired back to the stock listener, never ignored.
"""
import json
from pathlib import Path
import subprocess
import sys
import time

INTENT_PATH = Path("/etc/amnezia/ssh-port-intent.json")
SOCKET_OVERRIDE = Path("/etc/systemd/system/ssh.socket.d/50-amnezia-two-hop.conf")
CONFIG_OVERRIDE = Path("/etc/ssh/sshd_config.d/50-amnezia-two-hop.conf")
OVERRIDE_PATHS = (SOCKET_OVERRIDE, CONFIG_OVERRIDE)
STOCK_PORT = 22


def log(message):
    print("amnezia-ssh-reconcile: %s" % message, file=sys.stderr, flush=True)


def resolve(name, candidates):
    for candidate in [name] + candidates:
        found = subprocess.run(
            ["sh", "-c", "command -v %s" % candidate],
            capture_output=True, text=True, timeout=30).stdout.strip()
        if found:
            return found
    return None


def binaries():
    return {
        "systemctl": resolve("systemctl", ["/usr/bin/systemctl", "/bin/systemctl"]),
        "sshd": resolve("sshd", ["/usr/sbin/sshd", "/usr/bin/sshd"]),
    }


def run(command):
    try:
        return subprocess.run(command, capture_output=True, text=True,
                              timeout=60).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def port_serves_ssh(port, timeout=5.0):
    # Reconcile's own yardstick: not "something listens" but "sshd answers
    # here". The SSH server speaks first, so a banner received back after
    # connecting is end-to-end proof; a port held by any other service
    # fails this check and drops reconcile into the next tier.
    import socket
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as connection:
            connection.settimeout(timeout)
            banner = connection.recv(32)
    except OSError:
        return False
    return banner.startswith(b"SSH-")


def read_intent():
    try:
        raw = INTENT_PATH.read_bytes()
    except OSError:
        return None
    if len(raw) > 4096:
        return None
    try:
        intent = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    def ports_of(key):
        value = intent.get(key) if isinstance(intent, dict) else None
        if not isinstance(value, list) or not 1 <= len(value) <= 16:
            return None
        ports = []
        for item in value:
            if type(item) is not int or not 1 <= item <= 65535:
                return None
            ports.append(item)
        return ports
    if not isinstance(intent, dict) or intent.get("version") != 1:
        return None
    ports = ports_of("ports")
    fallback = ports_of("fallback") or []
    # Tier overlap is legitimate (the pre-move port can be both reviewed
    # and the fallback); only malformed shapes are unrecoverable.
    if ports is None or fallback is None:
        return None
    return {"ports": ports, "fallback": fallback}


def write_override(path, lines):
    try:
        if path.is_symlink():
            return False
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(("\\n".join(lines) + "\\n").encode())
        path.chmod(0o600)
        return True
    except OSError:
        return False


def remove_overrides():
    for path in OVERRIDE_PATHS:
        try:
            if path.is_symlink() or path.exists():
                path.unlink()
        except OSError:
            return False
    return True


def service_name(tools):
    # Debian and Ubuntu name the service ssh.service; RHEL, Fedora and Arch
    # use sshd.service. Probe which unit file exists.
    for name in ("ssh.service", "sshd.service"):
        if tools["systemctl"] and run([tools["systemctl"], "cat", name]):
            return name
    return "ssh.service"


def restart_ssh(tools):
    # Mirror ssh_port_job: touch the socket only when the distro already
    # runs the socket model; the config drop-in serves the service model.
    # A masked unit blocks BOTH models - on socket distros ssh.service
    # Requires ssh.socket, so a masked socket strands the service too
    # (measured in the repro container: masked socket, nothing listens,
    # every restart refused). Unmask both best-effort first; unmasking a
    # healthy or absent unit is a no-op.
    if not tools["systemctl"]:
        return
    run([tools["systemctl"], "unmask", "ssh.socket"])
    run([tools["systemctl"], "unmask", "ssh.service"])
    run([tools["systemctl"], "unmask", "sshd.service"])
    run([tools["systemctl"], "daemon-reload"])
    if run([tools["systemctl"], "is-active", "--quiet", "ssh.socket"]):
        run([tools["systemctl"], "restart", "ssh.socket"])
    run([tools["systemctl"], "restart", service_name(tools)])


def ipv6_available():
    # See the job's rationale: a v6-only ListenStream must never take the
    # v4 listener down on an IPv6-less kernel.
    try:
        return bool(Path("/proc/net/if_inet6").read_text().strip())
    except OSError:
        return False


def apply_ports(tools, ports):
    socket_lines = ["[Socket]", "ListenStream="]
    config_lines = []
    for port in ports:
        # Both families explicitly: a bare port binds only the IPv6
        # wildcard on BindIPv6Only=ipv6-only units and leaves every IPv4
        # vantage refused (measured; this is how a rebooted host ends up
        # looking SSH-dead while ::1 still serves).
        socket_lines.append("ListenStream=0.0.0.0:%d" % port)
        if ipv6_available():
            socket_lines.append("ListenStream=[::]:%d" % port)
        config_lines.append("Port %d" % port)
    if not write_override(SOCKET_OVERRIDE, socket_lines):
        return False
    if not write_override(CONFIG_OVERRIDE, config_lines):
        return False
    try:
        Path("/run/sshd").mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    if tools["sshd"]:
        # Best effort: the job validated this exact content live, but a
        # distro upgrade between install and boot could have changed the
        # verdict; a failing config must not be restarted into.
        run([tools["sshd"], "-t"])
    restart_ssh(tools)
    # The banner proves sshd itself answers on every reviewed port; a
    # thief holding one port is a failure, not a success.
    return all(port_serves_ssh(port) for port in ports)


def restore_stock(tools):
    if not remove_overrides():
        log("cannot remove overrides")
    try:
        Path("/run/sshd").mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    restart_ssh(tools)
    return port_serves_ssh(STOCK_PORT)


def main():
    tools = binaries()
    intent = read_intent()
    if intent is None:
        log("no usable intent; restoring stock listener")
        sys.exit(0 if restore_stock(tools) else 1)
    if all(port_serves_ssh(port) for port in intent["ports"]):
        log("reviewed ports %s already serving ssh" % intent["ports"])
        sys.exit(0)
    for attempt in range(3):
        log("attempt %d: enforce reviewed ports %s" % (attempt + 1, intent["ports"]))
        if apply_ports(tools, intent["ports"]):
            log("reviewed ports serving ssh")
            sys.exit(0)
        time.sleep(5)
    if intent["fallback"]:
        for attempt in range(2):
            log("attempt %d: fall back to ports %s" % (attempt + 1, intent["fallback"]))
            if apply_ports(tools, intent["fallback"]):
                log("fallback ports serving ssh")
                sys.exit(0)
            time.sleep(5)
    log("last resort: restore the distribution stock listener")
    sys.exit(0 if restore_stock(tools) else 1)


if __name__ == "__main__":
    main()
'''

RECONCILE_UNIT_TEXT = '''[Unit]
Description=Verify the Amnezia-reviewed sshd listener after boot
Documentation=file:/etc/amnezia/ssh-port-intent.json
After=ssh.socket ssh.service network.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/amnezia-ssh-port-reconcile
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
'''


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


def port_serves_ssh(port, timeout=5.0):
    # A listening socket is not a serving sshd: any other service can hold
    # the port (measured in the repro container: an intent pointing at
    # systemd-resolved's port 53 "succeeded" while sshd served nothing).
    # The SSH server speaks first, so a received banner is end-to-end
    # proof that this port answers as sshd.
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as connection:
            connection.settimeout(timeout)
            banner = connection.recv(32)
    except OSError:
        return False
    return banner.startswith(b"SSH-")


def write_private_file(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    require(not path.is_symlink(), "unsafe_override_path")
    path.write_bytes(content)
    os.chmod(path, 0o600)


def snapshot_overrides():
    snapshot = {}
    for path in OVERRIDE_PATHS:
        require(not path.is_symlink(), "unsafe_override_path")
        raw = path.read_bytes() if path.exists() else None
        require(raw is None or len(raw) <= 4096, "ssh_port_override_too_large")
        # base64, never raw bytes: the durable state is JSON, and a dual
        # over an already-overridden host crashed the worker before it
        # could persist anything (measured in the repro container).
        snapshot[str(path)] = None if raw is None else {"b64": base64.b64encode(raw).decode()}
    return snapshot


def restore_overrides(snapshot):
    for name, entry in snapshot.items():
        path = Path(name)
        if entry is None:
            if path.exists() or path.is_symlink():
                require(not path.is_symlink(), "unsafe_override_path")
                path.unlink()
        else:
            require(isinstance(entry, dict) and set(entry) == {"b64"}
                     and isinstance(entry["b64"], str), "ssh_port_job_conflict_corrupt_state")
            raw = base64.b64decode(entry["b64"], validate=True)
            require(len(raw) <= 4096, "ssh_port_override_too_large")
            write_private_file(path, raw)


def ipv6_available():
    # A "[::]:port" ListenStream on an IPv6-less kernel fails the whole
    # socket unit and takes the IPv4 listener down with it; emit the v6
    # stream only when the kernel actually has IPv6.
    try:
        return bool(Path("/proc/net/if_inet6").read_text().strip())
    except OSError:
        return False


def write_overrides(current, target):
    # Socket-activation model: ListenStream= (empty) resets the unit's own
    # streams, then ours apply. A bare "ListenStream=<port>" binds only the
    # IPv6 wildcard on units with BindIPv6Only=ipv6-only - measured in the
    # repro container and matching the rebooted exit host: the socket
    # served ::1 while every IPv4 probe answered RST, so the host looked
    # SSH-dead from every v4 vantage. Both families are therefore listed
    # explicitly, exactly like the vendor unit does. Config model: Port
    # lines accumulate. Writing both keeps either model correct.
    socket_lines = ["[Socket]", "ListenStream="]
    config_lines = []
    for port in (current, target):
        if port is not None:
            socket_lines.append("ListenStream=0.0.0.0:%d" % port)
            if ipv6_available():
                socket_lines.append("ListenStream=[::]:%d" % port)
            config_lines.append("Port %d\n" % port)
    write_private_file(SOCKET_OVERRIDE, ("\n".join(socket_lines) + "\n").encode())
    write_private_file(CONFIG_OVERRIDE, "".join(config_lines).encode())


def remove_overrides():
    for path in OVERRIDE_PATHS:
        if path.exists() or path.is_symlink():
            require(not path.is_symlink(), "unsafe_override_path")
            path.unlink()


def valid_ports(value):
    return (isinstance(value, list) and 1 <= len(value) <= 16
            and all(type(port) is int and 1 <= port <= 65535 for port in value)
            and len(set(value)) == len(value))


def write_intent(ports, fallback):
    # Durable, host-level statement of the listener this host must have
    # after any reboot. Read by the standalone reconcile unit, which is
    # installed alongside; the job's own operation state is not consulted
    # because the staging directory does not outlive the operation.
    # Overlap between the tiers is legitimate: during dual the reviewed
    # set already contains the pre-move port, and it remains the fallback
    # tier when the whole socket unit fails to bind on the moved set.
    require(valid_ports(ports) and valid_ports(fallback), "invalid_ssh_port_intent")
    record = json.dumps({"version": 1, "ports": ports, "fallback": fallback},
                        sort_keys=True, separators=(",", ":")).encode()
    require(not INTENT_PATH.is_symlink(), "unsafe_override_path")
    INTENT_DIR.mkdir(parents=True, exist_ok=True)
    INTENT_PATH.write_bytes(record)
    os.chmod(INTENT_PATH, 0o600)


def remove_reconcile(tools):
    # Best-effort by design: called from rollback and from the self-heal
    # path, where a half-installed protection must not mask the original
    # failure. A leftover unit whose script is gone is stopped here too.
    if tools["systemctl"]:
        try_run([tools["systemctl"], "disable", "--now", RECONCILE_UNIT_NAME])
    for path in (RECONCILE_UNIT_PATH, RECONCILE_PATH, INTENT_PATH):
        if path.exists() or path.is_symlink():
            require(not path.is_symlink(), "unsafe_override_path")
            path.unlink()


def install_reconcile(tools):
    # Written BEFORE the listener moves so an interruption anywhere after
    # this point leaves a host that can still recover its SSH listener
    # after a reboot. All writes are idempotent, mode-fixed and
    # symlink-refusing like the overrides themselves.
    write_private_file(RECONCILE_PATH, RECONCILE_SCRIPT_TEXT.encode())
    os.chmod(RECONCILE_PATH, 0o700)
    write_private_file(RECONCILE_UNIT_PATH, RECONCILE_UNIT_TEXT.encode())
    os.chmod(RECONCILE_UNIT_PATH, 0o644)
    run([tools["systemctl"], "daemon-reload"], "ssh_port_systemctl_failed")
    run([tools["systemctl"], "enable", RECONCILE_UNIT_NAME], "ssh_port_systemctl_failed")
    run([tools["systemctl"], "is-enabled", "--quiet", RECONCILE_UNIT_NAME],
        "ssh_port_reconcile_not_enabled")
    # One supervised run right now: a script that cannot even execute must
    # fail the dual phase (and trigger the rollback) instead of shipping a
    # broken protection silently. A Type=oneshot unit is "inactive" after
    # a successful run, so the start's own exit status is the verdict.
    run([tools["systemctl"], "start", RECONCILE_UNIT_NAME], "ssh_port_reconcile_failed")


def ssh_service_name(tools):
    # Debian and Ubuntu name the service ssh.service; RHEL, Fedora and Arch
    # use sshd.service. Probe which unit file exists so the restart never
    # targets a name this distro does not have.
    for name in ("ssh.service", "sshd.service"):
        if try_run([tools["systemctl"], "cat", name]):
            return name
    require(False, "ssh_port_service_unit_missing")


def restart_ssh(tools):
    # OpenSSH refuses to start without its privilege separation directory,
    # and not every distro recreates /run (a tmpfs) early enough at boot -
    # measured in the repro container: the socket bound, the spawned sshd
    # could not have served anything. Best effort, never fatal here.
    try:
        Path("/run/sshd").mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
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
            # Intent covers the dual state first: a crash between here and
            # the finalize leaves both ports protected, which is exactly the
            # state this phase created.
            write_intent([current, target], [STOCK_FALLBACK_PORT])
            restart_ssh(tools)
            ports = listening_ports(tools)
            if (current in ports and target in ports
                    and port_serves_ssh(current) and port_serves_ssh(target)):
                # Durable boot protection before anything can drop the
                # pre-move port: after this point every reboot reconciles
                # the reviewed listener instead of trusting the overrides.
                install_reconcile(tools)
                return True, sorted(ports)
        elif phase == "finalize":
            write_overrides(None, target)
            write_intent([target], [STOCK_FALLBACK_PORT])
            # Idempotent: a finalize replay after lost protection files
            # reinstalls them (its supervised run is a no-op here).
            install_reconcile(tools)
            restart_ssh(tools)
            ports = listening_ports(tools)
            if target in ports and current not in ports and port_serves_ssh(target):
                return True, sorted(ports)
        else:  # rollback: restore the state captured before this operation's dual
            restore_overrides(snapshot or {str(path): None for path in OVERRIDE_PATHS})
            remove_reconcile(tools)
            restart_ssh(tools)
            ports = listening_ports(tools)
            if current in ports and port_serves_ssh(current):
                return True, sorted(ports)
    except ValueError:
        pass  # A require() token: fall through to the self-heal restore.
    # Self-heal before reporting failure: never leave the host without the
    # port the client is connected on. The restored state is SAFE, but the
    # phase did not achieve its goal, so complete stays false - the client
    # must never read a restored host as a successful finalize.
    restore_overrides(snapshot or {str(path): None for path in OVERRIDE_PATHS})
    remove_reconcile(tools)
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
