#!/bin/bash
# Repeatable ssh_port_job boot-safety matrix (debug.14).
#
# Builds a privileged systemd container that mirrors the exit host's
# listener model, runs the REAL staged worker through dual/finalize/
# rollback, reboots between steps and asserts the measured outcome of
# every tier. Evidence for the 2026-12-21 root cause: a bare
# "ListenStream=<port>" binds only the IPv6 wildcard on
# BindIPv6Only=ipv6-only units, leaving every IPv4 vantage refused -
# the rebooted exit host looked SSH-dead while ::1 still served.
#
# Usage: scripts/local-tests/ssh-port-reboot.sh [worktree-root]
# Requires: docker, python3. Leaves transcripts under
# <worktree-root>/evidence/ssh-socket-repro/ (persistent by design;
# /tmp is wiped on this machine between sessions).
set -eu
ROOT="${1:-$(cd "$(dirname "$0")/../.." && pwd)}"
EVIDENCE="$ROOT/evidence/ssh-socket-repro"
mkdir -p "$EVIDENCE"
CONTEXT="$(mktemp -d "$EVIDENCE/context.XXXXXX")"
WORKERS="$ROOT/client/server_scripts/two_hop"
NAME=ssh-socket-repro
IMAGE=ssh-repro-matrix:24.04
trap 'docker rm -f $NAME >/dev/null 2>&1 || true' EXIT

banner() { docker exec $NAME python3 -c "
import socket, sys, time
port = int('$1'); deadline = time.time() + 45
while time.time() < deadline:
    s = socket.socket(); s.settimeout(4)
    try:
        s.connect(('127.0.0.1', port))
        if s.recv(32).startswith(b'SSH-'):
            print('v4 %d serving ssh' % port); sys.exit(0)
    except Exception:
        pass
    finally:
        try: s.close()
        except Exception: pass
    time.sleep(2)
print('v4 %d never served ssh' % port); sys.exit(1)"; }

step() { echo; echo "##### $* #####"; }

mkdir -p "$EVIDENCE"
cat > "$CONTEXT/Dockerfile" <<'EOF'
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    systemd systemd-sysv openssh-server iproute2 procps util-linux python3 \
    && rm -rf /var/lib/apt/lists/*
RUN systemctl enable ssh.socket 2>&1 || true \
    && systemctl disable ssh.service 2>&1 || true
CMD ["/sbin/init"]
EOF
cat > "$CONTEXT/run-worker.sh" <<'EOF'
#!/bin/bash
set -u
BUNDLE="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
REQ=$(python3 -c "import base64,json; print(base64.b64encode(json.dumps({
  'version':1,'pairId':'635e31f6-5075-479e-a1a1-3b3fd02868ef',
  'operationId':'c6ece46b-dd69-463f-af5a-b0d382c66c68','revision':'1',
  'step':'prepare-exit','workerBundle':'$BUNDLE','role':'exit',
  'phase':'$1','currentPort':22,'targetPort':41963}).encode()).decode())")
python3 -B -E -s "/opt/staging-test/$BUNDLE/ssh_port_job.py" \
  --state-dir /opt/state-test --request-base64 "$REQ"
echo "rc=$?"
EOF
chmod +x "$CONTEXT/run-worker.sh"
docker build -q -t "$IMAGE" "$CONTEXT" >/dev/null

run() { docker exec $NAME /opt/staging-test/run-worker.sh "$1" | tee -a "$2"; }

step "fresh container, baseline stock listener"
docker rm -f $NAME >/dev/null 2>&1 || true
docker run --privileged --cgroupns=host -d --name $NAME $IMAGE >/dev/null
sleep 12
B=$(docker exec $NAME python3 -c "print('a'*64)")
docker exec $NAME mkdir -p "/opt/staging-test/$B" /opt/state-test
docker cp "$WORKERS/." $NAME:/opt/staging-test/bundle-tmp
docker cp "$CONTEXT/run-worker.sh" $NAME:/opt/staging-test/run-worker.sh
docker exec $NAME sh -c "mv /opt/staging-test/bundle-tmp/* /opt/staging-test/$B/ && rmdir /opt/staging-test/bundle-tmp"
OUT="$EVIDENCE/matrix.txt"; : > "$OUT"

step "1. dual"
run dual "$OUT" | tee -a "$OUT"
docker exec $NAME python3 -c "
import socket
for p in (22, 41963):
    s = socket.socket(); s.settimeout(5)
    try: s.connect(('127.0.0.1', p)); assert s.recv(32).startswith(b'SSH-'), p
    finally: s.close()
print('dual: both ports serve ssh over IPv4')"

step "2. finalize + reboot keeps the reviewed port"
run finalize "$OUT"
docker restart $NAME >/dev/null; sleep 16
banner 41963
docker exec $NAME python3 -c "
import socket, time
deadline = time.time() + 20
while time.time() < deadline:
    s = socket.socket(); s.settimeout(4)
    try:
        s.connect(('127.0.0.1', 22)); raise SystemExit(1)
    except ConnectionRefusedError:
        print('finalize: old port refused as intended'); raise SystemExit(0)
    except Exception:
        pass
    finally:
        try: s.close()
        except Exception: pass
    time.sleep(2)
raise SystemExit(1)"

step "3. stolen reviewed port falls back to the stock port"
docker exec $NAME sh -c 'cat > /etc/systemd/system/port-thief.service <<EOF
[Unit]
Description=adversarial wildcard port thief
DefaultDependencies=no
Before=sockets.target ssh.socket amnezia-ssh-port-reconcile.service
[Service]
ExecStart=/usr/bin/python3 -c "import socket,time; s=socket.socket(); s.bind((\"0.0.0.0\",41963)); s.listen(5); time.sleep(600)"
[Install]
WantedBy=sysinit.target
EOF
systemctl daemon-reload && systemctl enable port-thief.service >/dev/null 2>&1'
docker restart $NAME >/dev/null; sleep 70
docker exec $NAME systemctl is-active --quiet port-thief.service
banner 22
docker exec $NAME systemctl disable --now port-thief.service >/dev/null 2>&1

step "4. corrupt intent restores the stock listener"
docker exec $NAME sh -c 'echo broken > /etc/amnezia/ssh-port-intent.json'
docker restart $NAME >/dev/null; sleep 20
banner 22

step "5. masked socket model is unmasked and enforced"
docker exec $NAME sh -c 'systemctl mask ssh.socket >/dev/null; printf "{\"fallback\":[22],\"ports\":[41963],\"version\":1}" > /etc/amnezia/ssh-port-intent.json'
docker restart $NAME >/dev/null; sleep 25
banner 41963
docker exec $NAME systemctl unmask ssh.socket >/dev/null 2>&1 || true

step "6. rollback leaves no trace"
run rollback "$OUT"
banner 22
docker exec $NAME sh -c '! ls /usr/local/sbin/amnezia-ssh-port-reconcile \
  /etc/amnezia/ssh-port-intent.json \
  /etc/systemd/system/amnezia-ssh-port-reconcile.service >/dev/null 2>&1 \
  && [ -z "$(ls /etc/systemd/system/ssh.socket.d/ /etc/ssh/sshd_config.d/ 2>/dev/null)" ] \
  && echo "rollback: no artifacts left"'

step "matrix complete"
echo "PASS: all six scenarios (transcript: $OUT)"
