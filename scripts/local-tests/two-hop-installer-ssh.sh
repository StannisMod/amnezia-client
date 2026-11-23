#!/usr/bin/env bash
# Opt-in complete paired installer in disposable systemd/Docker hosts.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
volume=${AMNEZIA_LOCAL_FULL_BUILD_VOLUME:-amnezia-two-hop-full-build}
image=amnezia-two-hop-prerequisite-tests
entry_protocol=${1:-amnezia-wireguard}
exit_protocol=${2:-amnezia-wireguard}
missing_buildx=${AMNEZIA_TWO_HOP_INSTALL_MISSING_BUILDX:-0}
case "$missing_buildx" in 0|1) ;; *) exit 2 ;; esac
test $# -le 2
for protocol in "$entry_protocol" "$exit_protocol"; do
    case "$protocol" in amnezia-wireguard|amnezia-awg2) ;; *) exit 2 ;; esac
done
bash "$repo/scripts/local-tests/build-two-hop-image.sh" -t "$image" \
    -f "$repo/client/tests/two-hop/Dockerfile.prerequisites" "$repo/client/tests/two-hop"
hosts=()
resolver_id=""
network=bridge
cleanup() {
    for host in "${hosts[@]}"; do docker rm --force "$host" >/dev/null 2>&1 || true; done
    if [[ -n "$resolver_id" ]]; then docker rm --force "$resolver_id" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT
password=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
server_code=$(python3 - "$repo/client/tests/two-hop/runtime_acceptance.py" <<'PY'
import ast
import sys
from pathlib import Path
tree = ast.parse(Path(sys.argv[1]).read_text())
code = next(ast.literal_eval(node.value) for node in tree.body
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "SERVER" for t in node.targets))
print(code.replace("198.18.0.2", "0.0.0.0").replace("(udp,tcp,echo,private_echo)", "(udp,tcp)"))
PY
)
resolver_id=$(docker run --detach --network "$network" --cpus 1 --memory 128m --memory-swap 128m \
    --entrypoint python3 "$image" -c "$server_code")
resolver=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$resolver_id")
addresses=()
for role in entry exit; do
    host=$(docker run --detach --privileged --cgroupns private --network "$network" \
        --cpus 2 --memory 4g --memory-swap 4g --tmpfs /run --tmpfs /run/lock "$image")
    hosts+=("$host")
    docker exec -i "$host" sh -ec '
        count=0
        until systemctl show --property=Version >/dev/null 2>&1; do
            count=$((count + 1)); test "$count" -lt 150; sleep 0.2
        done
        # Only this disposable fixture: independent host and SSH identities.
        cat /proc/sys/kernel/random/uuid | tr -d "-" > /etc/machine-id
        rm -f /etc/ssh/ssh_host_*key /etc/ssh/ssh_host_*key.pub
        ssh-keygen -A
        mkdir -p /run/sshd /etc/ssh/sshd_config.d
        printf "PermitRootLogin yes\nPasswordAuthentication yes\n" > /etc/ssh/sshd_config.d/00-test.conf
        chpasswd
        systemctl restart ssh
    ' <<< "root:$password"
    if [[ "$missing_buildx" == 1 ]]; then
        docker exec "$host" sh -ec '
            apt-get remove -y docker-buildx
            if docker buildx version >/dev/null 2>&1; then exit 1; fi
        '
    fi
    addresses+=("$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$host")")
done
if ! docker run --rm --network "$network" --cpus 2 --memory 4g --memory-swap 4g \
    -e QT_QPA_PLATFORM=offscreen -e LANG=C.UTF-8 -e QTEST_FUNCTION_TIMEOUT=2100000 \
    -e AMNEZIA_TWO_HOP_INSTALL_ENTRY="${addresses[0]}" \
    -e AMNEZIA_TWO_HOP_INSTALL_EXIT="${addresses[1]}" \
    -e AMNEZIA_TWO_HOP_INSTALL_PASSWORD="$password" \
    -e AMNEZIA_TWO_HOP_INSTALL_RESOLVER="$resolver" \
    -e AMNEZIA_TWO_HOP_INSTALL_ENTRY_PROTOCOL="$entry_protocol" \
    -e AMNEZIA_TWO_HOP_INSTALL_EXIT_PROTOCOL="$exit_protocol" \
    -e AMNEZIA_TWO_HOP_INSTALL_LIFECYCLE="${AMNEZIA_TWO_HOP_INSTALL_LIFECYCLE:-0}" \
    --mount "type=volume,source=$volume,target=/work" \
    amnezia-local-full-build \
    /work/build/client/tests/test_two_hop_installer_ui installsPairThroughReviewedSsh; then
    for host in "${hosts[@]}"; do
        docker exec "$host" systemctl --failed --no-pager
        docker exec "$host" journalctl --no-pager -u 'amnezia-two-hop-prereq-*' -n 120 || true
        docker exec "$host" sh -ec '
            for unit in $(systemctl list-units --all --plain --no-legend "amnezia-two-hop-prereq-*" | awk "{print \$1}"); do
                systemctl show "$unit" --property=LoadState,ActiveState,SubState,Result,ExecMainStatus,CPUQuotaPerSecUSec,MemoryMax,MemorySwapMax,TimeoutStartUSec,RemainAfterExit
            done
        ' || true
        docker exec "$host" sh -ec '
            if test -d /opt/amnezia/two-hop; then
                find /opt/amnezia/two-hop -maxdepth 4 -type f \( -name image-job.json -o -name exit-identity-job.json -o -name exit-material-job.json \) -exec cat {} \;
                find /opt/amnezia/two-hop -maxdepth 3 -type d
                find /opt/amnezia/two-hop -maxdepth 5 -type f -path "*/gateway-runtime-state/status.json" -exec cat {} \;
            fi
            docker ps --format "{{.Names}} {{.Status}}"
            docker buildx ls || true
            docker info --format "{{.ServerVersion}} {{.Driver}}"
            for container in $(docker ps --filter label=org.amnezia.two-hop.pair --format "{{.ID}}"); do
                docker exec "$container" wg show all latest-handshakes || true
                docker exec "$container" wg show all endpoints || true
                docker exec "$container" ip -4 route show table all || true
                docker exec "$container" ip -4 rule show || true
                docker exec "$container" iptables -nvL || true
                docker exec -e TEST_RESOLVER="'"$resolver"'" "$container" python3 -I -c "
import os,sys
sys.path.insert(0,\"/opt/amnezia/two_hop\")
from health import egress_ready
print(\"fixture_dns_egress\",egress_ready(os.environ[\"TEST_RESOLVER\"]))
" || true
            done
        '
    done
    exit 1
fi
if [[ "$missing_buildx" == 1 ]]; then
    for host in "${hosts[@]}"; do
        docker exec "$host" docker buildx version
    done
fi
