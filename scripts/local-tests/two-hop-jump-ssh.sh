#!/usr/bin/env bash
# Run after build-fast.sh (default volume) or build-full.sh. Uses a disposable
# privileged container with TWO sshd instances sharing one network namespace:
# the systemd service on port 22 is the entry node and a manually spawned
# second sshd on port 2222 is the exit node. Verifies the full exit-via-entry
# jump mechanics of the reviewed SSH transport: identity discovery, auth,
# exec and SFTP ride the entry's forwarding channel, a forged pin is rejected
# before credentials are sent, the exit session survives the entry object's
# destruction, and the entry sshd's death cascades as a bounded failure.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
volume=${AMNEZIA_LOCAL_FULL_BUILD_VOLUME:-amnezia-local-full-build}
image=amnezia-two-hop-jump-tests
bash "$repo/scripts/local-tests/build-two-hop-image.sh" -t "$image" \
    -f "$repo/client/tests/two-hop/Dockerfile.prerequisites" "$repo/client/tests/two-hop"
container_id=""
cleanup() {
    if [[ -n "$container_id" ]]; then docker rm --force "$container_id" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT
container_id=$(docker run --detach --privileged --cgroupns private --network bridge \
    --cpus 2 --memory 4g --memory-swap 4g \
    --tmpfs /run --tmpfs /run/lock "$image")
password=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
docker exec -i "$container_id" sh -ec '
    until systemctl show --property=Version >/dev/null 2>&1; do sleep 0.2; done
    mkdir -p /run/sshd /etc/ssh/sshd_config.d
    printf "PermitRootLogin yes\nPasswordAuthentication yes\nAllowTcpForwarding yes\n" > /etc/ssh/sshd_config.d/00-test.conf
    chpasswd
    systemctl restart ssh
    systemctl is-active ssh
    /usr/sbin/sshd -p 2222
    ss -lnt
' <<< "root:$password"
if ! docker run --rm --network "container:$container_id" --cpus 2 --memory 4g \
    -e AMNEZIA_TWO_HOP_JUMP_ENTRY_PORT=22 \
    -e AMNEZIA_TWO_HOP_JUMP_EXIT_PORT=2222 \
    -e AMNEZIA_TWO_HOP_JUMP_CLOSED_PORT=9 \
    -e AMNEZIA_TWO_HOP_JUMP_PASSWORD="$password" \
    --mount "type=volume,source=$volume,target=/work" \
    amnezia-local-full-build \
    /work/build/client/tests/test_two_hop_ssh_worker jumpTransportThroughEntry; then
    docker exec "$container_id" journalctl -u ssh --no-pager -n 40
    exit 1
fi
