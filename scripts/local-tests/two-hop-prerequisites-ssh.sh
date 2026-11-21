#!/usr/bin/env bash
# Run after build-full.sh; use only a disposable SSH/systemd host.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
volume=${AMNEZIA_LOCAL_FULL_BUILD_VOLUME:-amnezia-two-hop-full-build}
image=amnezia-two-hop-prerequisite-tests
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
    printf "PermitRootLogin yes\nPasswordAuthentication yes\n" > /etc/ssh/sshd_config.d/00-test.conf
    chpasswd
    systemctl start ssh
    systemctl is-active ssh
    ss -lnt
    dpkg --remove docker-buildx
' <<< "root:$password"
if ! docker run --rm --network "container:$container_id" --cpus 2 --memory 4g --memory-swap 4g \
    -e AMNEZIA_TWO_HOP_PREREQUISITE_SSH_PORT=22 \
    -e AMNEZIA_TWO_HOP_PREREQUISITE_SSH_PASSWORD="$password" \
    --mount "type=volume,source=$volume,target=/work" \
    amnezia-local-full-build \
    /work/build/client/tests/test_two_hop_ssh_worker prerequisiteJobThroughReviewedSsh; then
    docker exec "$container_id" journalctl -u ssh --no-pager -n 40
    exit 1
fi
