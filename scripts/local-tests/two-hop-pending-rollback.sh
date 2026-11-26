#!/usr/bin/env bash
# Focused controller/real-SSH cancellation gate, not installed VPN/Internet proof.
set -euo pipefail
exec 9>/tmp/opencode/amnezia-two-hop-public-builder.lock
flock -x 9
image=amnezia-two-hop-prerequisite-tests
volume=${AMNEZIA_LOCAL_FULL_BUILD_VOLUME:-amnezia-two-hop-full-build}
cache=${AMNEZIA_TWO_HOP_INSTALL_BUILDER_CACHE:-amnezia-two-hop-public-cache-builder-v1}
[[ "$cache" =~ ^amnezia-two-hop-public-cache-[a-zA-Z0-9_-]+$ ]]
docker image inspect "$image" moby/buildkit:buildx-stable-1 >/dev/null
docker volume create "$cache" >/dev/null
id=$(python3 -c 'import uuid; print(uuid.uuid4().hex)')
hosts=()
stores=()
client=""
cleanup() {
    if [[ -n "$client" ]]; then docker rm -f "$client" >/dev/null 2>&1 || true; fi
    for host in "${hosts[@]}"; do docker rm -f "$host" >/dev/null 2>&1 || true; done
    for storage in "${stores[@]}"; do docker volume rm "$storage" >/dev/null 2>&1 || true; done
}
trap cleanup EXIT
password=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
addresses=()
for role in entry exit; do
    storage="amnezia-pending-rollback-$id-$role"
    docker volume create "$storage" >/dev/null
    stores+=("$storage")
    host=$(docker run -d --privileged --cgroupns private --network bridge \
        --cpus 2 --memory 4g --memory-swap 4g --tmpfs /run --tmpfs /run/lock \
        --mount "type=volume,source=$storage,target=/var/lib/docker" \
        --mount "type=volume,source=$cache,target=/var/lib/docker/volumes/buildx_buildkit_amnezia-two-hop-runtime-v10_state/_data" \
        --entrypoint bash "$image" -ec '
            python3 -c '"'"'import json; p="/etc/docker/daemon.json"; d=json.load(open(p)); d["storage-driver"]="overlay2"; open(p,"w").write(json.dumps(d))'"'"'
            exec /usr/local/bin/dind /sbin/init
        ')
    hosts+=("$host")
    docker exec -i "$host" bash -ec '
        for attempt in {1..150}; do
            if systemctl show --property=Version >/dev/null 2>&1 &&
               /usr/bin/docker info >/dev/null 2>&1; then break; fi
            sleep 0.2
        done
        /usr/bin/docker info >/dev/null
        cat /proc/sys/kernel/random/uuid | tr -d "-" > /etc/machine-id
        rm -f /etc/ssh/ssh_host_*key /etc/ssh/ssh_host_*key.pub
        ssh-keygen -A
        mkdir -p /run/sshd /etc/ssh/sshd_config.d
        printf "PermitRootLogin yes\nPasswordAuthentication yes\n" > /etc/ssh/sshd_config.d/00-test.conf
        chpasswd
        systemctl restart ssh
    ' <<< "root:$password"
    docker save moby/buildkit:buildx-stable-1 | docker exec -i "$host" /usr/bin/docker load >/dev/null
    addresses+=("$(docker inspect --format '{{(index .NetworkSettings.Networks "bridge").IPAddress}}' "$host")")
done
export AMNEZIA_TWO_HOP_ROLLBACK_ENTRY=${addresses[0]}
export AMNEZIA_TWO_HOP_ROLLBACK_EXIT=${addresses[1]}
export AMNEZIA_TWO_HOP_ROLLBACK_PASSWORD=$password
if [[ "${AMNEZIA_TWO_HOP_ROLLBACK_INSTALLED:-0}" == 1 ]]; then
    : "${AMNEZIA_TWO_HOP_ROLLBACK_CLIENT_IMAGE:?Provide the cached public pending-cancellation package image}"
    client=$(docker run -d --privileged --cgroupns private --network bridge \
        --cpus 2 --memory 4g --memory-swap 4g --tmpfs /run --tmpfs /run/lock \
        --mount "type=volume,source=$volume,target=/work" \
        -e QT_QPA_PLATFORM=offscreen -e LANG=C.UTF-8 -e QTEST_FUNCTION_TIMEOUT=1800000 \
        -e AMNEZIA_TWO_HOP_ROLLBACK_ENTRY -e AMNEZIA_TWO_HOP_ROLLBACK_EXIT \
        -e AMNEZIA_TWO_HOP_ROLLBACK_PASSWORD \
        --entrypoint /sbin/init "$AMNEZIA_TWO_HOP_ROLLBACK_CLIENT_IMAGE")
    docker exec "$client" bash -ec '
        for attempt in {1..150}; do
            if systemctl show --property=Version >/dev/null 2>&1; then break; fi
            sleep 0.2
        done
        systemctl start dbus systemd-resolved
        systemctl restart AmneziaVPN
        for attempt in {1..150}; do
            if test -S /var/run/amneziavpn/daemon.socket; then break; fi
            sleep 0.2
        done
        systemctl is-active --quiet AmneziaVPN
        test -S /var/run/amneziavpn/daemon.socket
    '
    docker exec "$client" /work/build/client/tests/test_two_hop_pending_installed_ui partialRollbackThroughReviewedSsh
    exit
fi
docker run --rm --network bridge --cpus 2 --memory 4g --memory-swap 4g \
    --mount "type=volume,source=$volume,target=/work" \
    -e QT_QPA_PLATFORM=offscreen -e LANG=C.UTF-8 -e QTEST_FUNCTION_TIMEOUT=1800000 \
    -e AMNEZIA_TWO_HOP_ROLLBACK_ENTRY -e AMNEZIA_TWO_HOP_ROLLBACK_EXIT \
    -e AMNEZIA_TWO_HOP_ROLLBACK_PASSWORD \
    amnezia-local-full-build /work/build/client/tests/test_two_hop_ssh_worker partialRollbackThroughReviewedSsh
