#!/usr/bin/env bash
# Disposable systemd PID 1 and Docker daemon; never connects to the host socket.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
image=amnezia-two-hop-systemd-tests
if ! docker image inspect "$image" >/dev/null 2>&1; then
    bash "$repo/scripts/local-tests/build-two-hop-image.sh" -t "$image" \
        -f "$repo/client/tests/two-hop/Dockerfile.systemd" "$repo/client/tests/two-hop"
fi
temporary=$(mktemp -d /tmp/opencode/two-hop-systemd.XXXXXXXX)
container=amnezia-two-hop-systemd-$(basename "$temporary")
container_id=""
cleanup() {
    if [[ -n "$container_id" ]]; then
        docker rm --force "$container_id" >/dev/null 2>&1 || true
    fi
    rm -f "$temporary/images.tar" "$temporary/context.tar.gz"
    rmdir "$temporary"
}
trap cleanup EXIT
python3 "$repo/scripts/package-two-hop-runtime.py" \
    --repository "$repo" --output "$temporary/context.tar.gz"
docker image save --output "$temporary/images.tar" \
    amnezia-two-hop-runtime-tests amnezia-two-hop-server-runtime
container_id=$(docker run --detach --name "$container" --privileged --cgroupns private --network none \
    --cpus 2 --memory 4g --memory-swap 4g --tmpfs /run --tmpfs /run/lock \
    -e AMNEZIA_DISPOSABLE_NETWORK_TEST=1 -e AMNEZIA_TWO_HOP_SYSTEMD_TEST=1 \
    --mount "type=bind,source=$repo,target=/src,readonly" \
    --mount "type=bind,source=$temporary/images.tar,target=/fixture-images.tar,readonly" \
    --mount "type=bind,source=$temporary/context.tar.gz,target=/fixture-context.tar.gz,readonly" \
    "$image")
docker exec "$container_id" python3 /src/client/tests/two-hop/exit_identity_acceptance.py
