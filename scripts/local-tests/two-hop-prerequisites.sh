#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
image=amnezia-two-hop-prerequisite-tests
bash "$repo/scripts/local-tests/build-two-hop-image.sh" -t "$image" \
    -f "$repo/client/tests/two-hop/Dockerfile.prerequisites" "$repo/client/tests/two-hop"
container_id=""
cleanup() {
    if [[ -n "$container_id" ]]; then docker rm --force "$container_id" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT
network=none
missing_package=0
if [[ "${1:-}" == "--missing-package" ]]; then
    network=bridge
    missing_package=1
elif [[ $# -ne 0 ]]; then
    exit 2
fi
container_id=$(docker run --detach --privileged --cgroupns private --network "$network" \
    --cpus 2 --memory 4g --memory-swap 4g --tmpfs /run --tmpfs /run/lock \
    -e AMNEZIA_TWO_HOP_PREREQUISITES_TEST=1 \
    -e AMNEZIA_TWO_HOP_MISSING_PACKAGE_TEST="$missing_package" \
    --mount "type=bind,source=$repo,target=/src,readonly" "$image")
docker exec "$container_id" python3 /src/client/tests/two-hop/prerequisites_acceptance.py
