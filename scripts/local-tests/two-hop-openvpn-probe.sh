#!/usr/bin/env bash
# Real process-owned probe; no host network/process/service is used.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
image=$(bash "$repo/scripts/local-tests/two-hop-app-test-image.sh")
docker run --rm --privileged --network none --cpus 2 --memory 4g --memory-swap 4g \
    --entrypoint python3 -e AMNEZIA_DISPOSABLE_NETWORK_TEST=1 -e PYTHONDONTWRITEBYTECODE=1 \
    --mount "type=bind,source=$repo,target=/src,readonly" \
    --mount "type=volume,source=${AMNEZIA_LOCAL_FULL_BUILD_VOLUME:-amnezia-two-hop-full-build},target=/work,readonly" \
    "$image" /src/client/tests/two-hop/openvpn_probe_acceptance.py
