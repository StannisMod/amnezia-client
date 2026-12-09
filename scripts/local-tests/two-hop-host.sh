#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
temporary=$(mktemp -d /tmp/opencode/two-hop-host.XXXXXXXX)
trap 'rm -f "$temporary/image.tar"; rmdir "$temporary"' EXIT
docker image save --output "$temporary/image.tar" amnezia-two-hop-runtime-tests amnezia-two-hop-server-runtime
docker run --rm --privileged --network none --cpus 2 --memory 4g --memory-swap 4g \
    --entrypoint python3 -e AMNEZIA_DISPOSABLE_NETWORK_TEST=1 \
    -e PYTHONDONTWRITEBYTECODE=1 \
    --mount "type=bind,source=$repo,target=/src,readonly" \
    --mount "type=bind,source=$temporary/image.tar,target=/fixture-image.tar,readonly" \
    amnezia-two-hop-runtime-tests /src/client/tests/two-hop/host_acceptance.py
