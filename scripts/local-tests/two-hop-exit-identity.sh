#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
temporary=$(mktemp -d /tmp/opencode/two-hop-exit-identity.XXXXXXXX)
trap 'rm -f "$temporary/images.tar" "$temporary/context.tar.gz"; rmdir "$temporary"' EXIT
python3 "$repo/scripts/package-two-hop-runtime.py" \
    --repository "$repo" --output "$temporary/context.tar.gz"
docker image save --output "$temporary/images.tar" \
    amnezia-two-hop-runtime-tests amnezia-two-hop-server-runtime
docker run --rm --privileged --network none --cpus 2 --memory 4g --memory-swap 4g \
    --entrypoint /usr/local/bin/dind -e AMNEZIA_DISPOSABLE_NETWORK_TEST=1 \
    -e PYTHONDONTWRITEBYTECODE=1 \
    -e "AMNEZIA_TWO_HOP_TEST_EXIT_MATERIAL=${AMNEZIA_TWO_HOP_TEST_EXIT_MATERIAL:-wireguard}" \
    --mount "type=bind,source=$repo,target=/src,readonly" \
    --mount "type=bind,source=$temporary/images.tar,target=/fixture-images.tar,readonly" \
    --mount "type=bind,source=$temporary/context.tar.gz,target=/fixture-context.tar.gz,readonly" \
    amnezia-two-hop-runtime-tests python3 /src/client/tests/two-hop/exit_identity_acceptance.py
