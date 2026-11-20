#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
image=amnezia-two-hop-sftp-tests
if ! docker image inspect "$image" >/dev/null 2>&1; then
    bash "$repo/scripts/local-tests/build-two-hop-image.sh" -t "$image" \
        -f "$repo/client/tests/two-hop/Dockerfile.sftp" "$repo/client/tests/two-hop"
fi
docker run --rm --network none --cpus 2 --memory 4g --memory-swap 4g \
    -e AMNEZIA_DISPOSABLE_NETWORK_TEST=1 -e PYTHONDONTWRITEBYTECODE=1 \
    --mount "type=bind,source=$repo,target=/src,readonly" "$image" \
    sh -ec 'cmake -S /src/client/tests/privateSftp -B /build -G Ninja; cmake --build /build -j 2; python3 /src/client/tests/two-hop/private_sftp_acceptance.py'
