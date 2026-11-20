#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
temporary=$(mktemp -d /tmp/opencode/two-hop-image-job.XXXXXXXX)
trap 'rm -f "$temporary/images.tar"; rmdir "$temporary"' EXIT
docker image save --output "$temporary/images.tar" \
    amnezia-two-hop-runtime-tests moby/buildkit:buildx-stable-1
docker run --rm --privileged --network none --cpus 2 --memory 4g --memory-swap 4g \
    --entrypoint /usr/local/bin/dind -e AMNEZIA_DISPOSABLE_NETWORK_TEST=1 \
    -e PYTHONDONTWRITEBYTECODE=1 \
    --mount "type=bind,source=$repo,target=/src,readonly" \
    --mount "type=bind,source=$temporary/images.tar,target=/fixture-images.tar,readonly" \
    amnezia-two-hop-runtime-tests python3 /src/client/tests/two-hop/image_job_acceptance.py
