#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
image=amnezia-two-hop-network-tests
if ! docker image inspect "$image" >/dev/null 2>&1; then
    bash "$repo/scripts/local-tests/build-two-hop-image.sh" -t "$image" \
        -f "$repo/client/tests/two-hop/Dockerfile.network" "$repo/client/tests/two-hop"
fi
# Reuse the existing public Go module cache, but keep build products and the
# executable in dedicated volumes. No source write or host network alteration.
docker run --rm --network host --cpus 2 --memory 4g --memory-swap 4g \
    --mount "type=bind,source=$repo,target=/src,readonly" \
    --mount type=volume,source=amnezia-local-full-build,target=/work \
    --mount type=volume,source=amnezia-two-hop-go-build,target=/build-cache \
    --mount type=volume,source=amnezia-two-hop-artifacts,target=/artifacts \
    -e GOMODCACHE=/work/go/modules -e GOCACHE=/build-cache \
    -e GOTOOLCHAIN=local -e GOTELEMETRY=off \
    -e GOMAXPROCS=2 -e GOFLAGS=-p=2 \
    -w /src/native/routing golang:1.27.1 sh -ec '
        go test -mod=readonly -tags with_gvisor -race ./serverbridge ./twohophealth ./cmd/amnezia-two-hop-bridge
        CGO_ENABLED=0 go build -mod=readonly -tags with_gvisor -o /artifacts/amnezia-two-hop-bridge ./cmd/amnezia-two-hop-bridge
    '
docker run --rm --privileged --network none --cpus 2 --memory 4g --memory-swap 4g --entrypoint python3 \
    -e AMNEZIA_DISPOSABLE_NETWORK_TEST=1 -e PYTHONDONTWRITEBYTECODE=1 \
    --mount "type=bind,source=$repo,target=/src,readonly" \
    --mount type=volume,source=amnezia-two-hop-artifacts,target=/artifacts,readonly \
    "$image" /src/client/tests/two-hop/bridge_acceptance.py
