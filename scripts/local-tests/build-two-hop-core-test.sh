#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
docker run --rm --network host --cpus 2 --memory 4g --memory-swap 4g \
    --mount "type=bind,source=$repo,target=/src,readonly" \
    --mount type=volume,source=amnezia-local-full-build,target=/work \
    --mount type=volume,source=amnezia-two-hop-go-build,target=/build-cache \
    --mount type=volume,source=amnezia-two-hop-artifacts,target=/artifacts \
    -e GOMODCACHE=/work/go/modules -e GOCACHE=/build-cache \
    -e GOTOOLCHAIN=local -e GOTELEMETRY=off -e GOMAXPROCS=2 -e GOFLAGS=-p=2 \
    -w /src/native/routing golang:1.27.1 sh -ec '
        CGO_ENABLED=0 go test -mod=readonly -tags with_gvisor -c \
            -o /artifacts/two-hop-core.test ./engine
    '
