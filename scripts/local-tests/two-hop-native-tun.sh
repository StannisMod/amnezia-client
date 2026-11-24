#!/usr/bin/env bash
# Linux native owner-bound socket acceptance, not installed-app capture acceptance.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
docker run --rm --network none --cpus 2 --memory 4g --memory-swap 4g \
    --mount "type=bind,source=$repo,target=/src,readonly" \
    --mount type=volume,source=amnezia-local-full-build,target=/work,readonly \
    --mount type=volume,source=amnezia-two-hop-go-build,target=/build-cache \
    --mount type=volume,source=amnezia-two-hop-artifacts,target=/artifacts \
    -e GOMODCACHE=/work/go/modules -e GOCACHE=/build-cache \
    -e GOTOOLCHAIN=local -e GOTELEMETRY=off -e GOMAXPROCS=2 -e GOFLAGS=-p=2 \
    -e CGO_ENABLED=0 -w /src/native/routing golang:1.27.1 \
    sh -ec 'go test -mod=readonly -tags with_gvisor -c -o /artifacts/two-hop-native-tun.test ./desktop
go build -mod=readonly -tags with_gvisor -o /artifacts/two-hop-native-routing ./cmd/amnezia-routing'
image=$(bash "$repo/scripts/local-tests/two-hop-app-test-image.sh")
docker run --rm --init --privileged --network none --cpus 2 --memory 4g --memory-swap 4g \
    --entrypoint python3 -e AMNEZIA_DISPOSABLE_NETWORK_TEST=1 -e PYTHONDONTWRITEBYTECODE=1 \
    -e AMNEZIA_NATIVE_TUN_TEST_BINARY=/artifacts/two-hop-native-tun.test \
    -e AMNEZIA_NATIVE_TUN_HELPER=/artifacts/two-hop-native-routing \
    --mount "type=bind,source=$repo,target=/src,readonly" \
    --mount type=volume,source=amnezia-two-hop-artifacts,target=/artifacts,readonly \
    --mount "type=volume,source=${AMNEZIA_LOCAL_FULL_BUILD_VOLUME:-amnezia-two-hop-full-build},target=/work,readonly" \
    "$image" /src/client/tests/two-hop/openvpn_probe_acceptance.py
