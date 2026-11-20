#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
suite=${1:-all}
case "$suite" in all|qt|network|bridge) ;; *) echo 'Usage: two-hop.sh [all|qt|network|bridge]' >&2; exit 2 ;; esac
if [[ "$suite" == all || "$suite" == qt ]]; then
    image=amnezia-local-qt-tests
    if ! docker image inspect "$image" >/dev/null 2>&1; then
        bash "$repo/scripts/local-tests/build-two-hop-image.sh" -t "$image" -f "$repo/scripts/local-tests/Dockerfile.qt" "$repo/scripts/local-tests"
    fi
    docker run --rm --network none --cpus 2 --memory 4g --memory-swap 4g \
        --mount "type=bind,source=$repo,target=/src,readonly" "$image" \
        sh -ec 'PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s /src/client/tests/two-hop -p "test_*.py"; cmake -S /src/client/tests/two-hop -B /tmp/two-hop; cmake --build /tmp/two-hop -j 2; ctest --test-dir /tmp/two-hop --output-on-failure'
fi
if [[ "$suite" == all || "$suite" == network ]]; then
    image=amnezia-two-hop-network-tests
    if ! docker image inspect "$image" >/dev/null 2>&1; then
        bash "$repo/scripts/local-tests/build-two-hop-image.sh" -t "$image" -f "$repo/client/tests/two-hop/Dockerfile.network" "$repo/client/tests/two-hop"
    fi
    # All namespaces and veths live inside this disposable container. No host
    # network, host Docker socket, credentials or writable checkout is mounted.
    docker run --rm --privileged --network none --cpus 2 --memory 4g --memory-swap 4g --entrypoint python3 \
        -e AMNEZIA_DISPOSABLE_NETWORK_TEST=1 -e PYTHONDONTWRITEBYTECODE=1 \
        --mount "type=bind,source=$repo,target=/src,readonly" "$image" \
        /src/client/tests/two-hop/network_acceptance.py
fi
if [[ "$suite" == all || "$suite" == bridge ]]; then
    bash "$repo/scripts/local-tests/two-hop-bridge.sh"
fi
