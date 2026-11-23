#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
volume=${AMNEZIA_LOCAL_FULL_BUILD_VOLUME:-amnezia-two-hop-full-build}
AMNEZIA_LOCAL_FULL_BUILD_VOLUME="$volume" bash "$repo/scripts/local-tests/build-full.sh"
docker run --rm --network none --cpus 2 --memory 4g --memory-swap 4g \
    --mount "type=volume,source=$volume,target=/work" \
    --mount type=volume,source=amnezia-two-hop-ifw-build,target=/ifw,readonly \
    -e QT_QPA_PLATFORM=offscreen -e LANG=C.UTF-8 -e CMAKE_BUILD_PARALLEL_LEVEL=2 \
    -w /work/build amnezia-local-full-build bash -ec '
        test -x /ifw/build-ifw/bin/binarycreator
        cpack -G IFW -D QTIFWDIR=/ifw/build-ifw
        sha256sum AmneziaVPN_*_linux_x64.run
    '
