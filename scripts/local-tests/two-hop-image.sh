#!/usr/bin/env bash
# Build exactly the public context embedded in the app, then exercise its own
# installed workers/helpers, not host-mounted native build artifacts.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
build_only=${AMNEZIA_TWO_HOP_IMAGE_BUILD_ONLY:-0}
case "$build_only" in
    0|1) ;;
    *) echo "AMNEZIA_TWO_HOP_IMAGE_BUILD_ONLY must be 0 or 1" >&2; exit 2 ;;
esac
temporary=$(mktemp -d /tmp/opencode/two-hop-image.XXXXXXXX)
trap 'rm -f "$temporary/context.tar.gz"; rmdir "$temporary"' EXIT
python3 "$repo/scripts/package-two-hop-runtime.py" \
    --repository "$repo" --output "$temporary/context.tar.gz"
digest=$(sha256sum "$temporary/context.tar.gz")
digest=${digest%% *}
bash "$repo/scripts/local-tests/build-two-hop-image.sh" \
    --label "org.amnezia.two-hop.source=$digest" \
    -t amnezia-two-hop-server-runtime - < "$temporary/context.tar.gz"
if [[ "$build_only" == 1 ]]; then
    exit 0 # Caller runs the focused installed-owner/runtime acceptance.
fi
docker run --rm --privileged --network none --cpus 2 --memory 4g --memory-swap 4g \
    --entrypoint python3 -e AMNEZIA_DISPOSABLE_NETWORK_TEST=1 \
    -e PYTHONDONTWRITEBYTECODE=1 \
    -e AMNEZIA_TWO_HOP_WORKER_DIR=/opt/amnezia/two_hop \
    -e AMNEZIA_TWO_HOP_HELPER_DIR=/usr/local/bin \
    --mount "type=bind,source=$repo,target=/src,readonly" \
    amnezia-two-hop-server-runtime /src/client/tests/two-hop/runtime_acceptance.py
