#!/usr/bin/env bash
# Own disposable systemd/Docker hosts and isolated underlay; no host Docker socket mounts.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
docker image inspect amnezia-two-hop-systemd-tests >/dev/null
temporary=$(mktemp -d /tmp/opencode/two-hop-installed-pair.XXXXXXXX)
cleanup() {
    rm -f "$temporary/images.tar" "$temporary/context.tar.gz"
    rmdir "$temporary"
}
trap cleanup EXIT
python3 "$repo/scripts/package-two-hop-runtime.py" --repository "$repo" --output "$temporary/context.tar.gz"
docker image save --output "$temporary/images.tar" amnezia-two-hop-server-runtime
AMNEZIA_TWO_HOP_INSTALLED_PAIR_TEST=1 python3 \
    "$repo/client/tests/two-hop/installed_pair_acceptance.py" "$repo" "$temporary"
