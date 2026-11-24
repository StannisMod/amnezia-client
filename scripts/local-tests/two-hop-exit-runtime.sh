#!/usr/bin/env bash
# Real first leg, image-installed exit owner, native health and separate WAN peer.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
docker run --rm --privileged --network none --cpus 2 --memory 4g --memory-swap 4g \
    --entrypoint python3 -e AMNEZIA_DISPOSABLE_NETWORK_TEST=1 \
    -e PYTHONDONTWRITEBYTECODE=1 -e AMNEZIA_TWO_HOP_REAL_ENTRY=1 \
    -e AMNEZIA_TWO_HOP_EXIT_RUNTIME=1 \
    -e "AMNEZIA_TWO_HOP_TEST_PROTOCOLS=${AMNEZIA_TWO_HOP_TEST_PROTOCOLS:-amnezia-awg2,amnezia-wireguard}" \
    -e "AMNEZIA_TWO_HOP_TEST_OPENVPN_TRANSPORT=${AMNEZIA_TWO_HOP_TEST_OPENVPN_TRANSPORT:-udp}" \
    -e "AMNEZIA_TWO_HOP_TEST_ENTRY_PROTOCOL=${AMNEZIA_TWO_HOP_TEST_ENTRY_PROTOCOL:-amnezia-wireguard}" \
    -e "AMNEZIA_TWO_HOP_TEST_ENTRY_TRANSPORT=${AMNEZIA_TWO_HOP_TEST_ENTRY_TRANSPORT:-udp}" \
    -e "AMNEZIA_TWO_HOP_WORKER_DIR=${AMNEZIA_TWO_HOP_WORKER_DIR:-/opt/amnezia/two_hop}" \
    -e AMNEZIA_TWO_HOP_HELPER_DIR=/usr/local/bin \
    --mount "type=bind,source=$repo,target=/src,readonly" \
    amnezia-two-hop-server-runtime /src/client/tests/two-hop/runtime_acceptance.py
