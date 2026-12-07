#!/usr/bin/env bash
# Pair DNS state acceptance: records, dnsmasq reconciliation, host toggle.
# No Docker-in-Docker, no network: DnsService is exercised against a PATH stub.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
docker run --rm --entrypoint /usr/bin/python3 --network none --cpus 2 --memory 1g --memory-swap 1g \
    -e PYTHONDONTWRITEBYTECODE=1 \
    --mount "type=bind,source=$repo,target=/src,readonly" \
    amnezia-two-hop-server-runtime /src/client/tests/two-hop/dns_service_acceptance.py
