#!/usr/bin/env bash
# Offline, isolated settings; only the installed app performs import/persistence.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
volume=${AMNEZIA_LOCAL_FULL_BUILD_VOLUME:-amnezia-two-hop-full-build}
image=${AMNEZIA_CODEC_APP_IMAGE:?Set to the content-addressed IFW-installed image}
hash=$(docker image inspect --format '{{index .Config.Labels "org.amnezia.test-package-sha256"}}' "$image")
[[ "$hash" =~ ^[0-9a-f]{64}$ ]] || exit 2
echo "Installed package SHA-256: $hash"
flock -x /tmp/opencode/amnezia-two-hop-public-builder.lock \
docker run --rm --network none --cpus 2 --memory 4g --memory-swap 4g \
    --mount "type=volume,source=$volume,target=/work,readonly" \
    -e QT_QPA_PLATFORM=offscreen \
    -e QT_QPA_PLATFORM_PLUGIN_PATH=/opt/Qt/6.10.1/gcc_64/plugins/platforms \
    -e LANG=C.UTF-8 --entrypoint bash "$image" -ec '
        umask 077
        mkdir /run/codec-probe
        for phase in import reopen; do
            AMNEZIA_CODEC_PROBE_PHASE="$phase" \
            LD_PRELOAD=/work/build/client/tests/libinstalled_codec_probe.so \
                timeout 45 /opt/AmneziaVPN/bin/AmneziaVPN \
                >"/run/codec-probe/$phase.log" 2>&1 || {
                    # Never dump application logs or private profiles on failure.
                    echo "FAIL: installed codec phase $phase" >&2
                    exit 1
                }
            grep "PASS: installed" "/run/codec-probe/$phase.log"
        done
    '
