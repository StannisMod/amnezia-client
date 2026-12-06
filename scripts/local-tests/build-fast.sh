#!/usr/bin/env bash
# Fast, SSD-friendly verification loop. Unlike build-full.sh this never wipes
# the source copy (hash-based incremental sync writes only changed files) and
# scales to the host instead of the 2-cpu/4g throttle. build-full.sh remains
# the clean-room check before pushes/releases.
#
# Modes:
#   build-fast.sh --qml        syntax-check QML + compile catalogs; no build tree
#   build-fast.sh [--no-tests] incremental ninja build (+ ctest unless skipped)
#
# Knobs: AMNEZIA_LOCAL_BUILD_JOBS (default 8), AMNEZIA_LOCAL_FULL_BUILD_VOLUME.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
mode=${1:-}
build_volume=${AMNEZIA_LOCAL_FULL_BUILD_VOLUME:-amnezia-local-full-build}
jobs=${AMNEZIA_LOCAL_BUILD_JOBS:-8}
docker info >/dev/null

if [[ "$mode" == --qml ]]; then
    docker run --rm --cpus 2 --memory 2g \
        --mount "type=bind,source=$repo,target=/src,readonly" \
        amnezia-local-full-build bash -ec '
            cd /src
            /opt/Qt/6.10.1/gcc_64/bin/qmllint -I client/ui/qml -I client/ui/qml/Modules \
                client/ui/qml/Pages2/PageSetupWizardTwoHop.qml \
                client/ui/qml/Pages2/PageSetupWizardTopology.qml \
                client/ui/qml/Pages2/PageSetupWizardViewConfig.qml \
                client/ui/qml/Pages2/PageShare.qml \
                client/ui/qml/Pages2/PageShareFullAccess.qml \
                client/ui/qml/Components/TwoHopHostFields.qml \
                client/ui/qml/Controls2/ProgressBarType.qml 2>&1 \
                | grep -v "implicitly defined\|unqualified access\|could not be resolved" || true
            tmp=$(mktemp -d)
            for ts in client/translations/*.ts; do
                /opt/Qt/6.10.1/gcc_64/bin/lrelease -silent "$ts" -qm "$tmp/$(basename "${ts%.ts}").qm"
            done
            echo "QML lint + lrelease: OK"
        '
    exit 0
fi

if [[ -n "$mode" && "$mode" != --no-tests ]]; then
    echo 'Usage: build-fast.sh [--qml|--no-tests]' >&2
    exit 2
fi
run_tests=true
[[ "$mode" == --no-tests ]] && run_tests=false

docker run --rm --network host --cpus "$jobs" --memory 12g --memory-swap 12g \
    -e CONAN_HOME=/work/conan -e GOMODCACHE=/work/go/modules \
    -e GOCACHE=/work/go/build-cache -e CCACHE_DIR=/work/ccache \
    -e LANG=C.UTF-8 -e LC_ALL=C.UTF-8 \
    -e CMAKE_BUILD_PARALLEL_LEVEL="$jobs" -e GOMAXPROCS=4 -e GOFLAGS=-p=2 \
    -e AMNEZIA_FAST_JOBS="$jobs" -e AMNEZIA_FAST_TESTS="$run_tests" \
    --mount "type=bind,source=$repo,target=/src,readonly" \
    --mount "type=volume,source=$build_volume,target=/work" \
    amnezia-local-full-build bash -ec '
        python3 /src/scripts/local-tests/sync-source.py \
            --source /src --dest /work/src --manifest /work/source-content-manifest.json
        # .git in the build tree is a stub maintained by build-full.sh; leave it.
        conan profile detect --force >/dev/null
        grep -q "tools.build:jobs" /work/conan/profiles/default \
            || printf "\n[conf]\ntools.build:jobs=%s\n" "$AMNEZIA_FAST_JOBS" >> /work/conan/profiles/default
        cmake -S /work/src -B /work/build -G Ninja -DCMAKE_BUILD_TYPE=Release \
            -DAMNEZIA_BUILD_TESTS=ON -DCMAKE_CXX_COMPILER_LAUNCHER=ccache >/dev/null
        cmake --build /work/build -j "$AMNEZIA_FAST_JOBS"
        if [ "$AMNEZIA_FAST_TESTS" = true ]; then
            ctest --test-dir /work/build/client/tests --output-on-failure --timeout 120
        fi
    '
