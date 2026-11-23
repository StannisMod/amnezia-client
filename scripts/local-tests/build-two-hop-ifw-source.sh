#!/usr/bin/env bash
# Build standalone installer tools from fixed official release sources.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
qt_source=${AMNEZIA_STATIC_QT_SOURCE:-/tmp/opencode/two-hop-qt-static-source}
ifw_source=${AMNEZIA_IFW_SOURCE:-/tmp/opencode/two-hop-ifw-source}
test -f "$qt_source/qtbase-2ad23cd72d5f122f88ce95792a4323d639c27d25/configure"
test -f "$ifw_source/installer-framework-aac2cf9c93b80a0f5959ab6c8a00bc378c54fdec/INSTALL"
docker run --rm --network host --cpus 2 --memory 4g --memory-swap 4g \
    --mount "type=bind,source=$qt_source,target=/input/qt,readonly" \
    --mount "type=bind,source=$ifw_source,target=/input/ifw,readonly" \
    --mount type=volume,source=amnezia-two-hop-ifw-build,target=/work \
    -e CMAKE_BUILD_PARALLEL_LEVEL=2 -e CMAKE_PREFIX_PATH=/work/qt-static \
    amnezia-local-full-build bash -ec '
        export DEBIAN_FRONTEND=noninteractive
        apt-get update
        apt-get install -y --no-install-recommends zlib1g-dev liblzma-dev libbz2-dev
        mkdir -p /work/sources /work/build-base
        for source in /input/qt/* /input/ifw/*; do
            name=${source##*/}
            if ! test -d "/work/sources/$name"; then cp -a "$source" "/work/sources/$name"; fi
        done
        cd /work/build-base
        /work/sources/qtbase-2ad23cd72d5f122f88ce95792a4323d639c27d25/configure \
            -prefix /work/qt-static -release -static -accessibility \
            -qt-zlib -qt-libpng -qt-libjpeg -qt-pcre -no-glib -no-cups \
            -no-sql-sqlite -no-feature-gssapi -no-opengl -no-egl \
            -no-sm -no-icu -nomake examples -nomake tests -no-libudev \
            -bundled-xcb-xinput -qt-harfbuzz -qt-doubleconversion \
            -- -DCMAKE_CXX_COMPILER_LAUNCHER=ccache
        cmake --build . -j 2
        cmake --install .
        for item in \
            qt5compat:b2d590d595ae5fa2945f028bc7389e81309cf6c6 \
            qtdeclarative:1e6adc3d5f1f4cbbb77b41911395782dff43cccd \
            qttools:9e8f157b49c78c05abf8fa87da21e04cdf09780c; do
            module=${item%%:*}
            revision=${item#*:}
            options=()
            if test "$module" = qtdeclarative; then options+=(-DFEATURE_quick=OFF); fi
            if test "$module" = qttools; then
                options+=(-DFEATURE_designer=OFF -DFEATURE_assistant=OFF -DFEATURE_qdoc=OFF)
            fi
            cmake -S "/work/sources/$module-$revision" -B "/work/build-$module" -G Ninja \
                -DCMAKE_PREFIX_PATH=/work/qt-static -DCMAKE_INSTALL_PREFIX=/work/qt-static \
                -DCMAKE_BUILD_TYPE=Release -DQT_BUILD_TESTS=OFF -DQT_BUILD_EXAMPLES=OFF \
                -DCMAKE_CXX_COMPILER_LAUNCHER=ccache "${options[@]}"
            cmake --build "/work/build-$module" -j 2
            cmake --install "/work/build-$module"
        done
        mkdir -p /work/build-ifw
        cd /work/build-ifw
        /work/qt-static/bin/qmake \
            /work/sources/installer-framework-aac2cf9c93b80a0f5959ab6c8a00bc378c54fdec/installerfw.pro \
            CONFIG+=release
        make -j2
        test -x bin/binarycreator
        test -x bin/installerbase
        if ldd bin/installerbase | grep -E "libQt[56]"; then
            echo "FAIL: installerbase still depends on shared Qt" >&2
            exit 1
        fi
        echo "PASS: source-built static-Qt IFW installer tools"
    '
