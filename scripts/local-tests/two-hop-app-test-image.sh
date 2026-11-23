#!/usr/bin/env bash
# Runtime fixture, not a replacement application package.
set -euo pipefail
digest=$(sha256sum "${BASH_SOURCE[0]}" | cut -c1-16)
image="amnezia-two-hop-app-tests:$digest"
if docker image inspect "$image" >/dev/null 2>&1; then
    echo "$image"
    exit 0
fi
name="amnezia-app-image-$(python3 -c 'import uuid;print(uuid.uuid4().hex)')"
trap 'docker rm --force "$name" >/dev/null 2>&1 || true' EXIT
docker run --name "$name" --network bridge --cpus 2 --memory 4g --memory-swap 4g \
    --entrypoint bash amnezia-local-full-build -ec '
        export DEBIAN_FRONTEND=noninteractive
        apt-get update
        apt-get install -y --no-install-recommends systemd systemd-sysv systemd-resolved \
            dbus libnss-resolve sudo psmisc python3 iproute2 nftables iptables \
            ca-certificates procps libsecret-1-0 libxkbcommon-x11-0 libxcb-icccm4 \
            libxcb-image0 libxcb-keysyms1 libxcb-render-util0 libxcb-xinerama0 \
            libxcb-cursor0 libxcb-shape0 libxcb-xfixes0 libxcb-randr0 libgl1 libegl1 \
            libdbus-1-3 libfontconfig1 libglib2.0-0 libx11-xcb1 libopengl0 libbrotli1
        mkdir -p /usr/share/applications /usr/share/pixmaps
    ' >&2
docker commit --change 'ENTRYPOINT []' --change 'CMD ["/sbin/init"]' --change 'ENV container=docker' \
    --change 'STOPSIGNAL SIGRTMIN+3' "$name" "$image" >/dev/null
echo "$image"
