#!/usr/bin/env bash
# Cache only the public installed package, before any fixture credentials exist.
set -euo pipefail
repo=${AMNEZIA_TWO_HOP_INSTALL_REPO:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)}
volume=${AMNEZIA_LOCAL_FULL_BUILD_VOLUME:-amnezia-two-hop-full-build}
base=$(bash "$repo/scripts/local-tests/two-hop-app-test-image.sh")
base_id=$(docker image inspect --format '{{.Id}}' "$base")
package_hash=$(docker run --rm --network none --cpus 1 --memory 128m \
    --mount "type=volume,source=$volume,target=/work,readonly" \
    --entrypoint bash "$base" -ec '
        packages=(/work/build/AmneziaVPN_*_linux_x64.run)
        test "${#packages[@]}" = 1
        sha256sum "${packages[0]}" | cut -d " " -f1
    ')
key=$(printf '%s\n' "$base_id" "$package_hash" "$(sha256sum "${BASH_SOURCE[0]}")" | sha256sum | cut -d ' ' -f1)
image="amnezia-two-hop-installed-tests:$key"
if docker image inspect "$image" >/dev/null 2>&1; then
    echo "CACHE HIT: public installed package $package_hash" >&2
    echo "$image"
    exit
fi
name="amnezia-package-cache-$(python3 -c 'import uuid;print(uuid.uuid4().hex)')"
trap 'docker rm --force "$name" >/dev/null 2>&1 || true' EXIT
docker run --name "$name" --network none --cpus 2 --memory 4g --memory-swap 4g \
    --mount "type=volume,source=$volume,target=/work,readonly" \
    --entrypoint bash "$base" -ec '
        packages=(/work/build/AmneziaVPN_*_linux_x64.run)
        test "${#packages[@]}" = 1
        "${packages[0]}" --root /opt/AmneziaVPN --accept-licenses \
            --default-answer --confirm-command install
        test -x /opt/AmneziaVPN/bin/AmneziaVPN
    ' >&2
docker commit --change "LABEL org.amnezia.test-package-sha256=$package_hash" \
    "$name" "$image" >/dev/null
echo "$image"
