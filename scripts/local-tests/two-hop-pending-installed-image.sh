#!/usr/bin/env bash
# Public package image for the separate installed pending-cancellation gate.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
volume=${AMNEZIA_LOCAL_FULL_BUILD_VOLUME:-amnezia-two-hop-full-build}
package_directory=${AMNEZIA_TWO_HOP_INSTALL_PACKAGE_SUBDIR:-pending-cancel-package}
[[ "$package_directory" =~ ^[a-z0-9][a-z0-9-]*$ ]] || exit 2
base=$(bash "$repo/scripts/local-tests/two-hop-app-test-image.sh")
base_id=$(docker image inspect --format '{{.Id}}' "$base")
package_hash=$(docker run --rm --network none --cpus 1 --memory 128m \
    --mount "type=volume,source=$volume,target=/work,readonly" -e PACKAGE_DIRECTORY="$package_directory" --entrypoint bash "$base" -ec '
        packages=(/work/"$PACKAGE_DIRECTORY"/AmneziaVPN_*_linux_x64.run)
        test "${#packages[@]}" = 1
        sha256sum "${packages[0]}" | cut -d " " -f1
    ')
recipe=$(sha256sum "${BASH_SOURCE[0]}" | cut -d ' ' -f1)
key=$(printf '%s\n' "$base_id" "$package_hash" "$recipe" | sha256sum | cut -d ' ' -f1)
image="amnezia-two-hop-pending-installed:$key"
if docker image inspect "$image" >/dev/null 2>&1; then
    echo "CACHE HIT: public pending-cancellation package $package_hash" >&2
    echo "$image"
    exit
fi
name="amnezia-pending-package-$(python3 -c 'import uuid;print(uuid.uuid4().hex)')"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
docker run --name "$name" --network none --cpus 2 --memory 4g --memory-swap 4g \
    --mount "type=volume,source=$volume,target=/work,readonly" -e PACKAGE_DIRECTORY="$package_directory" --entrypoint bash "$base" -ec '
        packages=(/work/"$PACKAGE_DIRECTORY"/AmneziaVPN_*_linux_x64.run)
        test "${#packages[@]}" = 1
        "${packages[0]}" --root /opt/AmneziaVPN --accept-licenses --default-answer --confirm-command install
        test -x /opt/AmneziaVPN/bin/AmneziaVPN
    ' >&2
docker commit --change "LABEL org.amnezia.test-package-sha256=$package_hash" "$name" "$image" >/dev/null
echo "$image"
