#!/bin/sh
# Public, idempotent recipe. Run only by the bound root systemd prerequisite job.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
export DEBIAN_FRONTEND=noninteractive
test "$(id -u)" = 0
test "$(uname -s)" = Linux
test "$(uname -m)" = x86_64
test -d /run/systemd/system
test -f /sys/fs/cgroup/cgroup.controllers

tools_ready() {
    command -v python3 >/dev/null 2>&1 && command -v ip >/dev/null 2>&1 \
        && command -v iptables >/dev/null 2>&1 && command -v sudo >/dev/null 2>&1 \
        && command -v docker >/dev/null 2>&1 && docker buildx version >/dev/null 2>&1
}
if ! tools_ready; then
if command -v apt-get >/dev/null 2>&1; then
    apt-get -yq update
    apt-get -yq install python3 iproute2 iptables ca-certificates sudo kmod
    if ! command -v docker >/dev/null 2>&1; then
        apt-get -yq install docker.io
    fi
    if ! docker buildx version >/dev/null 2>&1; then
        if apt-cache show docker-buildx >/dev/null 2>&1; then
            apt-get -yq install docker-buildx
        else
            apt-get -yq install docker-buildx-plugin
        fi
    fi
elif command -v dnf >/dev/null 2>&1; then
    dnf -yq install python3 iproute iptables ca-certificates sudo kmod
    if ! command -v docker >/dev/null 2>&1; then dnf -yq install docker; fi
    if ! docker buildx version >/dev/null 2>&1; then dnf -yq install docker-buildx-plugin; fi
elif command -v yum >/dev/null 2>&1; then
    yum -yq install python3 iproute iptables ca-certificates sudo kmod
    if ! command -v docker >/dev/null 2>&1; then yum -yq install docker; fi
    if ! docker buildx version >/dev/null 2>&1; then yum -yq install docker-buildx-plugin; fi
elif command -v zypper >/dev/null 2>&1; then
    zypper -nq install python3 iproute2 iptables ca-certificates sudo kmod
    if ! command -v docker >/dev/null 2>&1; then zypper -nq install docker; fi
    if ! docker buildx version >/dev/null 2>&1; then zypper -nq install docker-buildx; fi
elif command -v pacman >/dev/null 2>&1; then
    pacman -S --needed --noconfirm python iproute2 iptables ca-certificates sudo kmod
    if ! command -v docker >/dev/null 2>&1; then pacman -S --needed --noconfirm docker; fi
    if ! docker buildx version >/dev/null 2>&1; then pacman -S --needed --noconfirm docker-buildx; fi
else
    exit 1
fi
fi

# Never substitute Podman for the inspected Docker runtime.
docker --version | grep -qi docker
systemctl enable --now docker
if ! test -c /dev/net/tun; then modprobe tun; fi
test -c /dev/net/tun
python3 -I -c 'import sys; assert sys.version_info >= (3, 8)'
docker info >/dev/null
docker buildx version >/dev/null
