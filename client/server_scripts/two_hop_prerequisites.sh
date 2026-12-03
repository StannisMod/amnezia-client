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

# The runtime image build (Go toolchain in BuildKit) needs more memory than
# small VPS plans provide; 1 GiB hosts die mid-build without any swap. Add a
# bounded runtime swapfile only when the host has little RAM and no swap at
# all. Best effort: containerized VPS without swapon support must not fail
# prerequisites. Nothing is written to fstab: a reboot simply drops the file,
# and the next prerequisite run recreates it idempotently.
ensure_build_swap() {
    mem_kib=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
    swap_kib=$(awk '/^SwapTotal:/ {print $2}' /proc/meminfo)
    test "${swap_kib:-0}" -eq 0 || return 0
    test "${mem_kib:-0}" -lt 3145728 || return 0
    grep -q '^/var/lib/amnezia-build-swap ' /proc/swaps && return 0
    if test ! -f /var/lib/amnezia-build-swap; then
        free_kib=$(df -kP /var/lib | awk 'NR==2 {print $4}')
        # Keep at least 512 MiB free after creating the 2 GiB swapfile.
        test "${free_kib:-0}" -ge 2621440 || return 1
        dd if=/dev/zero of=/var/lib/amnezia-build-swap bs=1M count=2048 status=none || return 1
        chmod 600 /var/lib/amnezia-build-swap
        mkswap /var/lib/amnezia-build-swap >/dev/null || { rm -f /var/lib/amnezia-build-swap; return 1; }
    fi
    swapon /var/lib/amnezia-build-swap || return 1
    grep -q '^/var/lib/amnezia-build-swap ' /proc/swaps
}
ensure_build_swap || echo "amnezia-two-hop: build swap unavailable, continuing" >&2

# Never substitute Podman for the inspected Docker runtime.
docker --version | grep -qi docker
systemctl enable --now docker
if ! test -c /dev/net/tun; then modprobe tun; fi
test -c /dev/net/tun
python3 -I -c 'import sys; assert sys.version_info >= (3, 8)'
docker info >/dev/null
docker buildx version >/dev/null
