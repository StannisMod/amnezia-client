# Amnezia two-hop foreign-chain teardown recipe.
#
# Generated per request by the client from this fixed template: the target
# list placeholder on the assignment line below is replaced with a
# space-separated list of pair ids that were validated as strict UUIDs
# client-side and enumerated by this very node's preflight probe. The
# systemd unit's request digest binds the exact recipe text, so a unit can
# never run anything the client did not review byte for byte.
#
# Runs as root inside a pinned oneshot systemd unit (same property set as
# the prerequisites unit). Every removed name is derived from a validated
# UUID - no globbing beyond the exact pair prefix - and the final block
# refuses to report success unless the node is actually clean, because
# preflight re-probes and refuses otherwise.
#
# What belongs to a pair <uuid> on a node (mirrors host_runtime naming):
#   containers  amnezia-two-hop-<uuid>-gateway/-entry/-exit
#               plus any container labeled org.amnezia.two-hop.pair=<uuid>
#   volume      amnezia-two-hop-<uuid>-entry-data
#   units       /etc/systemd/system/amnezia-two-hop-<uuid>-entry.service
#               /etc/systemd/system/amnezia-two-hop-<uuid>-exit.service
#   directory   /opt/amnezia/two-hop/<uuid>
# The export roots are shared by every two-hop chain on the node and belong
# to the chains being replaced, so they are cleared as well. Any container
# carrying the two-hop pair label without a directory also blocks a fresh
# install (the preflight probe refuses on it), so every one of them goes.
set -eu

targets="AMNEZIA_TWO_HOP_FOREIGN_TARGETS"

if command -v docker >/dev/null 2>&1; then
    have_docker=1
else
    # A node without docker cannot host two-hop containers; the prerequisites
    # job installs docker for the new chain right after this teardown.
    have_docker=0
fi

for target in $targets; do
    systemctl stop "amnezia-two-hop-$target-entry.service" \
                   "amnezia-two-hop-$target-exit.service" >/dev/null 2>&1 || true
    systemctl disable "amnezia-two-hop-$target-entry.service" \
                      "amnezia-two-hop-$target-exit.service" >/dev/null 2>&1 || true
    if [ "$have_docker" = 1 ]; then
        docker rm -f "amnezia-two-hop-$target-gateway" \
                     "amnezia-two-hop-$target-entry" \
                     "amnezia-two-hop-$target-exit" >/dev/null 2>&1 || true
        for id in $(docker ps -aq --filter "label=org.amnezia.two-hop.pair=$target" 2>/dev/null); do
            docker rm -f "$id" >/dev/null 2>&1 || true
        done
        docker volume rm "amnezia-two-hop-$target-entry-data" >/dev/null 2>&1 || true
    fi
    rm -rf "/opt/amnezia/two-hop/$target"
    rm -rf "/etc/systemd/system/amnezia-two-hop-$target-entry.service" \
           "/etc/systemd/system/amnezia-two-hop-$target-entry.service.d" \
           "/etc/systemd/system/amnezia-two-hop-$target-exit.service" \
           "/etc/systemd/system/amnezia-two-hop-$target-exit.service.d"
done

rm -rf /var/lib/amnezia-two-hop-exports \
       /var/lib/amnezia-two-hop-device-exports \
       /var/lib/amnezia-two-hop-user-exports

if [ "$have_docker" = 1 ]; then
    for id in $(docker ps -aq --filter "label=org.amnezia.two-hop.pair" 2>/dev/null); do
        docker rm -f "$id" >/dev/null 2>&1 || true
    done
fi

systemctl daemon-reload >/dev/null 2>&1 || true

# The state root must satisfy the worker bootstrap's private-directory
# contract (mode 0700, root-owned) even when the replaced chain was made by
# an older build or by hand with looser modes: the replace action must
# leave a node on which a fresh install can actually proceed.
if [ -d /opt/amnezia/two-hop ]; then
    chmod 700 /opt/amnezia/two-hop
fi

# Verification: this unit must not succeed unless the node is clean.
for target in $targets; do
    if [ -e "/opt/amnezia/two-hop/$target" ]; then exit 1; fi
    if [ -e "/etc/systemd/system/amnezia-two-hop-$target-entry.service" ]; then exit 1; fi
    if [ -e "/etc/systemd/system/amnezia-two-hop-$target-exit.service" ]; then exit 1; fi
    if [ "$have_docker" = 1 ]; then
        if docker ps -aq --filter "label=org.amnezia.two-hop.pair=$target" 2>/dev/null | grep -q .; then
            exit 1
        fi
        if docker volume inspect "amnezia-two-hop-$target-entry-data" >/dev/null 2>&1; then
            exit 1
        fi
    fi
done
if [ "$have_docker" = 1 ]; then
    if docker ps -aq --filter "label=org.amnezia.two-hop.pair" 2>/dev/null | grep -q .; then
        exit 1
    fi
fi
