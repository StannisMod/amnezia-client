#!/usr/bin/env bash
# Opt-in complete paired installer in disposable systemd/Docker hosts.
set -euo pipefail
repo=${AMNEZIA_TWO_HOP_INSTALL_REPO:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)}
volume=${AMNEZIA_LOCAL_FULL_BUILD_VOLUME:-amnezia-two-hop-full-build}
image=amnezia-two-hop-prerequisite-tests
test_name=${AMNEZIA_TWO_HOP_INSTALL_TEST_BINARY:-test_two_hop_installer_ui}
case "$test_name" in test_two_hop_installer_ui|test_two_hop_installer_candidate) ;; *) exit 2 ;; esac
test_binary="/work/build/client/tests/$test_name"
entry_protocol=${1:-amnezia-wireguard}
exit_protocol=${2:-amnezia-wireguard}
missing_buildx=${AMNEZIA_TWO_HOP_INSTALL_MISSING_BUILDX:-0}
traffic=${AMNEZIA_TWO_HOP_INSTALL_TRAFFIC:-0}
cached_buildkit=${AMNEZIA_TWO_HOP_INSTALL_CACHED_BUILDKIT:-0}
runtime_cache=${AMNEZIA_TWO_HOP_INSTALL_RUNTIME_CACHE:-}
cold_bootstrap=${AMNEZIA_TWO_HOP_INSTALL_COLD_BOOTSTRAP:-0}
case "$cold_bootstrap" in
    0) ;;
    1) [[ "$cached_buildkit" == 0 && -z "$runtime_cache" ]] || exit 2 ;;
    *) exit 2 ;;
esac
cache_mount=()
builder_cache=${AMNEZIA_TWO_HOP_INSTALL_BUILDER_CACHE:-amnezia-two-hop-public-cache-builder-v1}
[[ "$builder_cache" =~ ^amnezia-two-hop-public-cache-[a-zA-Z0-9_-]+$ ]] || exit 2
# Public BuildKit state only, never a role's Docker data root or key jobs.
# Its daemon is stopped between ordered roles; serialize fixture invocations too.
mkdir -p /tmp/opencode
exec 9>/tmp/opencode/amnezia-two-hop-public-builder.lock
flock -x 9
builder_mount=()
if [[ "$cold_bootstrap" == 0 ]]; then
    docker volume create "$builder_cache" >/dev/null
    builder_mount=(--mount "type=volume,source=$builder_cache,target=/var/lib/docker/volumes/buildx_buildkit_amnezia-two-hop-runtime-v10_state/_data")
else
    echo "COLD RUNTIME BOOTSTRAP: separate fresh role Docker roots, no OCI/runtime/BuildKit preseed (OS prerequisites remain preinstalled)"
fi
if [[ -n "$runtime_cache" ]]; then
    [[ "$runtime_cache" =~ ^amnezia-two-hop-public-cache-[a-zA-Z0-9_-]+$ ]] || exit 2
    docker volume create "$runtime_cache" >/dev/null
    cache_mount=(--mount "type=volume,source=$runtime_cache,target=/opt/two-hop-public-build-cache")
fi
core=${AMNEZIA_TWO_HOP_INSTALL_CORE:-0}
app_device=${AMNEZIA_TWO_HOP_INSTALL_APP:-0}
split_flow=${AMNEZIA_TWO_HOP_INSTALL_SPLIT:-0}
domain_flow=${AMNEZIA_TWO_HOP_INSTALL_DOMAIN:-0}
app_scope=${AMNEZIA_TWO_HOP_INSTALL_SCOPE:-none}
helper_hang=${AMNEZIA_TWO_HOP_INSTALL_HELPER_HANG:-0}
users_flow=${AMNEZIA_TWO_HOP_INSTALL_USERS:-0}
large_flow=${AMNEZIA_TWO_HOP_INSTALL_LARGE_FLOW:-0}
service_crash=${AMNEZIA_TWO_HOP_INSTALL_SERVICE_CRASH:-0}
replacement=${AMNEZIA_TWO_HOP_INSTALL_REPLACE:-0}
localization=${AMNEZIA_TWO_HOP_INSTALL_LOCALIZATION:-0}
case "$localization" in
    0) ;;
    1) [[ "$app_device" == 1 ]] || exit 2 ;;
    *) exit 2 ;;
esac
diagnostic_faults=${AMNEZIA_TWO_HOP_INSTALL_DIAGNOSTIC_FAULTS:-0}
case "$diagnostic_faults" in
    0) ;;
    1) [[ "$app_device" == 1 && "$traffic" == 1 ]] || exit 2 ;;
    *) exit 2 ;;
esac
case "$replacement" in
    0) ;;
    1) test "$app_device" == 1; test "$traffic" == 1; test "$split_flow" == 1
       test "${AMNEZIA_TWO_HOP_INSTALL_LIFECYCLE:-0}" == 1 ;;
    *) exit 2 ;;
esac
cancel_after_preflight=${AMNEZIA_TWO_HOP_INSTALL_CANCEL_AFTER_PREFLIGHT:-0}
case "$cancel_after_preflight" in 0) ;; 1)
    test "${AMNEZIA_TWO_HOP_INSTALL_APP:-0}" == 1
    test "${AMNEZIA_TWO_HOP_INSTALL_TRAFFIC:-0}" == 0
    test "${AMNEZIA_TWO_HOP_INSTALL_LIFECYCLE:-0}" == 1
    ;; *) exit 2 ;; esac
# Foreign-chain replace: a stale pair directory, unit and docker volume are
# planted on the entry host before the install; the wizard must refuse the
# preflight naming the chain, accept the replace action, tear the leftovers
# down and finish the fresh install (measured user scenario 2026-12-22: the
# old flow offered only a pair-scoped cancel and looped on the refusal).
foreign_replace=${AMNEZIA_TWO_HOP_INSTALL_FOREIGN_REPLACE:-0}
foreign_id=11111111-2222-3333-4444-555555555555
case "$foreign_replace" in 0) ;; 1)
    test "${AMNEZIA_TWO_HOP_INSTALL_APP:-0}" == 0
    test "${AMNEZIA_TWO_HOP_INSTALL_TRAFFIC:-0}" == 0
    test "${AMNEZIA_TWO_HOP_INSTALL_LIFECYCLE:-0}" == 0
    test "${AMNEZIA_TWO_HOP_INSTALL_CANCEL_AFTER_PREFLIGHT:-0}" == 0
    ;; *) exit 2 ;; esac
case "$users_flow" in 0|1|2|3) ;; *) exit 2 ;; esac
for scenario in "$large_flow" "$service_crash"; do
    case "$scenario" in
        0) ;;
        1) test "$app_device" == 1; test "$traffic" == 1; test "$split_flow" == 1 ;;
        *) exit 2 ;;
    esac
done
if [[ "$users_flow" == 2 ]]; then
    test "$app_device" == 1 && test "$traffic" == 1 && test "$split_flow" == 1
    test "$entry_protocol" != amnezia-ssxray
fi
if [[ "$users_flow" == 3 ]]; then
    test "$app_device" == 1 && test "$traffic" == 1 && test "$split_flow" == 1
    test "$entry_protocol" == amnezia-ssxray
fi
entry_protection=${AMNEZIA_TWO_HOP_INSTALL_ENTRY_HEADER_PROTECTION:-0}
exit_protection=${AMNEZIA_TWO_HOP_INSTALL_EXIT_HEADER_PROTECTION:-0}
exit_transport=${AMNEZIA_TWO_HOP_INSTALL_EXIT_TRANSPORT:-udp}
entry_transport=${AMNEZIA_TWO_HOP_INSTALL_ENTRY_TRANSPORT:-udp}
if [[ "${AMNEZIA_TWO_HOP_INSTALL_PROCESS_CRASH:-0}" == 1
      && "${AMNEZIA_TWO_HOP_INSTALL_PROCESS_RELOAD:-0}" != 1 ]]; then
    echo "PROCESS_CRASH requires PROCESS_RELOAD=1; refusing an unexercised crash scenario" >&2
    exit 2
fi
if [[ "$entry_protocol" == amnezia-ssxray ]]; then
    entry_transport=${AMNEZIA_TWO_HOP_INSTALL_ENTRY_TRANSPORT:-tcp+udp}
    test "$entry_transport" == tcp+udp
fi
if [[ "$exit_protocol" == amnezia-ssxray ]]; then
    exit_transport=${AMNEZIA_TWO_HOP_INSTALL_EXIT_TRANSPORT:-tcp+udp}
    test "$exit_transport" == tcp+udp
fi
if [[ "$entry_protocol" == amnezia-xray ]]; then
    entry_transport=${AMNEZIA_TWO_HOP_INSTALL_ENTRY_TRANSPORT:-tcp}
    test "$entry_transport" == tcp
fi
if [[ "$exit_protocol" == amnezia-xray ]]; then
    exit_transport=${AMNEZIA_TWO_HOP_INSTALL_EXIT_TRANSPORT:-tcp}
    test "$exit_transport" == tcp
fi
case "$entry_transport" in udp|tcp) ;; tcp+udp) test "$entry_protocol" == amnezia-ssxray ;; *) exit 2 ;; esac
if [[ "$entry_transport" == tcp ]]; then [[ "$entry_protocol" == amnezia-openvpn || "$entry_protocol" == amnezia-xray ]]; fi
case "$exit_transport" in udp|tcp) ;; tcp+udp) test "$exit_protocol" == amnezia-ssxray ;; *) exit 2 ;; esac
if [[ "$exit_transport" == tcp ]]; then [[ "$exit_protocol" == amnezia-openvpn || "$exit_protocol" == amnezia-xray ]]; fi
case "$app_scope" in none) ;; include|exclude) test "$split_flow" == 1 ;; *) exit 2 ;; esac
case "$domain_flow" in 0) ;; 1) test "$split_flow" == 1 ;; *) exit 2 ;; esac
case "$split_flow" in 0) ;; 1) test "$app_device" == 1 ;; *) exit 2 ;; esac
case "$helper_hang" in 0) ;; 1) test "$app_device" == 1; test "$split_flow" == 1 ;; *) exit 2 ;; esac
case "$entry_protection" in 0) ;; 1) test "$entry_protocol" == amnezia-awg2 ;; *) exit 2 ;; esac
case "$exit_protection" in 0) ;; 1) test "$exit_protocol" == amnezia-awg2 ;; *) exit 2 ;; esac
case "$app_device" in
    0) ;;
    1) if [[ "$cancel_after_preflight" == 0 ]]; then test "$traffic" == 1; fi
       test "$core" == 0
       app_image=${AMNEZIA_TWO_HOP_INSTALL_APP_IMAGE:-}
       if [[ -n "$app_image" ]]; then
           [[ "$app_image" =~ ^amnezia-two-hop-pending-installed:[0-9a-f]{64}$ ]] || exit 2
           package_sha=$(docker image inspect --format '{{index .Config.Labels "org.amnezia.test-package-sha256"}}' "$app_image")
           [[ "$package_sha" =~ ^[0-9a-f]{64}$ ]] || exit 2
           echo "Selected public candidate package SHA256: $package_sha; driver: $test_name"
       else
           app_image=$(bash "$repo/scripts/local-tests/two-hop-installed-test-image.sh")
       fi ;;
    *) exit 2 ;;
esac
case "$core" in 0) ;; 1) test "$traffic" == 1; bash "$repo/scripts/local-tests/build-two-hop-core-test.sh" ;; *) exit 2 ;; esac
case "$cached_buildkit" in 0|1) ;; *) exit 2 ;; esac
case "$traffic" in 0|1) ;; *) exit 2 ;; esac
client_name="amnezia-installer-client-$(python3 -c 'import uuid;print(uuid.uuid4().hex)')"
case "$missing_buildx" in 0|1) ;; *) exit 2 ;; esac
test $# -le 2
case "$entry_protocol" in amnezia-wireguard|amnezia-awg2|amnezia-openvpn|amnezia-ssxray|amnezia-xray) ;; *) exit 2 ;; esac
case "$exit_protocol" in amnezia-wireguard|amnezia-awg2|amnezia-openvpn|amnezia-ssxray|amnezia-xray) ;; *) exit 2 ;; esac
bash "$repo/scripts/local-tests/build-two-hop-image.sh" -t "$image" \
    -f "$repo/client/tests/two-hop/Dockerfile.prerequisites" "$repo/client/tests/two-hop"
hosts=()
docker_volumes=()
resolver_id=""
dns_network=""
network=bridge
cleanup() {
    docker rm --force "$client_name" >/dev/null 2>&1 || true
    for host in "${hosts[@]}"; do docker rm --force "$host" >/dev/null 2>&1 || true; done
    for storage in "${docker_volumes[@]}"; do docker volume rm "$storage" >/dev/null 2>&1 || true; done
    if [[ -n "$resolver_id" ]]; then docker rm --force "$resolver_id" >/dev/null 2>&1 || true; fi
    if [[ -n "$dns_network" ]]; then docker network rm "$dns_network" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT
password=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
server_code=$(python3 - "$repo/client/tests/two-hop/runtime_acceptance.py" <<'PY'
import ast
import sys
from pathlib import Path
tree = ast.parse(Path(sys.argv[1]).read_text())
code = next(ast.literal_eval(node.value) for node in tree.body
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "SERVER" for t in node.targets))
print(code.replace("198.18.0.2", "0.0.0.0").replace("(udp,tcp,echo,private_echo)", "(udp,tcp)"))
PY
)
if [[ "$split_flow" == 1 ]]; then
    server_code+=$'\n'
    # Reachability identity, not a private profile or a fabricated health reply.
    server_code=${server_code/'threading.Event().wait()'/'
def source_echo(port):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(("0.0.0.0",port))
    observed=False
    while True:
        packet,peer=s.recvfrom(128)
        if port==23001 and not observed:
            observed=True
            print("fixture_domain_udp_received",flush=True)
        s.sendto(peer[0].encode()+b" "+packet,peer)
def source_tcp(port):
    s=socket.socket();s.bind(("0.0.0.0",port));s.listen()
    while True:
        c,peer=s.accept()
        with c:
            c.settimeout(2)
            try:
                packet=exact(c,32)
                c.sendall(peer[0].encode()+b" "+packet)
            except (OSError,EOFError):pass
for port in (23000,23001):
    threading.Thread(target=source_echo,args=(port,),daemon=True).start()
    threading.Thread(target=source_tcp,args=(port,),daemon=True).start()
threading.Event().wait()'}
fi
if [[ "$domain_flow" == 1 ]]; then
    domain_target=192.0.2.2
    if [[ "$entry_protocol" == amnezia-ssxray || "$exit_protocol" == amnezia-ssxray
          || "$entry_protocol" == amnezia-xray || "$exit_protocol" == amnezia-xray ]]; then
        domain_target=93.184.216.34
    fi
    domain_code=$(cat "$repo/client/tests/two-hop/installer_dns_fixture.py")
    domain_code+=$'\nroot_answer=answer\n'
    domain_code+="answer=lambda packet: domain_answer(packet,root_answer,\"$domain_target\")"
    domain_code+=$'\nfixture_answer=answer\nfixture_seen=set()\ndef answer(packet):\n    result=fixture_answer(packet)\n    category="fixture_dns_answered" if result is not None else "fixture_dns_unhandled"\n    if b"\\x03vpn\\x07fixture\\x04test\\0" in packet:\n        category+="_vpn"\n    if category not in fixture_seen:\n        fixture_seen.add(category)\n        print(category,flush=True)\n    return result\n'
    domain_code+=$'\nthreading.Event().wait()'
    server_code=${server_code/'threading.Event().wait()'/"$domain_code"}
fi
if [[ "$large_flow" == 1 ]]; then
    large_start=$(python3 - "$repo/client/tests/two-hop/installer_large_flow.py" <<'PY'
import ast,sys
from pathlib import Path
tree=ast.parse(Path(sys.argv[1]).read_text())
code=next(ast.literal_eval(node.value) for node in tree.body if isinstance(node,ast.Assign)
          and any(isinstance(target,ast.Name) and target.id=="SERVER" for target in node.targets))
print("exec("+repr(code)+",{})")
PY
)
    server_code=${server_code/'threading.Event().wait()'/"$large_start"$'\nthreading.Event().wait()'}
fi
resolver_id=$(docker run --detach --network "$network" --cpus 1 --memory 128m --memory-swap 128m \
    --cap-add NET_ADMIN \
    --entrypoint python3 "$image" -c "$server_code")
resolver=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$resolver_id")
if [[ "$traffic" == 1 ]]; then
    # Keep registry/SSH on the default bridge. DNS has a separate internal
    # benchmark underlay: no RFC1918 transit exceptions or host routes.
    octet=$(python3 -c 'import secrets;print(secrets.randbelow(250)+1)')
    dns_subnet="198.18.$octet.0/24"
    resolver="198.18.$octet.2"
    if [[ "$app_device" == 1 ]]; then
        # The production DNS validator reserves 198.18.0.0/15 for FakeIP.
        # TEST-NET is fixture-only, non-RFC1918, and outside managed pools.
        dns_subnet="192.0.2.0/24"
        resolver="192.0.2.2"
    fi
    dns_network=$(docker network create --internal --subnet "$dns_subnet" \
        "amnezia-installer-dns-${client_name##*-}")
    docker network connect --ip "$resolver" "$dns_network" "$resolver_id"
fi
resolver_underlay="$resolver"
if [[ "$traffic" == 1 && ( "$entry_protocol" == amnezia-ssxray || "$exit_protocol" == amnezia-ssxray
      || "$entry_protocol" == amnezia-xray || "$exit_protocol" == amnezia-xray ) ]]; then
    # Xray rejects TEST-NET proxy destinations. Keep TEST-NET as underlay,
    # but give this isolated controlled server a public-form target address.
    # This is fixture routing only, never evidence of Internet egress.
    resolver="93.184.216.34"
    docker exec "$resolver_id" ip address add "$resolver/32" dev lo
    # Wildcard UDP listeners otherwise reply from the TEST-NET interface
    # address, which connected DNS/echo sockets correctly reject.
    docker exec "$resolver_id" python3 -c '
import json,subprocess,sys
route=json.loads(subprocess.check_output(["ip","-j","route","get",sys.argv[1]]))[0]
subprocess.run(["ip","route","replace",sys.argv[2],"dev",route["dev"],"src",sys.argv[3]],check=True)
' "${resolver_underlay%.*}.1" "$dns_subnet" "$resolver"
fi
if [[ "$entry_protocol" == amnezia-xray || "$exit_protocol" == amnezia-xray ]]; then
    test "$traffic" == 1
    docker exec --detach -e AMNEZIA_DISPOSABLE_NETWORK_TEST=1 "$resolver_id" \
        python3 -c "$(cat "$repo/client/tests/two-hop/installer_reality_fixture.py")"
    docker exec "$resolver_id" python3 -c '
import socket,ssl,time
context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.check_hostname=False;context.verify_mode=ssl.CERT_NONE
context.set_alpn_protocols(["h2"])
for attempt in range(50):
    try:
        with socket.create_connection(("127.0.0.1",443),timeout=1) as connection:
            with context.wrap_socket(connection,server_hostname="reality.fixture.test") as tls:
                assert tls.version()=="TLSv1.3" and tls.selected_alpn_protocol()=="h2"
        print("PASS: controlled concurrent Reality TLS1.3/h2 target")
        break
    except OSError:
        if attempt==49:raise
        time.sleep(0.1)
'
fi
addresses=()
for role in entry exit; do
    # overlay2 needs a real backing filesystem, not the outer writable overlay.
    # Never persist a role's private Docker containers in the public cache.
    storage="amnezia-installer-storage-${client_name##*-}-$role"
    docker volume create "$storage" >/dev/null
    docker_volumes+=("$storage")
    host=$(docker run --detach --privileged --cgroupns private --network "$network" \
        --cpus 2 --memory 4g --memory-swap 4g --tmpfs /run --tmpfs /run/lock \
        --mount "type=volume,source=$storage,target=/var/lib/docker" \
        "${cache_mount[@]}" "${builder_mount[@]}" --entrypoint bash "$image" -ec '
            python3 -c '"'"'import json; p="/etc/docker/daemon.json"; d=json.load(open(p)); d["storage-driver"]="overlay2"; open(p,"w").write(json.dumps(d))'"'"'
            exec /usr/local/bin/dind /sbin/init
        ')
    hosts+=("$host")
    if [[ "$traffic" == 1 ]]; then
        docker network connect "$dns_network" "$host"
        if [[ "$resolver" != "$resolver_underlay" ]]; then
            docker exec "$host" ip route add "$resolver/32" via "$resolver_underlay"
        fi
    fi
    docker exec -i "$host" sh -ec '
        count=0
        until systemctl show --property=Version >/dev/null 2>&1; do
            count=$((count + 1)); test "$count" -lt 150; sleep 0.2
        done
        # Only this disposable fixture: independent host and SSH identities.
        cat /proc/sys/kernel/random/uuid | tr -d "-" > /etc/machine-id
        rm -f /etc/ssh/ssh_host_*key /etc/ssh/ssh_host_*key.pub
        ssh-keygen -A
        mkdir -p /run/sshd /etc/ssh/sshd_config.d
        printf "PermitRootLogin yes\nPasswordAuthentication yes\n" > /etc/ssh/sshd_config.d/00-test.conf
        install -m 600 /dev/null /run/two-hop-sshd.log
        printf "SSHD_OPTS=\"-E /run/two-hop-sshd.log\"\n" > /etc/default/ssh
        chpasswd
        systemctl restart ssh
    ' <<< "root:$password"
    if [[ "$traffic" == 1 ]]; then
        docker exec "$host" python3 -c '
import socket,sys,time
packet=b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01"
for attempt in range(20):
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            s.settimeout(1);s.sendto(packet,(sys.argv[1],53))
            assert s.recv(128)[:2]==packet[:2]
        print("PASS: disposable host reaches controlled benchmark DNS")
        break
    except OSError:
        if attempt==19:raise
        time.sleep(0.2)
' "$resolver"
    fi
    if [[ "$cold_bootstrap" == 1 ]]; then
        docker exec "$host" sh -ec '
            count=0
            until /usr/bin/docker info >/dev/null 2>&1; do
                count=$((count+1)); test "$count" -lt 150; sleep 0.2
            done
            test -z "$(/usr/bin/docker image ls --quiet)"
        '
        mounts=$(docker inspect --format '{{json .Mounts}}' "$host")
        python3 - "$mounts" "$storage" <<'PY'
import json,sys
mounts=json.loads(sys.argv[1])
assert any(row["Destination"]=="/var/lib/docker" and row.get("Name")==sys.argv[2] for row in mounts)
assert not any(row["Destination"].startswith("/var/lib/docker/volumes/")
               or row["Destination"]=="/opt/two-hop-public-build-cache" for row in mounts)
print("PASS: cold role has empty image store and no public OCI/BuildKit state mount")
PY
    fi
    if [[ "$cached_buildkit" == 1 ]]; then
        docker exec "$host" sh -ec '
            count=0
            until /usr/bin/docker info >/dev/null 2>&1; do
                count=$((count+1)); test "$count" -lt 150; sleep 0.2
            done
        '
        docker save moby/buildkit:buildx-stable-1 | docker exec -i "$host" /usr/bin/docker load
    fi
    # Disposable fixture only: preserve public build-command errors that the
    # production worker intentionally does not send through its receipt.
    docker exec -i "$host" sh -s <<'SH'
set -eu
test -x /usr/bin/docker
mkdir -p /run/two-hop-build-diagnostics
chmod 700 /run/two-hop-build-diagnostics
cat > /usr/local/bin/docker <<'WRAPPER'
#!/bin/bash
set -o pipefail
if [ "${1:-}" = buildx ] && [ "${2:-}" = build ]; then
    args=()
    for arg in "$@"; do
        if [ "$arg" != --quiet ]; then args+=("$arg"); fi
    done
    if mountpoint -q /opt/two-hop-public-build-cache; then
        # Only public runtime Docker builds pass this wrapper. Private key/
        # user generation uses separate network-none docker-run invocations.
        if [ -f /opt/two-hop-public-build-cache/index.json ]; then
            args+=(--cache-from type=local,src=/opt/two-hop-public-build-cache)
        fi
        if ! mountpoint -q /var/lib/docker/volumes/buildx_buildkit_amnezia-two-hop-runtime-v10_state/_data; then
            args+=(--cache-to type=local,dest=/opt/two-hop-public-build-cache,mode=max)
        fi
    fi
    /usr/bin/docker "${args[@]}" --progress=plain 2>&1 | tee -a /run/two-hop-build-diagnostics/buildx.stderr
    exit "${PIPESTATUS[0]}"
fi
if [ "${1:-}" = buildx ]; then
    exec /usr/bin/docker "$@" 2>>/run/two-hop-build-diagnostics/buildx.stderr
fi
exec /usr/bin/docker "$@"
WRAPPER
chmod 755 /usr/local/bin/docker
SH
    if [[ "$missing_buildx" == 1 ]]; then
        docker exec "$host" sh -ec '
            apt-get remove -y docker-buildx
            if docker buildx version >/dev/null 2>&1; then exit 1; fi
        '
    fi
    addresses+=("$(docker inspect --format '{{(index .NetworkSettings.Networks "bridge").IPAddress}}' "$host")")
done
run_client() {
local mode=()
local client_image=amnezia-local-full-build
if [[ "$app_device" == 1 ]]; then
    mode=(--detach --privileged --cgroupns private --tmpfs /run --tmpfs /run/lock --entrypoint /sbin/init)
    client_image=$app_image
fi
local command=("$test_binary" installsPairThroughReviewedSsh)
if [[ "$app_device" == 1 ]]; then command=(); fi
if [[ "$foreign_replace" == 1 ]]; then
    # Plant exactly what a stale foreign chain leaves on a node: its pair
    # directory with state, a leftover systemd unit and a docker volume.
    # The state root gets the real install's 0700 mode: the worker bundle
    # bootstrap enforces it, and the fixture must not plant a mode bug.
    docker exec "${hosts[0]}" sh -ec '
        install -d -m 700 /opt/amnezia/two-hop
        install -d -m 700 /opt/amnezia/two-hop/'"$foreign_id"'/state
        printf x > /opt/amnezia/two-hop/'"$foreign_id"'/owner.json
        printf "[Unit]\nDescription=stale foreign chain unit\n" > /etc/systemd/system/amnezia-two-hop-'"$foreign_id"'-entry.service
        systemctl daemon-reload
        docker volume create amnezia-two-hop-'"$foreign_id"'-entry-data >/dev/null
    '
fi
docker run --rm "${mode[@]}" --name "$client_name" --network "$network" --cpus 2 --memory 4g --memory-swap 4g \
    --tmpfs /run/two-hop-fixture:mode=0700 \
    -e QT_QPA_PLATFORM=offscreen -e LANG=C.UTF-8 -e QTEST_FUNCTION_TIMEOUT=2700000 \
    -e AMNEZIA_TWO_HOP_INSTALL_ENTRY="${addresses[0]}" \
    -e AMNEZIA_TWO_HOP_INSTALL_EXIT="${addresses[1]}" \
    -e AMNEZIA_TWO_HOP_INSTALL_PASSWORD="$password" \
    -e AMNEZIA_TWO_HOP_INSTALL_RESOLVER="$resolver" \
    -e AMNEZIA_TWO_HOP_INSTALL_ENTRY_PROTOCOL="$entry_protocol" \
    -e AMNEZIA_TWO_HOP_INSTALL_EXIT_PROTOCOL="$exit_protocol" \
    -e AMNEZIA_TWO_HOP_INSTALL_EXIT_TRANSPORT="$exit_transport" \
    -e AMNEZIA_TWO_HOP_INSTALL_ENTRY_TRANSPORT="$entry_transport" \
    -e AMNEZIA_TWO_HOP_INSTALL_LIFECYCLE="${AMNEZIA_TWO_HOP_INSTALL_LIFECYCLE:-0}" \
    -e AMNEZIA_TWO_HOP_INSTALL_TRAFFIC="$traffic" \
    -e AMNEZIA_TWO_HOP_INSTALL_APP="$app_device" \
    -e AMNEZIA_TWO_HOP_INSTALL_SPLIT="$split_flow" \
    -e AMNEZIA_TWO_HOP_INSTALL_DOMAIN="$domain_flow" \
    -e AMNEZIA_TWO_HOP_INSTALL_SCOPE="$app_scope" \
    -e AMNEZIA_TWO_HOP_INSTALL_HELPER_HANG="$helper_hang" \
    -e AMNEZIA_TWO_HOP_INSTALL_USERS="$users_flow" \
    -e AMNEZIA_TWO_HOP_INSTALL_LARGE_FLOW="$large_flow" \
    -e AMNEZIA_TWO_HOP_INSTALL_SERVICE_CRASH="$service_crash" \
    -e AMNEZIA_TWO_HOP_INSTALL_CANCEL_AFTER_PREFLIGHT="$cancel_after_preflight" \
    -e AMNEZIA_TWO_HOP_INSTALL_FOREIGN_REPLACE="$foreign_replace" \
    -e AMNEZIA_TWO_HOP_INSTALL_ENTRY_HEADER_PROTECTION="$entry_protection" \
    -e AMNEZIA_TWO_HOP_INSTALL_EXIT_HEADER_PROTECTION="$exit_protection" \
    -e AMNEZIA_TWO_HOP_INSTALL_PROCESS_RELOAD="${AMNEZIA_TWO_HOP_INSTALL_PROCESS_RELOAD:-0}" \
    -e AMNEZIA_TWO_HOP_INSTALL_REPLACE="$replacement" \
    -e AMNEZIA_TWO_HOP_INSTALL_DIAGNOSTIC_FAULTS="$diagnostic_faults" \
    -e AMNEZIA_TWO_HOP_INSTALL_PROCESS_CRASH="${AMNEZIA_TWO_HOP_INSTALL_PROCESS_CRASH:-0}" \
    --mount "type=volume,source=$volume,target=/work" \
    "$client_image" "${command[@]}"
if [[ "$foreign_replace" == 1 ]]; then
    # The stale chain's directory, unit and docker volume must be gone after
    # the replace action: the teardown receipt only completes on a verified
    # clean node, and this double-checks it from outside the client.
    docker exec "${hosts[0]}" sh -ec '
        test ! -e /opt/amnezia/two-hop/'"$foreign_id"'
        test ! -e /etc/systemd/system/amnezia-two-hop-'"$foreign_id"'-entry.service
        test -z "$(docker volume ls -q --filter name=amnezia-two-hop-'"$foreign_id"'-entry-data)"
    ' || { echo "FAIL: foreign chain leftovers survived the replace action"; return 1; }
    echo "PASS: foreign chain leftovers removed from the entry host by the replace action"
fi
if [[ "$app_device" == 1 ]]; then
    if [[ "$split_flow" == 1 ]]; then
        docker network connect "$dns_network" "$client_name"
        if [[ "$resolver" != "$resolver_underlay" ]]; then
            docker exec "$client_name" ip route add "$resolver/32" via "$resolver_underlay"
        fi
    fi
    docker exec "$client_name" bash -ec '
        count=0
        until systemctl show --property=Version >/dev/null 2>&1; do
            count=$((count+1)); test "$count" -lt 150; sleep 0.2
        done
        systemctl start dbus systemd-resolved
        if test "${AMNEZIA_TWO_HOP_INSTALL_SCOPE:-none}" != none; then
            install -d -m 700 /opt/two-hop-fixture
            cp "$(readlink -f "$(command -v python3)")" /opt/two-hop-fixture/direct-python
            chmod 700 /opt/two-hop-fixture/direct-python
            /opt/two-hop-fixture/direct-python -c \
                "import os,socket; assert os.readlink(\"/proc/self/exe\") == \"/opt/two-hop-fixture/direct-python\""
        fi
        if test "${AMNEZIA_TWO_HOP_INSTALL_SPLIT:-0}" = 1; then
            dns_link=$(ip -4 route get "$AMNEZIA_TWO_HOP_INSTALL_RESOLVER" |
                awk "{for(i=1;i<=NF;i++) if(\$i==\"dev\") {print \$(i+1); exit}}")
            test -n "$dns_link"
            resolvectl dns "$dns_link" "$AMNEZIA_TWO_HOP_INSTALL_RESOLVER"
            resolvectl domain "$dns_link" "~."
        fi
        mount --bind /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
        # Public package already installed in a content-addressed, clean layer.
        # All settings, SSH identities and private material remain per-run.
        systemctl daemon-reload
        systemctl restart AmneziaVPN
        count=0
        until test -S /var/run/amneziavpn/daemon.socket; do
            count=$((count+1)); test "$count" -lt 150; sleep 0.2
        done
    ' || return 1
    if [[ "$localization" == 1 ]]; then
        if ! timeout 90 docker exec \
            -e LD_PRELOAD=/work/build/client/tests/libtwo_hop_localization_probe.so \
            -e QT_QPA_PLATFORM_PLUGIN_PATH=/opt/Qt/6.10.1/gcc_64/plugins/platforms \
            "$client_name" /opt/AmneziaVPN/bin/AmneziaVPN; then
            docker exec "$client_name" touch /run/two-hop-fixture/client-failed || true
            return 1
        fi
        if ! docker exec "$client_name" test -f /run/two-hop-fixture/localization-extracted; then
            docker exec "$client_name" touch /run/two-hop-fixture/client-failed || true
            return 1
        fi
        if ! docker exec -e AMNEZIA_TWO_HOP_QM_DIR=/run/two-hop-fixture/localization-catalogs \
            "$client_name" "$test_binary" diagnosticQmlLoadsRealCatalog diagnosticQmlRetranslatesAndFallsBack; then
            docker exec "$client_name" touch /run/two-hop-fixture/client-failed || true
            return 1
        fi
        echo "PASS: all installed executable catalogs verified in production QML, including destructive warnings and diagnostic states"
    fi
    if ! docker exec "$client_name" "$test_binary" installsPairThroughReviewedSsh; then
        docker exec "$client_name" bash -c \
            'journalctl --no-pager -u AmneziaVPN | grep -F "Tunnel health failure:" | tail -20' || true
        docker exec "$client_name" touch /run/two-hop-fixture/client-failed || true
        return 1
    fi
fi
}
run_acceptance() {
    if [[ "$traffic" == 0 ]]; then run_client; return; fi
    run_client &
    client_pid=$!
    if [[ "$diagnostic_faults" == 1 ]]; then
        if ! python3 "$repo/client/tests/two-hop/installer_diagnostic_acceptance.py" \
            "$client_name" "${hosts[0]}" "${hosts[1]}"; then
            docker rm --force "$client_name" >/dev/null 2>&1 || true
            wait "$client_pid" || true
            return 1
        fi
    fi
    if [[ "$users_flow" == 2 || "$users_flow" == 3 ]]; then
        users_driver=installer_users_acceptance.py
        if [[ "$users_flow" == 3 ]]; then users_driver=installer_shared_users_acceptance.py; fi
        if ! python3 "$repo/client/tests/two-hop/$users_driver" \
            "$client_name" "${hosts[1]}" "$resolver"; then
            docker rm --force "$client_name" >/dev/null 2>&1 || true
            wait "$client_pid" || true
            return 1
        fi
    fi
    if ! python3 "$repo/client/tests/two-hop/installer_traffic_acceptance.py" \
        "$client_name" "${hosts[1]}" "$resolver" "${hosts[0]}"; then
        if [[ "$domain_flow" == 1 ]]; then
            docker logs "$resolver_id" 2>&1 | grep -E '^fixture_(dns_(answered|unhandled)(_vpn)?|domain_udp_received)$' || true
        fi
        if [[ "$app_device" == 1 ]]; then
            docker exec "$client_name" systemctl show AmneziaVPN \
                --property=LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,NRestarts,OOMPolicy || true
            docker exec "$client_name" bash -c \
                'journalctl --no-pager -u AmneziaVPN | grep -F "Tunnel health failure:" | tail -20' || true
        fi
        docker rm --force "$client_name" >/dev/null 2>&1 || true
        wait "$client_pid" || true
        return 1
    fi
    if [[ "$replacement" == 1 ]]; then
        if ! python3 "$repo/client/tests/two-hop/installer_replacement_acceptance.py" \
            "$client_name" "${hosts[1]}" "$resolver"; then
            docker rm --force "$client_name" >/dev/null 2>&1 || true
            wait "$client_pid" || true
            return 1
        fi
    fi
    wait "$client_pid"
}
if ! run_acceptance; then
    for host in "${hosts[@]}"; do
        docker exec "$host" python3 -I -c '
import json,pathlib
path=pathlib.Path("/run/two-hop-sshd.log")
raw=path.read_bytes()[-1048576:].decode("utf-8","replace").lower() if path.is_file() else ""
tags={"accepted":"accepted password","auth_failed":"failed password",
      "max_startups":"maxstartups","auth_limit":"maximum authentication",
      "penalty":"penalt","timeout":"timeout","reset":"reset",
      "preauth_close":"[preauth]"}
print("fixture SSH diagnostic counts "+json.dumps({key:raw.count(value) for key,value in tags.items()},sort_keys=True))
' || true
        docker exec "$host" systemctl --failed --no-pager
        docker exec "$host" journalctl --no-pager -u 'amnezia-two-hop-prereq-*' -n 120 || true
        docker exec "$host" sh -ec '
            for unit in $(systemctl list-units --all --plain --no-legend "amnezia-two-hop-prereq-*" | awk "{print \$1}"); do
                systemctl show "$unit" --property=LoadState,ActiveState,SubState,Result,ExecMainStatus,CPUQuotaPerSecUSec,MemoryMax,MemorySwapMax,TimeoutStartUSec,RemainAfterExit
            done
        ' || true
        docker exec "$host" sh -ec '
            if test -d /opt/amnezia/two-hop; then
                find /opt/amnezia/two-hop -maxdepth 4 -type f \( -name image-job.json -o -name exit-identity-job.json -o -name exit-material-job.json \) -exec cat {} \;
                find /opt/amnezia/two-hop -maxdepth 3 -type d
                find /opt/amnezia/two-hop -maxdepth 5 -type f -path "*/gateway-runtime-state/status.json" -exec cat {} \;
            fi
            docker ps --format "{{.Names}} {{.Status}}"
            docker buildx ls || true
            if test -f /run/two-hop-build-diagnostics/buildx.stderr; then
                tail -c 16384 /run/two-hop-build-diagnostics/buildx.stderr
            fi
            docker logs --tail 80 buildx_buildkit_amnezia-two-hop-runtime-v10 2>&1 || true
            docker info --format "{{.ServerVersion}} {{.Driver}}"
            # Runtime workers emit fixed failure categories, not private
            # profiles. Include stopped owners: ps-only hid restart failures.
            for container in $(docker ps -a --filter label=org.amnezia.two-hop.pair --format "{{.ID}}"); do
                docker inspect --format "{{.Name}} running={{.State.Running}} exit={{.State.ExitCode}} error={{.State.Error}}" "$container"
                docker logs --tail 30 "$container" 2>&1 || true
            done
            for container in $(docker ps --filter label=org.amnezia.two-hop.pair --format "{{.ID}}"); do
                docker exec "$container" wg show all latest-handshakes || true
                docker exec "$container" wg show all endpoints || true
                docker exec "$container" ip -4 route show table all || true
                docker exec "$container" ip -4 rule show || true
                docker exec "$container" iptables -nvL || true
                docker exec -e TEST_RESOLVER="'"$resolver"'" "$container" python3 -I -c "
import os,sys
sys.path.insert(0,\"/opt/amnezia/two_hop\")
from health import egress_ready
print(\"fixture_dns_egress\",egress_ready(os.environ[\"TEST_RESOLVER\"]))
" || true
            done
        '
    done
    exit 1
fi
if [[ "${AMNEZIA_TWO_HOP_INSTALL_LIFECYCLE:-0}" == 1 ]]; then
    if [[ "$cancel_after_preflight" == 1 ]]; then
        python3 "$repo/client/tests/two-hop/installer_unprepared_removed_acceptance.py" "${hosts[0]}" "${hosts[1]}"
    else
        python3 "$repo/client/tests/two-hop/installer_removed_acceptance.py" "${hosts[0]}" "${hosts[1]}"
    fi
fi
if [[ "$missing_buildx" == 1 ]]; then
    for host in "${hosts[@]}"; do
        docker exec "$host" docker buildx version
    done
fi
