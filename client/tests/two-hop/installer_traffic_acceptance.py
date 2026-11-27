#!/usr/bin/env python3
"""Native transport from an app-saved profile; not app Connected/Internet evidence."""
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from runtime_acceptance import CLIENT_HEALTH


def call(args, data=None, check=True):
    result = subprocess.run(["docker", *args], input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=20)
    if check and result.returncode:
        # Commands/output may include private profiles. Report neither.
        raise RuntimeError("installer_traffic_docker_" + args[0] + "_failed")
    return result


def wait(predicate, category, seconds=90):
    deadline = time.monotonic() + seconds
    while not predicate():
        if time.monotonic() >= deadline:
            raise RuntimeError(category)
        time.sleep(0.3)


def wait_for_profile(client):
    seen_client = False
    def profile_ready():
        nonlocal seen_client
        if os.environ.get("AMNEZIA_TWO_HOP_INSTALL_APP") == "1":
            if call(["exec", client, "test", "-f", "/run/two-hop-fixture/client-failed"],
                    check=False).returncode == 0:
                raise RuntimeError("installed_app_client_failed")
        if call(["exec", client, "test", "-f", "/run/two-hop-fixture/profile.json"],
                check=False).returncode == 0:
            return True
        state = call(["inspect", "--format", "{{.State.Running}}", client], check=False)
        # The shell starts docker run concurrently, so allow its initial creation.
        if seen_client and (state.returncode != 0 or state.stdout.strip() != b"true"):
            raise RuntimeError("installer_client_stopped_before_profile")
        seen_client = seen_client or (state.returncode == 0 and state.stdout.strip() == b"true")
        return False
    wait(profile_ready, "installer_profile_timeout", 1800)


def main():
    client, exit_host, resolver = sys.argv[1:4]
    entry_host = sys.argv[4] if len(sys.argv) == 5 else None
    wait_for_profile(client)
    saved = json.loads(call(["exec", client, "cat", "/run/two-hop-fixture/profile.json"]).stdout)
    container, = saved["containers"]
    protocol = container["container"]
    health = container["twoHopHealth"]
    if os.environ.get("AMNEZIA_TWO_HOP_INSTALL_APP") == "1":
        assert protocol in ("amnezia-wireguard", "amnezia-awg2", "amnezia-openvpn", "amnezia-ssxray", "amnezia-xray")
        app_acceptance(client, exit_host, health, resolver, entry_host)
        return
    assert protocol in ("amnezia-wireguard", "amnezia-awg2")
    native = json.loads(container["wireguard" if protocol == "amnezia-wireguard" else "awg"]["last_config"])
    profile = native["config"]
    core = os.environ.get("AMNEZIA_TWO_HOP_INSTALL_CORE") == "1"
    # Match existing installed-pair fixture: separate device, no shared host
    # network/socket and no synthetic first-leg ingress.
    device = call(["run", "--detach", "--network", "bridge", "--cpus", "0.25",
                   "--memory", "256m", "--memory-swap", "256m", "--cap-drop", "ALL",
                   "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun",
                   *(["--mount", "type=volume,source=amnezia-two-hop-artifacts,target=/artifacts,readonly"] if core else []),
                   "--entrypoint", "sleep", "amnezia-two-hop-server-runtime", "infinity"]).stdout.decode().strip()
    try:
        clean = "\n".join(line for line in profile.splitlines()
                          if not line.startswith(("Address =", "MTU =", "DNS ="))) + "\n"
        call(["exec", "-i", device, "python3", "-c",
              "import os,sys;os.makedirs('/run/device',mode=0o700);"
              "fd=os.open('/run/device/native.conf',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);"
              "os.write(fd,sys.stdin.buffer.read());os.close(fd)"], clean.encode())
        tool = "wg" if protocol == "amnezia-wireguard" else "awg"
        def core_probe(ready):
            result = call(["exec", "-e", "AMNEZIA_INSTALLED_CORE_PROFILE=/run/device/core.json",
                           "-e", "AMNEZIA_INSTALLED_CORE_READY=" + ("1" if ready else "0"),
                           device, "/artifacts/two-hop-core.test",
                           "-test.run=^TestInstalledTwoHopHealthUsesSelectedCore$", "-test.v"], check=False)
            if (result.returncode != 0
                    or b"--- PASS: TestInstalledTwoHopHealthUsesSelectedCore" not in result.stdout
                    or b"--- SKIP:" in result.stdout):
                return False
            return True
        def require_core(ready):
            if ready:
                wait(lambda: core_probe(True), "installed_production_core_readiness_timeout")
            elif not core_probe(False):
                raise RuntimeError("installed_production_core_failure_not_rejected")
            print("PASS: production routed core readiness=" + str(ready) + ", zero DIRECT calls", flush=True)
        if core:
            prepared = saved["__fixtureConnection"]
            # The routing choice is explicit fixture policy, not VpnConnection's
            # live split-policy/IPC path. Transport fields are entirely Qt-produced.
            prepared["sing_box_routing"] = {"version": 1, "default": "direct", "rules": []}
            prepared["sing_box_dns_path"] = "vpn"
            fixture = {"profile": prepared,
                       "pair": health["pairId"], "address": health["address"] + ":" + str(health["port"]),
                       "pin": health["publicKey"]}
            call(["exec", "-i", device, "python3", "-c",
                  "import os,sys;fd=os.open('/run/device/core.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);"
                  "os.write(fd,sys.stdin.buffer.read());os.close(fd)"], json.dumps(fixture).encode())
            require_core(True)
        binary = "wireguard-go" if tool == "wg" else "amneziawg-go"
        call(["exec", "--detach", device, binary, "-f", "device"])
        wait(lambda: call(["exec", device, "ip", "link", "show", "device"],
                          check=False).returncode == 0, "installer_device_start_timeout")
        call(["exec", device, tool, "setconf", "device", "/run/device/native.conf"])
        call(["exec", device, "ip", "addr", "add", native["client_ip"], "dev", "device"])
        call(["exec", device, "ip", "link", "set", "device", "mtu", "1280", "up"])
        for destination in (resolver, health["address"]):
            call(["exec", device, "ip", "route", "replace", destination + "/32", "dev", "device"])
        # Reuse independent public-pin verifier, binding the actual installed pair.
        verifier = CLIENT_HEALTH.replace("11223344-5566-7788-9900-aabbccddeeff", health["pairId"])
        verifier = verifier.replace('("172.30.255.1",62001)', repr((health["address"], health["port"])))
        probe = ["exec", device, "python3", "-c", verifier, "1", health["publicKey"]]
        wait(lambda: call(probe, check=False).returncode == 0, "installer_signed_device_path_timeout")
        dns = ["exec", device, "python3", "-I", "-c",
               "import sys;sys.path.insert(0,'/opt/amnezia/two_hop');"
               "from health import egress_ready;assert egress_ready(sys.argv[1])", resolver]
        wait(lambda: call(dns, check=False).returncode == 0, "installer_device_dns_timeout")
        unit = "amnezia-two-hop-" + health["pairId"] + "-exit.service"
        name = "amnezia-two-hop-" + health["pairId"] + "-exit"
        call(["exec", exit_host, "systemctl", "stop", unit])
        call(["exec", exit_host, "docker", "kill", name])
        time.sleep(6)
        assert call(probe, check=False).returncode != 0, "exit_loss_still_ready"
        assert call(dns, check=False).returncode != 0, "exit_loss_dns_direct_fallback"
        if core:
            require_core(False)
        call(["exec", exit_host, "systemctl", "start", unit])
        if core:
            require_core(True)
        wait(lambda: call(probe, check=False).returncode == 0, "installer_device_path_recovery_timeout")
        wait(lambda: call(dns, check=False).returncode == 0, "installer_device_dns_recovery_timeout")
        call(["exec", client, "touch", "/run/two-hop-fixture/traffic-passed"])
        print("PASS: app-saved native profile, real first leg, pinned exit challenge,"
              " controlled UDP/TCP DNS, exit-loss rejection and recovery"
              " (not app Connected/Internet acceptance)", flush=True)
    finally:
        call(["rm", "--force", device], check=False)


def app_acceptance(client, exit_host, health, resolver, entry_host=None):
    def flag(name):
        return call(["exec", client, "test", "-f", "/run/two-hop-fixture/" + name],
                    check=False).returncode == 0
    def publish(name):
        call(["exec", client, "touch", "/run/two-hop-fixture/" + name])
    split = os.environ.get("AMNEZIA_TWO_HOP_INSTALL_SPLIT") == "1"
    def fixture_address(host):
        networks = json.loads(call(["inspect", "--format", "{{json .NetworkSettings.Networks}}", host]).stdout)
        return next(row["IPAddress"] for row in networks.values()
                    if row["IPAddress"].startswith("192.0.2."))
    if split:
        device_address = fixture_address(client)
        exit_address = fixture_address(exit_host)
    reported = set()
    def flow(port, source, transport, target=resolver, executable="python3"):
        result = call(["exec", client, executable, "-c",
            "import os,socket,sys;"
            "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM if sys.argv[4]=='udp' else socket.SOCK_STREAM);"
            "s.settimeout(2);nonce=os.urandom(16).hex().encode();"
            "s.connect((sys.argv[1],int(sys.argv[2])));s.sendall(nonce);"
            "expected=sys.argv[3].encode()+b' '+nonce;reply=b''\n"
            "while len(reply)<len(expected):\n"
            " chunk=s.recv(256)\n"
            " assert chunk\n"
            " reply+=chunk\n"
            "assert reply==expected",
            target, str(port), source, transport], check=False)
        if result.returncode:
            # Fixed categories only: never print packet bodies or arbitrary errors.
            error = result.stderr or b""
            category = ("source_mismatch" if b"AssertionError" in error else
                        "socket_timeout" if b"TimeoutError" in error else
                        "execution_or_socket_error")
            key = (transport, category, port, executable)
            if key not in reported:
                reported.add(key)
                print(("per-app" if executable != "python3" else "literal/domain")
                      + " probe: " + transport + " port=" + str(port) + " " + category, flush=True)
                if target in ("vpn.fixture.test", "direct.fixture.test"):
                    # Classify only reserved fixture answers. Never print
                    # arbitrary resolver errors, addresses, names or payloads.
                    probe = call(["exec", client, executable, "-c",
                        "import ipaddress,socket,sys;"
                        "a={r[4][0] for r in socket.getaddrinfo(sys.argv[1],None,socket.AF_INET)};"
                        "f=ipaddress.ip_network('198.18.0.0/15');"
                        "print('fake_ipv4' if a and all(ipaddress.ip_address(x) in f for x in a) "
                        "else 'controlled_ipv4' if a=={'192.0.2.2'} else 'other_answer')",
                        target], check=False)
                    answer = probe.stdout.strip()
                    category = answer.decode() if probe.returncode == 0 and answer in (
                        b"fake_ipv4", b"controlled_ipv4", b"other_answer") else "resolution_failed"
                    print("fixture domain resolution: " + category, flush=True)
        return result.returncode == 0
    targets = [(23000, resolver)]
    direct_targets = [(23001, resolver)]
    if os.environ.get("AMNEZIA_TWO_HOP_INSTALL_DOMAIN") == "1":
        targets.append((23001, "vpn.fixture.test"))
        direct_targets.append((23001, "direct.fixture.test"))
    def no_reply(port, transport, target):
        # Reject ANY response, not merely the wrong expected source identity.
        # In particular, an entry-WAN fallback must not be mistaken for blocking.
        result = call(["exec", client, "python3", "-c",
            "import os,socket,sys\n"
            "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM if sys.argv[3]=='udp' else socket.SOCK_STREAM)\n"
            "s.settimeout(2)\n"
            "try:\n"
            " s.connect((sys.argv[1],int(sys.argv[2])));s.sendall(os.urandom(16).hex().encode())\n"
            " reply=s.recv(256)\n"
            "except TimeoutError:\n"
            " print('timeout');sys.exit(0)\n"
            "except OSError:\n"
            " print('socket_error');sys.exit(0)\n"
            "if not reply: print('eof')\n"
            "sys.exit(74 if reply else 0)\n",
            target, str(port), transport], check=False)
        reason = (result.stdout or b"").strip()
        no_reply.reason = reason.decode() if reason in (b"timeout", b"socket_error", b"eof") else "unknown"
        return result.returncode == 0

    def signal_owned_helper(action, expected=None):
        code = r"""
import json,os,signal,subprocess,sys
service=int(subprocess.check_output(["systemctl","show","AmneziaVPN","--property=MainPID","--value"]))
assert service>1
children=set()
for task in os.listdir(f"/proc/{service}/task"):
    try:children.update(map(int,open(f"/proc/{service}/task/{task}/children").read().split()))
    except FileNotFoundError:pass
matches=[]
for pid in children:
    try:
        if os.readlink(f"/proc/{pid}/exe")!="/opt/AmneziaVPN/bin/amnezia-routing":continue
        value=open(f"/proc/{pid}/stat").read();fields=value[value.rfind(")")+1:].split()
        if fields[0]=="Z" or int(fields[1])!=service:continue
        matches.append({"service":service,"pid":pid,"start":fields[19]})
    except FileNotFoundError:pass
assert len(matches)==1
owner=matches[0];expected=json.loads(sys.argv[2])
assert expected is None or expected==owner
os.kill(owner["pid"],{"stop":signal.SIGSTOP,"continue":signal.SIGCONT}[sys.argv[1]])
print(json.dumps(owner,sort_keys=True))
"""
        return json.loads(call(["exec", client, "python3", "-c", code, action,
                                json.dumps(expected)]).stdout)
    def require_flows(stage):
        for transport in ("udp", "tcp"):
            for port, target in targets:
                wait(lambda: flow(port, exit_address, transport, target),
                     "split_" + transport + "_vpn_" + ("domain" if target != resolver else "literal") + "_" + stage)
            for port, target in direct_targets:
                wait(lambda: flow(port, device_address, transport, target),
                     "split_" + transport + "_direct_" + ("domain" if target != resolver else "literal") + "_" + stage)
            if os.environ.get("AMNEZIA_TWO_HOP_INSTALL_SCOPE", "none") != "none":
                wait(lambda: flow(23000, device_address, transport, resolver, "/opt/two-hop-fixture/direct-python"),
                     "split_" + transport + "_excluded_executable_" + stage)
    wait(lambda: flag("app-connected"), "installed_app_connected_timeout", 120)
    if split:
        require_flows("baseline")
        if os.environ.get("AMNEZIA_TWO_HOP_INSTALL_LARGE_FLOW") == "1":
            from installer_large_flow import require_large_flows, require_large_flows_blocked
            require_large_flows(client, resolver, exit_address)
        for transport in ("udp", "tcp"):
            if no_reply(23000, transport, resolver):
                raise RuntimeError("blocked_probe_positive_control_failed_" + transport + "_" + no_reply.reason)
    if os.environ.get("AMNEZIA_TWO_HOP_INSTALL_SERVICE_CRASH") == "1":
        from installer_service_crash_acceptance import service_crash
        service_crash(client, lambda transport: no_reply(23000, transport, resolver),
                      lambda transport: flow(23001, device_address, transport), flag, publish)
        require_flows("service_crash_recovery")
        if os.environ.get("AMNEZIA_TWO_HOP_INSTALL_LARGE_FLOW") == "1":
            require_large_flows(client, resolver, exit_address)
    if os.environ.get("AMNEZIA_TWO_HOP_INSTALL_HELPER_HANG") == "1":
        owner = signal_owned_helper("stop")
        try:
            publish("helper-stopped")
            wait(lambda: flag("helper-lost"), "hung_helper_retained_connected", 45)
            if not all(no_reply(port, transport, target)
                       for transport in ("udp", "tcp") for port, target in targets):
                raise RuntimeError("hung_helper_selected_flow_replied")
        finally:
            signal_owned_helper("continue", owner)
        publish("helper-restored")
        wait(lambda: flag("helper-recovered"), "resumed_helper_fresh_path_timeout", 120)
        require_flows("helper_recovery")
        print("PASS: actual installed service-owned helper SIGSTOP revokes signed Connected,"
              " no selected-flow reply, SIGCONT requires fresh path before recovery", flush=True)
    unit = "amnezia-two-hop-" + health["pairId"] + "-exit.service"
    name = "amnezia-two-hop-" + health["pairId"] + "-exit"
    host_restart = os.environ.get("AMNEZIA_TWO_HOP_INSTALL_HOST_RESTART") == "1"
    restart_role = os.environ.get("AMNEZIA_TWO_HOP_INSTALL_RESTART_ROLE", "exit")
    if restart_role not in ("entry", "exit") or (restart_role == "entry" and not entry_host):
        raise RuntimeError("invalid_fixture_restart_role")
    restart_host = entry_host if restart_role == "entry" else exit_host
    if host_restart:
        call(["stop", "--time", "20", restart_host])
    else:
        call(["exec", exit_host, "systemctl", "stop", unit])
        call(["exec", exit_host, "docker", "kill", name])
    publish("exit-stopped")
    wait(lambda: flag("app-lost"), "installed_app_retained_connected_after_exit_loss", 45)
    if split:
        # Keep outage assertions within the unchanged production health deadline.
        # Each call uses an independent fresh socket/challenge.
        with ThreadPoolExecutor(max_workers=8) as pool:
            blocked = [pool.submit(no_reply, port, transport, target)
                       for transport in ("udp", "tcp") for port, target in targets]
            direct = [pool.submit(flow, port, device_address, transport, target)
                      for transport in ("udp", "tcp") for port, target in direct_targets]
            if os.environ.get("AMNEZIA_TWO_HOP_INSTALL_SCOPE", "none") != "none":
                direct += [pool.submit(flow, 23000, device_address, transport, resolver,
                                       "/opt/two-hop-fixture/direct-python") for transport in ("udp", "tcp")]
            if not all(result.result() for result in blocked):
                raise RuntimeError("split_vpn_flow_survived_exit_loss_or_fell_back_direct")
            if not all(result.result() for result in direct):
                raise RuntimeError("split_direct_flow_lost_during_exit_loss")
        if os.environ.get("AMNEZIA_TWO_HOP_INSTALL_LARGE_FLOW") == "1":
            require_large_flows_blocked(client, resolver)
    if host_restart:
        call(["start", restart_host])
        # No manual VPN/supervisor start: persistent enabled units own recovery.
        restart_unit = "amnezia-two-hop-" + health["pairId"] + "-" + restart_role + ".service"
        wait(lambda: call(["exec", restart_host, "systemctl", "is-active", "--quiet", restart_unit],
                          check=False).returncode == 0, "host_supervisor_recovery_timeout", 120)
    else:
        call(["exec", exit_host, "systemctl", "start", unit])
    publish("exit-restored")
    wait(lambda: flag("app-recovered"), "installed_app_reconnect_timeout", 150)
    if host_restart:
        print("PASS: whole " + restart_role + " fixture host stop/start, persistent supervisor and signed reconnect"
              " (container systemd recovery, not physical OS reboot)", flush=True)
    if split:
        require_flows("recovery")
        if os.environ.get("AMNEZIA_TWO_HOP_INSTALL_LARGE_FLOW") == "1":
            require_large_flows(client, resolver, exit_address)
            print("PASS: installed TCP1MiB and UDP32/1200/4096/8192-byte integrity via exit;"
                  " large-flow port rejects any reply during exit loss and recovers", flush=True)
        if os.environ.get("AMNEZIA_TWO_HOP_INSTALL_SCOPE", "none") != "none":
            print("PASS: production Qt per-app " + os.environ["AMNEZIA_TWO_HOP_INSTALL_SCOPE"]
                  + " scope preserves normal executable VPN selection and alternate executable DIRECT"
                  " for TCP/UDP baseline, exit loss and recovery (not Internet evidence)", flush=True)
        if os.environ.get("AMNEZIA_TWO_HOP_INSTALL_DOMAIN") == "1":
            print("PASS: system-resolved domain TCP/UDP selected VPN and default DIRECT,"
                  " exit-loss rejection/DIRECT survival and reconnect"
                  " (controlled DNS, not per-app/Internet acceptance)", flush=True)
        print("PASS: production Qt split policy routes selected UDP/TCP via exit and other UDP/TCP DIRECT;"
              " exit loss blocks selected flow without breaking DIRECT; recovery passed"
              " (not domain/app/Internet acceptance)", flush=True)
    if os.environ.get("AMNEZIA_TWO_HOP_INSTALL_PROCESS_RELOAD") == "1":
        publish("reload-requested")
        wait(lambda: flag("reloaded-connected"), "fresh_process_signed_connected_timeout", 150)
        if split:
            require_flows("fresh_process")
        if os.environ.get("AMNEZIA_TWO_HOP_INSTALL_PROCESS_CRASH") == "1":
            publish("reload-checked")
            wait(lambda: flag("restarted-connected"), "crashed_process_restart_connected_timeout", 150)
            if split:
                require_flows("crash_restart")
            print("PASS: connected UI process forcibly terminated without disconnect, relaunched"
                  " from durable store with signed Connected and real flows (not OS crash)", flush=True)
        print("PASS: fresh app process reloads durable pair and policy, signed Connected and TCP/UDP flows"
              " (parent disconnected; not crash recovery)", flush=True)
    publish("traffic-passed")
    print("PASS: installed service IPC and production VpnConnection Connected,"
          " exit-loss revocation and explicit reconnect (not Internet evidence)", flush=True)


if __name__ == "__main__":
    main()
