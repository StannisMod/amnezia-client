#!/usr/bin/env python3
"""Two disposable installed hosts; not app/SSH/UI or Internet/reboot acceptance."""
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import time
import uuid

from runtime_acceptance import SERVER, CLIENT_HEALTH

PAIR = "11223344-5566-7788-9900-aabbccddeeff"
OPERATION = "a1223344-5566-7788-9900-aabbccddeeff"


def call(arguments, data=None, check=True):
    result = subprocess.run(["docker", *arguments], input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=120)
    if check and result.returncode:
        category = re.search(rb"installed_pair_host_failed:([a-zA-Z0-9_]{1,100})", result.stderr)
        raise RuntimeError("installed_pair_docker_" + arguments[0] + "_failed"
                           + (":" + category[1].decode() if category else ""))
    return result


def wait(check, category, timeout=60):
    deadline = time.monotonic() + timeout
    while True:
        if check():
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(category)
        time.sleep(0.3)


def main():
    assert os.environ.get("AMNEZIA_TWO_HOP_INSTALLED_PAIR_TEST") == "1"
    repo, fixture = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    token = uuid.uuid4().hex
    network = None
    containers = []
    hosts = {}
    try:
        # Exit intentionally rejects RFC1918 destinations. Use only a private
        # INTERNAL Docker test network in the benchmarking range, never add a
        # private-destination firewall exception just to pass the traffic test.
        subnet = "198." + str(18 + int(token[:2], 16) % 2) + "." + str(int(token[2:4], 16)) + ".0/24"
        network = call(["network", "create", "--internal", "--subnet", subnet, "--label",
                        "org.amnezia.two-hop.test=" + token, "amnezia-pair-" + token]).stdout.decode().strip()
        addresses = {}
        def address(container):
            details = json.loads(call(["inspect", container]).stdout)[0]
            return next(iter(details["NetworkSettings"]["Networks"].values()))["IPAddress"]
        for role in ("exit", "entry"):
            container = call([
                "run", "--detach", "--privileged", "--cgroupns", "private", "--network", network,
                "--cpus", "0.75", "--memory", "1g", "--memory-swap", "1g", "--tmpfs", "/run",
                "--tmpfs", "/run/lock", "--label", "org.amnezia.two-hop.test=" + token,
                "-e", "AMNEZIA_TWO_HOP_INSTALLED_PAIR_TEST=1",
                "--mount", f"type=bind,source={repo},target=/src,readonly",
                "--mount", f"type=bind,source={fixture / 'images.tar'},target=/fixture-images.tar,readonly",
                "--mount", f"type=bind,source={fixture / 'context.tar.gz'},target=/fixture-context.tar.gz,readonly",
                "amnezia-two-hop-systemd-tests",
            ]).stdout.decode().strip()
            containers.append(container)
            hosts[role], addresses[role] = container, address(container)
            wait(lambda: call(["exec", container, "systemctl", "is-active", "--quiet", "docker.service"],
                              check=False).returncode == 0, "pair_docker_boot_timeout")
            # Only this disposable host's daemon. NAT is required for its
            # nested gateway/exit namespaces to reach the isolated underlay.
            call(["exec", "-i", container, "python3", "-c",
                  "import json;json.dump({'storage-driver':'vfs','iptables':True,'ip6tables':False},"
                  "open('/etc/docker/daemon.json','w'))"])
            call(["exec", container, "systemctl", "restart", "docker.service"])
            call(["exec", container, "docker", "load", "--input", "/fixture-images.tar"])
        server = call([
            "run", "--detach", "--network", network, "--cpus", "0.25", "--memory", "128m",
            "--memory-swap", "128m", "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE",
            "--label", "org.amnezia.two-hop.test=" + token, "--entrypoint", "sleep",
            "amnezia-two-hop-server-runtime", "infinity",
        ]).stdout.decode().strip()
        containers.append(server)
        resolver = address(server)
        server_code = SERVER.replace("198.18.0.2", resolver).replace(
            "(udp,tcp,echo,private_echo)", "(udp,tcp,echo)").replace(
                "s.sendto(packet,peer)", "s.sendto(packet+b'@'+peer[0].encode(),peer)")
        call(["exec", "--detach", server, "python3", "-c", server_code])

        def host(role, action, **fields):
            value = {"pair": PAIR, "operation": OPERATION, "role": role, "action": action, **fields}
            arguments = ["exec", "-i", hosts[role], "python3", "/src/client/tests/two-hop/installed_pair_host.py"]
            encoded = json.dumps(value).encode()
            deadline = time.monotonic() + 30
            while True:
                result = call(arguments, encoded, check=False)
                if result.returncode == 0:
                    return json.loads(result.stdout)
                # Supervisor and an exact idempotent request may compete for
                # the nonblocking operation lock. Retry only that condition;
                # never infer completion or bypass the host lock.
                if action in ("poll", "activate", "verify-closed", "stop", "export-device-profile") and \
                        b"installed_pair_host_failed:BlockingIOError" in result.stderr \
                        and time.monotonic() < deadline:
                    time.sleep(0.15)
                    continue
                category = re.search(rb"installed_pair_host_failed:([a-zA-Z0-9_]{1,100})", result.stderr)
                if category is None:
                    # The fixture hid the failure class; its stderr traceback
                    # is the only local evidence (payload-free by design).
                    print(result.stderr.decode(errors="replace"), flush=True)
                raise RuntimeError("installed_pair_host_request_failed"
                                   + (":" + category[1].decode() if category else ""))

        exited = host("exit", "setup", endpoint=addresses["exit"], resolver=resolver)
        exit_request = exited["request"]
        wait(lambda: host("exit", "poll", request=exit_request)["processesRunning"], "pair_exit_start_timeout")
        entered = host("entry", "setup", endpoint=addresses["entry"], exitEndpoint=addresses["exit"],
                       snapshot=exited["snapshot"])
        entry_request = entered["request"]
        wait(lambda: host("entry", "poll", request=entry_request)["complete"], "pair_closed_prepare_timeout", 90)
        wait(lambda: host("entry", "verify-closed", request=entry_request)["complete"], "pair_closed_verification_timeout")
        activation = host("entry", "activate", request=entry_request)
        wait(lambda: host("entry", "activate", request=entry_request)["complete"], "pair_activation_timeout")
        profile = host("entry", "export-device-profile", request=entry_request)["profile"]
        device = call([
            "run", "--detach", "--network", network, "--cpus", "0.25", "--memory", "256m",
            "--memory-swap", "256m", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
            "--device", "/dev/net/tun", "--label", "org.amnezia.two-hop.test=" + token,
            "--entrypoint", "sleep", "amnezia-two-hop-server-runtime", "infinity",
        ]).stdout.decode().strip()
        containers.append(device)
        call(["exec", "-i", device, "python3", "-c",
              "import os,sys;os.makedirs('/run/pair',mode=0o700);"
              "fd=os.open('/run/pair/device.conf',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);"
              "os.write(fd,sys.stdin.buffer.read());os.close(fd)"], profile.encode())
        call(["exec", "-i", device, "python3", "-c",
              "import os;from pathlib import Path;"
              "raw=Path('/run/pair/device.conf').read_text();"
              "clean='\\n'.join(line for line in raw.splitlines() "
              "if not line.startswith(('Address =','MTU =')))+'\\n';"
              "fd=os.open('/run/pair/native.conf',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);"
              "os.write(fd,clean.encode());os.close(fd)"])
        call(["exec", "--detach", device, "wireguard-go", "-f", "device"])
        wait(lambda: call(["exec", device, "ip", "link", "show", "dev", "device"],
                          check=False).returncode == 0, "pair_device_interface_timeout")
        call(["exec", device, "wg", "setconf", "device", "/run/pair/native.conf"])
        call(["exec", device, "ip", "addr", "add", "10.201.0.2/32", "dev", "device"])
        call(["exec", device, "ip", "link", "set", "device", "mtu", "1380", "up"])
        # The test server is also on the public underlay: force this probe into
        # the device tunnel, rather than accidentally testing a connected route.
        call(["exec", device, "ip", "route", "replace", resolver + "/32", "dev", "device"])
        call(["exec", device, "ip", "route", "replace", "172.30.255.1/32", "dev", "device"])
        probe = (
            "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(1);"
            f"s.connect(({resolver!r},23000));s.send(b'installed-pair');"
            f"assert s.recv(4096)==b'installed-pair@{addresses['exit']}'"
        )
        def traffic():
            return call(["exec", device, "python3", "-c", probe], check=False).returncode == 0
        wait(traffic, "pair_device_traffic_timeout")
        call(["exec", device, "python3", "-c", CLIENT_HEALTH, "1", exited["pin"]])
        print("PASS: two separate installed hosts, authenticated closed preparation/activation,"
              " device traffic observed from exit and pinned fresh-challenge exit signature", flush=True)
        exit_name = "amnezia-two-hop-" + PAIR + "-exit"
        call(["exec", hosts["exit"], "systemctl", "stop", "amnezia-two-hop-" + PAIR + "-exit.service"])
        call(["exec", hosts["exit"], "docker", "kill", exit_name])
        time.sleep(6)  # exceeds independent kernel admission lease, not a readiness guess
        assert not traffic(), "entry provided direct Internet fallback"
        call(["exec", hosts["exit"], "systemctl", "start", "amnezia-two-hop-" + PAIR + "-exit.service"])
        wait(traffic, "pair_exit_loss_recovery_timeout", 90)
        gateway_name = "amnezia-two-hop-" + PAIR + "-gateway"
        call(["exec", hosts["entry"], "docker", "kill", gateway_name])
        wait(traffic, "pair_gateway_namespace_recovery_timeout", 90)
        call(["exec", device, "python3", "-c", CLIENT_HEALTH, "1", exited["pin"]])
        assert host("entry", "stop", request=entry_request)["complete"]
        assert not traffic(), "stopped entry still forwarded device traffic"
        assert host("exit", "stop", request=exit_request)["complete"]
        print("PASS: installed activated pair exit-loss fail-closed/recovery, gateway namespace"
              " recreation, fresh pinned signature after recovery and ordered durable removal", flush=True)
    finally:
        if sys.exc_info()[0] is not None:
            for role, container in hosts.items():
                diagnostics = call(["exec", container, "python3", "-c", """
import importlib.util,json,re,subprocess
from pathlib import Path
pair='11223344-5566-7788-9900-aabbccddeeff'
base=Path('/opt/amnezia/two-hop')/pair
root=base/'state'
output={}
fields=('version','hopHealthy','admitted','processesRunning','usersRevision',
    'adapterGeneration','observedMonotonicMs')
def load(module,name):
    for candidate in sorted((base/'workers').glob('*/'+name)):
        spec=importlib.util.spec_from_file_location(module,str(candidate))
        loaded=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(loaded)
        return loaded
    return None
status_rpc=load('status_rpc','status_rpc.py')
protocol=load('exit_protocol_data','exit_protocol_data.py')
if status_rpc is not None:
    try:
        key=status_rpc.decode_key(json.loads((root/'gateway.json').read_bytes())['health']['key'])
        value=status_rpc.query(root/'gateway-runtime-state'/status_rpc.SOCKET_NAME,key)
        if value is not None:
            output['gateway-runtime-state/status']={k:value[k] for k in fields if k in value}
    except Exception:
        output['gateway-runtime-state/status']='unavailable'
    try:
        # Container logs are disabled (--log-driver none); the exit runtime's
        # fatal category survives only in its one-time crash record.
        crash=json.loads((root/'exit-runtime-state'/'crash.json').read_bytes())
        if isinstance(crash,dict) and re.fullmatch(r'two_hop_exit_runtime_failed(?::[a-z_]+)?',str(crash.get('category',''))):
            output['exit-runtime-crash']=crash['category']
    except Exception:
        pass
    if protocol is not None:
        try:
            record=json.loads((root/'entry-material'/'material.json').read_bytes())
            key=status_rpc.derive_key(protocol.canonical(
                {'spec':record['spec'],'material':record['material']}))
            value=status_rpc.query(root/'entry-listener-state'/status_rpc.SOCKET_NAME,key)
            if value is not None:
                output['entry-listener-state/status']={k:value[k] for k in fields if k in value}
        except Exception:
            output['entry-listener-state/status']='unavailable'
names=subprocess.run(['docker','container','ls','-a','--format','{{.Names}}'],
    stdout=subprocess.PIPE).stdout.decode().splitlines()
for name in names:
    if name.startswith('amnezia-two-hop-'+pair):
        value=json.loads(subprocess.run(['docker','inspect',name],stdout=subprocess.PIPE).stdout)[0]
        output[name]={k:value['State'].get(k) for k in ('Running','Status','ExitCode')}
        output[name]['NetworkMode']=value['HostConfig']['NetworkMode']
        # No docker logs: service containers run --log-driver none. The exit
        # runtime's crash record above is the surviving in-container category.
        pid=value['State'].get('Pid',0)
        if pid:
            probe=subprocess.run(['systemd-run','--wait','--pipe','--quiet',
                '--property=CapabilityBoundingSet=','--property=NoNewPrivileges=true',
                '/usr/bin/python3','-c',"import os;os.stat('/proc/"+str(pid)+"/ns/net')"],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            output[name]['namespaceStatWithoutCapsReturnCode']=probe.returncode
            output[name]['namespaceStatPermissionError']=b'PermissionError' in probe.stderr
for role in ('entry','exit'):
    unit='amnezia-two-hop-'+pair+'-'+role+'.service'
    logs=subprocess.run(['journalctl','-u',unit,'-n','30','--output=cat','--no-pager'],
        stdout=subprocess.PIPE,stderr=subprocess.DEVNULL).stdout.decode(errors='replace')
    output[role+'ServiceErrors']=re.findall(r'two_hop_[a-z_]+(?::[a-z_]+)?',logs)
print(json.dumps(output))
"""], check=False)
                print(role, "public diagnostics:", diagnostics.stdout.decode()[-4096:], flush=True)
        for container in reversed(containers):
            call(["rm", "--force", container], check=False)
        if network is not None:
            call(["network", "rm", network], check=False)


if __name__ == "__main__":
    main()
