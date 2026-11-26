#!/usr/bin/env python3
"""Independent traffic observer for an installed, destructive pair replacement."""
import json
import sys

from installer_large_flow import BLOCKED
from installer_traffic_acceptance import call, wait


def main():
    client, exit_host, target = sys.argv[1:4]

    def flag(name):
        if call(["exec", client, "test", "-f", "/run/two-hop-fixture/client-failed"],
                check=False).returncode == 0:
            raise RuntimeError("replacement_client_failed")
        return call(["exec", client, "test", "-f", "/run/two-hop-fixture/" + name],
                    check=False).returncode == 0

    def mark(name):
        call(["exec", client, "touch", "/run/two-hop-fixture/" + name])

    def address(host):
        networks = json.loads(call(["inspect", "--format", "{{json .NetworkSettings.Networks}}", host]).stdout)
        return next(row["IPAddress"] for row in networks.values()
                    if row["IPAddress"].startswith("192.0.2."))

    echo = """
import os,socket,sys
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM if sys.argv[3]=='udp' else socket.SOCK_STREAM) as s:
 s.settimeout(2);nonce=os.urandom(16).hex().encode()
 s.connect((sys.argv[1],int(sys.argv[2])));s.sendall(nonce)
 expected=sys.argv[4].encode()+b' '+nonce;data=b''
 while len(data)<len(expected):
  part=s.recv(256)
  assert part
  data+=part
 assert data==expected
"""

    def flow(port, source, transport):
        return call(["exec", client, "python3", "-c", echo, target, str(port), transport, source],
                    check=False).returncode == 0

    device, foreign = address(client), address(exit_host)
    wait(lambda: flag("replacement-old-copy-attempted"), "replacement_not_reached", 1800)
    for _ in range(3):
        for transport in ("tcp", "udp"):
            result = call(["exec", client, "python3", "-c", BLOCKED, target, "23000", transport],
                          check=False)
            if result.returncode:
                raise RuntimeError("replacement_old_copy_received_reply")
            if not flow(23001, device, transport):
                raise RuntimeError("replacement_old_copy_broke_direct")
    mark("replacement-old-copy-blocked")
    wait(lambda: flag("replacement-connected"), "replacement_fresh_connection_timeout", 180)
    for transport in ("tcp", "udp"):
        wait(lambda: flow(23000, foreign, transport), "replacement_exit_flow_timeout")
        wait(lambda: flow(23001, device, transport), "replacement_direct_flow_timeout")
    mark("replacement-traffic-passed")
    print("PASS: installed replacement rejects old profile traffic, preserves DIRECT, "
          "new profile TCP/UDP reaches the exit (controlled fixture, not Internet)", flush=True)


if __name__ == "__main__":
    main()
