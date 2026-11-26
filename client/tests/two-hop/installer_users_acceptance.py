#!/usr/bin/env python3
"""Issued-user traffic through the installed service, never a substitute tunnel."""
import json
import os
import sys

from installer_traffic_acceptance import call, wait


def main():
    client, exit_host, target = sys.argv[1:4]

    def address(host):
        networks = json.loads(call(["inspect", "--format", "{{json .NetworkSettings.Networks}}", host]).stdout)
        return next(row["IPAddress"] for row in networks.values()
                    if row["IPAddress"].startswith("192.0.2."))

    def flag(name):
        if call(["exec", client, "test", "-f", "/run/two-hop-fixture/client-failed"],
                check=False).returncode == 0:
            raise RuntimeError("installed_user_client_failed")
        return call(["exec", client, "test", "-f", "/run/two-hop-fixture/" + name],
                    check=False).returncode == 0

    def publish(name):
        call(["exec", client, "touch", "/run/two-hop-fixture/" + name])

    reported_health = set()
    def flow(transport, port, source=None, blocked=False):
        code = """
import os,socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM if sys.argv[3]=='udp' else socket.SOCK_STREAM)
s.settimeout(2)
nonce=os.urandom(16).hex().encode()
try:
 s.connect((sys.argv[1],int(sys.argv[2])))
 s.sendall(nonce)
 data=s.recv(256)
except OSError:
 sys.exit(0 if sys.argv[5]=='blocked' else 1)
if sys.argv[5]=='blocked':sys.exit(74 if data else 0)
expected=sys.argv[4].encode()+b' '+nonce
while len(data)<len(expected):
 part=s.recv(256)
 if not part:break
 data+=part
sys.exit(0 if data==expected else 1)
"""
        result = call(["exec", client, "python3", "-c", code, target, str(port), transport,
                       source or "", "blocked" if blocked else "reply"], check=False)
        if result.returncode and not blocked:
            # Only fixed service-authored categories, never arbitrary journal
            # lines, profiles, packet bodies or remote error text.
            journal = call(["exec", client, "journalctl", "--no-pager", "-u", "AmneziaVPN"],
                           check=False).stdout
            for category in (b"VPN health dial failed", b"native startup",
                             b"service admission rejected"):
                if category in journal and category not in reported_health:
                    reported_health.add(category)
                    print("issued-user service diagnostic: " + category.decode(), flush=True)
        return result.returncode == 0

    wait(lambda: flag("users-connected"), "issued_user_connected_timeout", 1800)
    device, foreign = address(client), address(exit_host)
    for transport in ("tcp", "udp"):
        wait(lambda: flow(transport, 23000, foreign), "issued_user_" + transport + "_exit_timeout")
        wait(lambda: flow(transport, 23001, device), "issued_user_" + transport + "_direct_timeout")
    if os.environ.get("AMNEZIA_TWO_HOP_INSTALL_LARGE_FLOW") == "1":
        from installer_large_flow import require_large_flows
        require_large_flows(client, target, foreign)
    publish("users-baseline")
    wait(lambda: flag("users-revoked"), "issued_user_revocation_timeout", 180)
    # Repeated fresh sockets: no reply of ANY origin is accepted after revoke.
    for _ in range(3):
        for transport in ("tcp", "udp"):
            if not flow(transport, 23000, blocked=True):
                raise RuntimeError("revoked_user_received_" + transport + "_reply")
            if not flow(transport, 23001, device):
                raise RuntimeError("revoked_user_direct_" + transport + "_broken")
    if os.environ.get("AMNEZIA_TWO_HOP_INSTALL_LARGE_FLOW") == "1":
        from installer_large_flow import require_large_flows_blocked
        require_large_flows_blocked(client, target)
    publish("users-loss-passed")
    wait(lambda: flag("users-admin-connected"), "administrator_recovery_timeout", 180)
    for transport in ("tcp", "udp"):
        wait(lambda: flow(transport, 23000, foreign), "administrator_" + transport + "_recovery_timeout")
        wait(lambda: flow(transport, 23001, device), "administrator_" + transport + "_direct_timeout")
    if os.environ.get("AMNEZIA_TWO_HOP_INSTALL_LARGE_FLOW") == "1":
        require_large_flows(client, target, foreign)
    publish("users-traffic-passed")
    print("PASS: user-profile installed service TCP/UDP via exit, revoke/rotation zero replies, "
          "DIRECT survives and administrator recovers (controlled fixture, not Internet)", flush=True)


if __name__ == "__main__":
    main()
