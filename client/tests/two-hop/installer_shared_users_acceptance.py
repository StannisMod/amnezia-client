#!/usr/bin/env python3
"""Shared-password rotation: installed old copies fail, cached owner recovers."""
import json
import sys
import threading

from installer_large_flow import BLOCKED
from installer_traffic_acceptance import call, wait
from installer_users_acceptance import main as user_profile_flow


def main():
    client, _, target = sys.argv[1:4]
    errors = []

    def second_old_copy():
        try:
            marker = "/run/two-hop-fixture/"
            def attempted():
                if call(["exec", client, "test", "-f", marker + "client-failed"],
                        check=False).returncode == 0:
                    raise RuntimeError("shared_profile_client_failed")
                return call(["exec", client, "test", "-f", marker + "shared-old-copy-attempted"],
                            check=False).returncode == 0
            wait(attempted, "second_old_shared_copy_not_attempted", 1800)
            networks = json.loads(call(["inspect", "--format", "{{json .NetworkSettings.Networks}}", client]).stdout)
            address = next(row["IPAddress"] for row in networks.values()
                           if row["IPAddress"].startswith("192.0.2."))
            direct = """
import os,socket,sys
packet=os.urandom(16).hex().encode()
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM if sys.argv[3]=='udp' else socket.SOCK_STREAM) as s:
 s.settimeout(2);s.connect((sys.argv[1],23001));s.sendall(packet)
 expected=sys.argv[2].encode()+b' '+packet;data=b''
 while len(data)<len(expected):
  part=s.recv(256)
  assert part
  data+=part
 assert data==expected
"""
            for _ in range(3):
                for transport in ("tcp", "udp"):
                    blocked = call(["exec", client, "python3", "-c", BLOCKED, target, "23000", transport],
                                   check=False)
                    if blocked.returncode:
                        raise RuntimeError("second_old_shared_copy_received_" + transport + "_reply")
                    if call(["exec", client, "python3", "-c", direct, target, address, transport],
                            check=False).returncode:
                        raise RuntimeError("second_old_shared_copy_broke_" + transport + "_direct")
            call(["exec", client, "touch", marker + "shared-old-copy-blocked"])
        except BaseException as error:
            errors.append(error)
            call(["exec", client, "touch", "/run/two-hop-fixture/client-failed"], check=False)

    worker = threading.Thread(target=second_old_copy, daemon=True)
    worker.start()
    user_profile_flow()
    worker.join(timeout=5)
    if worker.is_alive() or errors:
        raise RuntimeError("shared_old_copy_acceptance_failed")
    print("PASS: installed shared-password rotation rejects both old profile copies; "
          "DIRECT survives and the updated cached administrator profile recovers "
          "(controlled fixture, not Internet)", flush=True)


if __name__ == "__main__":
    main()
