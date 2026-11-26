#!/usr/bin/env python3
"""Read-only post-removal assertions on disposable installed-pair hosts."""
import os
import sys

from installer_traffic_acceptance import call


CHECK = r"""
import json,os,pathlib,subprocess,sys,uuid
role=sys.argv[1]
assert role in ("entry","exit")
states=list(pathlib.Path("/opt/amnezia/two-hop").glob("*/state"))
expected=int(sys.argv[2])
assert expected in (1,2) and len(states)==expected
for state in states:
 pair=state.parent.name
 assert str(uuid.UUID(pair))==pair
 control=json.loads((state/(role+"-service-control.json")).read_bytes())
 assert control["running"] is False
 unit="amnezia-two-hop-"+pair+"-"+role+".service"
 load=subprocess.check_output(["systemctl","show",unit,"--property=LoadState","--value"]).strip()
 assert load==b"not-found"
 owners=subprocess.check_output(["docker","ps","-aq","--filter","label=org.amnezia.two-hop.pair="+pair]).strip()
 assert not owners
 leaves=(
  ["gateway.json","request.json","entry-material/material.json","entry-users/users.json",
   "entry-listener-state/server.conf"] if role=="entry" else
  ["exit-material/material.json","exit-identity/identity.json",
   "exit-runtime-state/server.conf","exit-runtime-state/health.json"])
 assert all(not os.path.lexists(state/name) for name in leaves)
 marker=json.loads((state/"private-export-removal.json").read_bytes())
 assert marker=={"version":1,"pairId":pair}
 index=state/"private-export-receipts.json"
 if index.exists():
  value=json.loads(index.read_bytes())
  assert value["pairId"]==pair and value["exports"]=={}
 inputs=state/"private-input-receipts.json"
 if inputs.exists():
  value=json.loads(inputs.read_bytes())
  assert value["pairId"]==pair and value["inputs"]=={}
# These are isolated fixture hosts, so no unrelated pair exports are expected.
for name in ("amnezia-two-hop-exports","amnezia-two-hop-device-exports","amnezia-two-hop-user-exports"):
 root=pathlib.Path("/var/lib")/name
 if root.exists():
  assert not list(root.glob("*/service-client.json"))
  assert not list(root.glob("*/device-profile.json"))
"""


def main():
    entry, exit_host = sys.argv[1:3]
    expected = "2" if os.environ.get("AMNEZIA_TWO_HOP_INSTALL_REPLACE") == "1" else "1"
    for host, role in ((entry, "entry"), (exit_host, "exit")):
        call(["exec", host, "python3", "-I", "-c", CHECK, role, expected])
        pairs = call(["exec", host, "python3", "-I", "-c",
                      "from pathlib import Path;print('\\n'.join(sorted(p.parent.name for p in Path('/opt/amnezia/two-hop').glob('*/state'))))"]).stdout.decode().splitlines()
        assert len(pairs) == int(expected) and len(set(pairs)) == int(expected)
        from installer_stopped_replay_acceptance import PROGRAM
        for pair in pairs:
            call(["exec", host, "python3", "-I", "-c", PROGRAM, pair, role])
    print("PASS: installed removal leaves no owned containers/unit, known role credentials "
          "or registered private export snapshots; public stopped replay state retained", flush=True)


if __name__ == "__main__":
    main()
