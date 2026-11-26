#!/usr/bin/env python3
"""Independent disposable-host checks after preflight-only installed removal."""
import sys

from installer_traffic_acceptance import call


CHECK = r"""
import os,pathlib,subprocess
assert os.geteuid()==0 and pathlib.Path('/.dockerenv').exists()
owned=subprocess.check_output(['docker','container','ls','-aq','--filter','label=org.amnezia.two-hop.pair'])
assert not owned.strip()
units=pathlib.Path('/etc/systemd/system')
for role in ('entry','exit'):
 assert not list(units.glob('amnezia-two-hop-*-'+role+'.service'))
 assert not list((units/'multi-user.target.wants').glob('amnezia-two-hop-*-'+role+'.service'))
root=pathlib.Path('/opt/amnezia/two-hop')
for state in root.glob('*/state'):
 for leaf in (
  'gateway.json','request.json','entry-material/material.json','entry-users/users.json',
  'entry-listener-state/server.conf','exit-material/material.json','exit-identity/identity.json',
  'exit-runtime-state/server.conf','exit-runtime-state/health.json'):
  assert not os.path.lexists(state/leaf)
"""


def main():
    for host in sys.argv[1:3]:
        call(["exec", host, "python3", "-I", "-c", CHECK])
    print("PASS: preflight-only removal leaves no paired service unit/container/known credential files "
          "(controlled fixture, not pending-effect rollback acceptance)", flush=True)


if __name__ == "__main__":
    main()
