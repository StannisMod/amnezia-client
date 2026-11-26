#!/usr/bin/env python3
"""Reject old public crypto requests after installed ordered private removal."""
import subprocess
import sys


PROGRAM = r"""
import base64,json,os,pathlib,re,subprocess,sys,uuid
pair,role=sys.argv[1:3]
assert os.geteuid()==0 and str(uuid.UUID(pair))==pair and role in ('entry','exit')
base=pathlib.Path('/opt/amnezia/two-hop')/pair
state=base/'state'
assert json.loads((state/'private-export-removal.json').read_bytes())=={'version':1,'pairId':pair}
private=['entry-material/material.json','entry-users/users.json','entry-listener-state/server.conf','gateway.json','request.json'] if role=='entry' else [
 'exit-identity/identity.json','exit-identity/identity.pending','exit-material/material.json',
 'exit-runtime-state/server.conf','exit-runtime-state/health.json']
assert not any(os.path.lexists(state/name) for name in private)
jobs=[('entry-material-job.json','entry_material_job.py')] if role=='entry' else [
 ('exit-identity-job.json','exit_identity_job.py'),('exit-material-job.json','exit_material_job.py')]
for name,worker in jobs:
 record=json.loads((state/name).read_bytes())
 request=record['request']
 assert request['pairId']==pair and request['role']==role
 bundle=request['workerBundle']
 assert re.fullmatch('[0-9a-f]{64}',bundle)
 source=base/'workers'/bundle/worker
 assert source.is_file() and source.resolve()==source
 encoded=base64.b64encode(json.dumps(request,sort_keys=True,separators=(',',':')).encode()).decode()
 result=subprocess.run([sys.executable,'-I',str(source),'--state-dir',str(state),'--request-base64',encoded],
  stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
 assert result.returncode!=0
 assert not any(os.path.lexists(state/leaf) for leaf in private)
print('PASS: stopped '+role+' rejects old public identity/material replay without recreating private files')
"""


def main():
    for host, role in ((sys.argv[1], "entry"), (sys.argv[2], "exit")):
        subprocess.run(["docker", "exec", host, "python3", "-I", "-c", PROGRAM, sys.argv[3], role],
                       check=True, timeout=60)


if __name__ == "__main__":
    main()
