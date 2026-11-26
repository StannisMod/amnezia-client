"""Exact installed native-child lifetime observations, without argv/profile reads."""
import json

from installer_traffic_acceptance import call


SNAPSHOT = r"""
import json,os,pathlib,sys
pid=int(sys.argv[1])
children=pathlib.Path('/proc/'+str(pid)+'/task/'+str(pid)+'/children').read_text().split()
result=[]
for child in children:
 try:
  base=pathlib.Path('/proc')/child
  executable=os.readlink(base/'exe')
  if executable!='/opt/AmneziaVPN/bin/openvpn':continue
  fields=(base/'stat').read_text().rsplit(')',1)[1].split()
  assert fields[1]==str(pid)
  result.append({'pid':int(child),'start':fields[19],'exe':executable})
 except FileNotFoundError:pass
print(json.dumps(result,separators=(',',':')))
"""

GONE = r"""
import json,pathlib,sys
records=json.loads(sys.argv[1])
for record in records:
 assert set(record)=={'pid','start','exe'} and record['exe']=='/opt/AmneziaVPN/bin/openvpn'
 try:
  fields=(pathlib.Path('/proc')/str(record['pid'])/'stat').read_text().rsplit(')',1)[1].split()
 except FileNotFoundError:continue
 assert fields[19]!=record['start'] or fields[0]=='Z'
"""


def snapshot_native_children(client, main_pid, required=False):
    records = json.loads(call(["exec", client, "python3", "-I", "-c", SNAPSHOT, str(main_pid)]).stdout)
    if required and not records:
        raise RuntimeError("installed_native_child_missing_before_service_crash")
    return records


def require_native_children_gone(client, records):
    call(["exec", client, "python3", "-I", "-c", GONE,
          json.dumps(records, sort_keys=True, separators=(",", ":"))])
