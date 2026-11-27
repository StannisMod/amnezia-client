"""Bounded large-payload fixture; controlled network evidence, never Internet."""
SERVER = r"""
import os,socket,struct,threading
def exact(s,size):
 result=b""
 while len(result)<size:
  part=s.recv(size-len(result))
  if not part:raise EOFError()
  result+=part
 return result
udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
udp.bind(("0.0.0.0",int(os.environ.get("AMNEZIA_LARGE_FLOW_PORT","23002"))))
port=udp.getsockname()[1]
tcp=socket.socket();tcp.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
tcp.bind(("0.0.0.0",port));tcp.listen()
def udp_loop():
 while True:
  packet,peer=udp.recvfrom(16384)
  udp.sendto(peer[0].encode()+b" "+packet,peer)
def client(connection,peer):
 with connection:
  connection.settimeout(10)
  try:
   size=struct.unpack("!I",exact(connection,4))[0]
   if not 1<=size<=2*1024*1024:return
   packet=exact(connection,size)
   source=peer[0].encode()
   connection.sendall(bytes([len(source)])+source+packet)
  except (OSError,EOFError):pass
def tcp_loop():
 while True:
  connection,peer=tcp.accept()
  threading.Thread(target=client,args=(connection,peer),daemon=True).start()
threading.Thread(target=udp_loop,daemon=True).start()
threading.Thread(target=tcp_loop,daemon=True).start()
print(port,flush=True)
"""

CLIENT = r"""
import os,socket,struct,sys
target,port,source,transport,size=sys.argv[1:6]
port,size=int(port),int(size)
packet=os.urandom(size)
def exact(s,length):
 value=b""
 while len(value)<length:
  part=s.recv(length-len(value))
  assert part
  value+=part
 return value
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM if transport=="udp" else socket.SOCK_STREAM) as s:
    s.settimeout(10)
    try:s.connect((target,port))
    except TimeoutError:sys.exit(77)
    except OSError:sys.exit(78)
    if transport=="udp":
        try:
            s.sendall(packet)
            reply=s.recv(32768)
        except TimeoutError:sys.exit(77)
        except OSError:sys.exit(78)
        expected=source.encode()+b" "+packet
        if len(reply)!=len(expected):sys.exit(75)
        if reply!=expected:
            # Fixed boolean diagnostics only: distinguish wrong egress identity
            # from payload corruption without logging addresses or random data.
            prefix=source.encode()+b" "
            print("large_udp_mismatch source_match="+str(reply[:len(prefix)]==prefix)
                  +" payload_match="+str(reply[len(prefix):]==packet),flush=True)
            sys.exit(76)
    else:
        s.sendall(struct.pack("!I",size)+packet)
        length=exact(s,1)[0]
        assert exact(s,length)==source.encode()
        assert exact(s,size)==packet
"""

BLOCKED = r"""
import os,socket,struct,sys
target,port,transport=sys.argv[1:4]
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM if transport=="udp" else socket.SOCK_STREAM) as s:
    s.settimeout(2)
    packet=os.urandom(32)
    try:
        s.connect((target,int(port)))
        s.sendall(packet if transport=="udp" else struct.pack("!I",len(packet))+packet)
        reply=s.recv(32768)
    except OSError:sys.exit(0)
    if reply:
        print("echo_match" if reply.endswith(packet) else "other_reply",flush=True)
        sys.exit(74)
    sys.exit(0)
"""


def require_large_flows(client, target, source):
    from installer_traffic_acceptance import call
    for transport, sizes in (("udp", (32, 1200, 4096, 8192)), ("tcp", (1048576,))):
        for size in sizes:
            result = call(["exec", client, "python3", "-c", CLIENT, target, "23002",
                           source, transport, str(size)], check=False)
            if result.returncode:
                diagnostic = result.stdout.strip()
                allowed = {
                    ("large_udp_mismatch source_match=" + source_match
                     + " payload_match=" + payload_match).encode()
                    for source_match in ("True", "False")
                    for payload_match in ("True", "False")
                }
                if result.returncode == 76 and diagnostic in allowed:
                    print(diagnostic.decode(), flush=True)
                category = {75: "length_mismatch", 76: "integrity_mismatch",
                            77: "timeout", 78: "socket_error"}.get(
                    result.returncode, "failed")
                raise RuntimeError("installed_large_" + transport + "_" + str(size) + "_" + category)


def require_large_flows_blocked(client, target):
    from installer_traffic_acceptance import call
    for transport in ("tcp", "udp"):
        result = call(["exec", client, "python3", "-c", BLOCKED, target, "23002", transport], check=False)
        if result.returncode:
            category = ("received_reply_after_loss" if result.returncode == 74
                        else "probe_execution_failed")
            marker = result.stdout.strip()
            if marker in (b"echo_match", b"other_reply"):
                print("large blocked probe: " + transport + " " + marker.decode(), flush=True)
            raise RuntimeError("installed_large_" + transport + "_" + category)
