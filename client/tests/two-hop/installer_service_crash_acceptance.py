"""Opt-in real installed-service process crash, not a UI/helper crash."""
import json
import os

from installer_traffic_acceptance import call, wait
from installer_native_children_acceptance import snapshot_native_children, require_native_children_gone


def service_crash(client, selected, direct, flag, publish):
    """Caller supplies the same independent selected/DIRECT packet assertions."""
    def main_pid():
        return int(call(["exec", client, "systemctl", "show", "AmneziaVPN",
                         "--property=MainPID", "--value"]).stdout.strip())

    before = main_pid()
    if before <= 1:
        raise RuntimeError("installed_service_not_running_before_crash")
    # Kill only the actual installed service MainPID. Do not substitute a test
    # tunnel/helper or relabel a UI process crash as a service crash.
    owner = json.loads(call(["exec", client, "python3", "-c",
        "import json,os,sys;pid=int(sys.argv[1]);"
        "print(json.dumps({'pid':pid,'exe':os.readlink('/proc/'+str(pid)+'/exe'),"
        "'start':open('/proc/'+str(pid)+'/stat').read().rsplit(')',1)[1].split()[19]}))",
        str(before)]).stdout)
    if owner["exe"] != "/opt/AmneziaVPN/bin/AmneziaVPN-service":
        raise RuntimeError("unexpected_installed_service_executable")
    children = snapshot_native_children(client, before,
        required=os.environ.get("AMNEZIA_TWO_HOP_INSTALL_NATIVE_CHILD_REQUIRED") == "1")
    call(["exec", client, "systemctl", "kill", "--kill-whom=main", "--signal=KILL", "AmneziaVPN"])
    publish("service-crashed")
    wait(lambda: flag("app-service-lost"), "service_crash_signed_status_not_revoked", 45)
    for _ in range(3):
        for transport in ("tcp", "udp"):
            if not selected(transport):
                raise RuntimeError("service_crash_selected_flow_received_reply")
            if not direct(transport):
                raise RuntimeError("service_crash_broke_direct_flow")
    require_native_children_gone(client, children)
    if children:
        print("PASS: exact installed OpenVPN child generation terminated after service MainPID SIGKILL",
              flush=True)
    # Use the normal installed unit and actual startup, not a native fallback.
    call(["exec", client, "systemctl", "start", "AmneziaVPN"])
    wait(lambda: main_pid() > 1 and main_pid() != before, "installed_service_restart_timeout", 45)
    publish("service-restarted")
    wait(lambda: flag("app-service-recovered"), "service_crash_reconnect_timeout", 120)
    print("PASS: actual installed service MainPID SIGKILL revokes signed Connected; "
          "selected TCP/UDP zero replies and DIRECT survives; fresh reconnect observed "
          "(not OS/physical reboot evidence)", flush=True)
