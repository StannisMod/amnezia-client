#!/usr/bin/env python3
"""Opt-in faults on disposable roles only; never substitute diagnostic replies."""
import sys
import time

from installer_traffic_acceptance import call, wait


SIGNAL_RESPONDER = """
import os,signal,sys
from pathlib import Path
pids=[]
for path in Path('/proc').iterdir():
 if not path.name.isdigit(): continue
 try:
  if Path(os.readlink(path/'exe')).name == 'amnezia-two-hop-health': pids.append(int(path.name))
 except OSError: pass
assert len(pids)==1,'expected_one_owned_health_responder'
os.kill(pids[0], getattr(signal,sys.argv[1]))
"""
DNS_DENY = """table inet diagnostic_fixture {
 chain output {
  type filter hook output priority -300; policy accept;
  udp dport 53 drop
  tcp dport 53 drop
 }
}
"""


def main():
    client, entry, exit_host = sys.argv[1:4]

    def flag(name):
        if call(["exec", client, "test", "-f", "/run/two-hop-fixture/client-failed"],
                check=False).returncode == 0:
            raise RuntimeError("diagnostic_client_failed")
        return call(["exec", client, "test", "-f", "/run/two-hop-fixture/" + name],
                    check=False).returncode == 0

    def mark(name):
        call(["exec", client, "touch", "/run/two-hop-fixture/" + name])

    wait(lambda: flag("diagnostic-fixture-ready"), "diagnostic_install_not_reached", 1800)
    containers = call(["exec", exit_host, "docker", "ps", "-q", "--filter",
                       "label=org.amnezia.two-hop.role=exit"]).stdout.decode().split()
    assert len(containers) == 1, "expected_one_disposable_exit"
    target = containers[0]

    def nested(*args):
        return call(["exec", exit_host, "docker", "exec", target, *args])

    for stage in ("entry", "transit", "exit"):
        try:
            if stage == "entry":
                call(["exec", entry, "systemctl", "stop", "ssh.socket"], check=False)
                call(["exec", entry, "systemctl", "stop", "ssh.service"])
            elif stage == "transit":
                nested("python3", "-c", SIGNAL_RESPONDER, "SIGSTOP")
            else:
                # Real DNS egress denial; authenticated responder stays running.
                nested("python3", "-c",
                       "import subprocess,sys;subprocess.run(['nft','-f','-'],input=sys.argv[1].encode(),check=True)",
                       DNS_DENY)
            time.sleep(8)  # Existing readiness/cache/health intervals, not larger product deadlines.
            mark("diagnostic-" + stage + "-injected")
            wait(lambda: flag("diagnostic-" + stage + "-observed"), "diagnostic_" + stage + "_not_observed", 240)
        finally:
            if stage == "entry":
                call(["exec", entry, "systemctl", "start", "ssh.service"])
            elif stage == "transit":
                nested("python3", "-c", SIGNAL_RESPONDER, "SIGCONT")
            else:
                nested("nft", "delete", "table", "inet", "diagnostic_fixture")
        time.sleep(8)
        mark("diagnostic-" + stage + "-restored")
        wait(lambda: flag("diagnostic-" + stage + "-recovered"), "diagnostic_" + stage + "_not_recovered", 90)
    print("PASS: real entry SSH outage, suspended transit responder and exit DNS denial; "
          "installed QML observed each code/stale/recovery (controlled fixture)", flush=True)


if __name__ == "__main__":
    main()
