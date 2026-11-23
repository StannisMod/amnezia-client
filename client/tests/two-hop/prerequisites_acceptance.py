#!/usr/bin/env python3
"""Observe the actual root systemd recipe contract in an isolated prepared host."""
import base64
import hashlib
import os
from pathlib import Path
import subprocess
import time


def main():
    assert os.environ.get("AMNEZIA_TWO_HOP_PREREQUISITES_TEST") == "1"
    deadline = time.monotonic() + 30
    while subprocess.run(["systemctl", "show", "--property=Version"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5).returncode:
        assert time.monotonic() < deadline, "systemd_bus_startup_timeout"
        time.sleep(0.2)
    missing_package = os.environ.get("AMNEZIA_TWO_HOP_MISSING_PACKAGE_TEST") == "1"
    if missing_package:
        # Disposable container only: force the actual package-install branch.
        subprocess.run(["dpkg", "--remove", "docker-buildx"], check=True, timeout=60)
        assert subprocess.run(["docker", "buildx", "version"], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=15).returncode != 0
    recipe = Path("/src/client/server_scripts/two_hop_prerequisites.sh").read_bytes()
    binding = hashlib.sha256(recipe).hexdigest()
    unit = "amnezia-two-hop-prereq-" + binding + ".service"
    description = "amnezia-two-hop-prerequisites:" + binding
    environment = "AMNEZIA_RECIPE=" + base64.b64encode(recipe).decode()
    execution = '/bin/echo "$AMNEZIA_RECIPE" | /usr/bin/base64 -d | /bin/sh'
    subprocess.run([
        "/usr/bin/systemd-run", "--quiet", "--no-block", "--unit=" + unit,
        "--property=Description=" + description, "--property=Type=oneshot",
        "--property=RemainAfterExit=yes", "--property=User=root", "--property=Group=root",
        "--property=CPUQuota=200%", "--property=MemoryMax=4294967296", "--property=MemorySwapMax=0",
        "--property=TimeoutStartSec=1800", "--property=StandardOutput=null", "--property=StandardError=journal",
        "--property=Environment=" + environment, "/bin/sh", "-c", execution,
    ], check=True, timeout=30)
    properties = ("LoadState", "ActiveState", "SubState", "Result", "Description", "Environment", "ExecStart",
                  "User", "Group", "CPUQuotaPerSecUSec", "MemoryMax", "MemorySwapMax",
                  "TimeoutStartUSec", "RemainAfterExit", "ExecMainStatus")
    deadline = time.monotonic() + (600 if missing_package else 90)
    while True:
        raw = subprocess.check_output(["systemctl", "show", unit, "--property=" + ",".join(properties)], timeout=15)
        fields = dict(line.split("=", 1) for line in raw.decode().splitlines())
        if fields["ActiveState"] != "activating":
            break
        assert time.monotonic() < deadline, "prerequisite_job_timeout"
        time.sleep(0.2)
    assert len(fields) == 15
    assert fields["LoadState"] == "loaded" and fields["ActiveState"] == "active"
    assert fields["SubState"] == "exited" and fields["Result"] == "success" and fields["ExecMainStatus"] == "0"
    assert fields["Description"] == description and fields["Environment"] == environment
    prefix = "{ path=/bin/sh ; argv[]=/bin/sh -c " + execution.replace("$", "$$") + " ; ignore_errors=no ;"
    literal_prefix = "{ path=/bin/sh ; argv[]=/bin/sh -c " + execution + " ; ignore_errors=no ;"
    assert fields["ExecStart"].startswith((prefix, literal_prefix)), repr(fields["ExecStart"])
    assert fields["ExecStart"].count("path=") == fields["ExecStart"].count("argv[]=") == 1
    assert fields["User"] == fields["Group"] == "root"
    assert fields["CPUQuotaPerSecUSec"] == "2s" and fields["MemoryMax"] == "4294967296"
    assert fields["MemorySwapMax"] == "0" and fields["TimeoutStartUSec"] == "30min"
    assert fields["RemainAfterExit"] == "yes"
    subprocess.run(["systemctl", "restart", unit], check=True, timeout=90)
    if missing_package:
        subprocess.run(["docker", "buildx", "version"], check=True, timeout=15)
        print("PASS: missing docker-buildx installed by detached production recipe")
    print("PASS: detached source-bound prerequisite recipe, actual systemd exec/environment serialization, "
          "2CPU/4GiB limits, completion after launcher disconnect and idempotent prepared-host replay")


if __name__ == "__main__":
    main()
