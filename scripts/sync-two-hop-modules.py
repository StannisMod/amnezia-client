#!/usr/bin/env python3
"""Synchronize every two-hop module roster from modules.json.

The worker-module list used to be hand-maintained in six independent places:
the client bundle (twoHopWorkerBundle.cpp), the stage-transfer whitelist
(FILES), the bootstrap whitelist (MODULES), the runtime-context packaging
list (WORKERS), the image-job context validation (CONTEXT_WORKERS) and the
embedded resource list (serverScripts.qrc). Adding a module to one list and
missing another silently breaks fresh two-hop installs on every server;
this exact mistake (dns_runtime.py) happened three times.

client/server_scripts/two_hop/modules.json is the single hand-edited source
of truth. This script regenerates the six derived sites from it, and
--check (invoked by the worker-bundle consistency test in CI) fails when
any site drifts.

Sets:
  bundle            worker modules the client delivers over SSH
  delivery          trusted transfer/bootstrap programs embedded beside them
  context           two_hop members packaged into the runtime image context
                    (may include container-only files such as entry_runtime.py
                    and must exclude host-only workers)
  transferPayloads  non-module payloads accepted by stage_transfer.py
"""
import argparse
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "client" / "server_scripts" / "two_hop"
MODULES_FILE = SCRIPTS / "modules.json"
MARKER = ("Generated from client/server_scripts/two_hop/modules.json by "
          "scripts/sync-two-hop-modules.py; do not edit here.")

MODULE_NAME = re.compile(r"[a-z0-9_]+\.py\Z")
PAYLOAD_NAME = re.compile(r"[a-z-]+\.pending\Z")
FIELDS = {"version", "bundle", "delivery", "context", "transferPayloads"}


def unique(names):
    return len(set(names)) == len(names)


def load():
    data = json.loads(MODULES_FILE.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data) != FIELDS or data["version"] != 1:
        raise ValueError("invalid_modules_json_shape")
    for field in FIELDS - {"version"}:
        values = data[field]
        if (not isinstance(values, list) or not values
                or not all(isinstance(name, str) for name in values) or not unique(values)):
            raise ValueError(f"invalid_modules_json_{field}")
    pattern = {"transferPayloads": PAYLOAD_NAME}
    for field in ("bundle", "delivery", "context"):
        pattern[field] = MODULE_NAME
    for field, rule in pattern.items():
        for name in data[field]:
            if rule.match(name) is None:
                raise ValueError(f"invalid_modules_json_name_{field}")
    # bundle and context legitimately overlap; only the trusted delivery
    # programs and the transfer payloads must stay outside both rosters.
    for other in ("bundle", "context"):
        if set(data["delivery"]) & set(data[other]):
            raise ValueError(f"modules_json_delivery_{other}_overlap")
    if set(data["bundle"]) & set(data["transferPayloads"]) \
            or set(data["context"]) & set(data["transferPayloads"]):
        raise ValueError("modules_json_payload_overlap")
    for field in ("bundle", "delivery", "context"):
        for name in data[field]:
            if not (SCRIPTS / name).is_file():
                raise ValueError(f"missing_module_file_{name}")
    return data


def python_block(assignment, names, kind):
    opener, closer = ("{", "}") if kind == "set" else ("(", ")")
    lines = [f"# {MARKER}", f"{assignment} {opener}"]
    lines += [f'    "{name}",' for name in sorted(names)]
    lines.append(closer)
    return "\n".join(lines)


def replace_site(text, pattern, replacement):
    match = pattern.search(text)
    if match is None:
        raise ValueError(f"site_not_found_{pattern.pattern}")
    start = match.start()
    # Absorb an existing marker line directly above the matched block.
    if start > 0 and text[start - 1] == "\n":
        previous_end = start - 1
        previous_start = text.rfind("\n", 0, previous_end) + 1
        if MARKER in text[previous_start:previous_end]:
            start = previous_start
    return text[:start] + replacement + text[match.end():]


def sites(data):
    files = SCRIPTS / "stage_transfer.py", SCRIPTS / "bootstrap_workers.py", \
        SCRIPTS / "image_job.py", REPO / "client/core/controllers/selfhosted/twoHopWorkerBundle.cpp", \
        REPO / "scripts/package-two-hop-runtime.py", REPO / "client/server_scripts/serverScripts.qrc"
    return {
        files[0]: (
            re.compile(r"^FILES = \{.*?\}", re.M | re.S),
            lambda: python_block("FILES =", set(data["bundle"]) | set(data["transferPayloads"]), "set"),
        ),
        files[1]: (
            re.compile(r"^MODULES = \(.*?\)", re.M | re.S),
            lambda: python_block("MODULES =", data["bundle"], "tuple"),
        ),
        files[2]: (
            re.compile(r"^CONTEXT_WORKERS = \(.*?\)", re.M | re.S),
            lambda: python_block("CONTEXT_WORKERS =", data["context"], "tuple"),
        ),
        files[3]: (
            re.compile(r"^    const QStringList modules \{.*?\};", re.M | re.S),
            lambda: "    // " + MARKER + "\n    const QStringList modules {\n" + "".join(
                f'        "{name}",\n' for name in sorted(data["bundle"])) + "    };",
        ),
        files[4]: (
            re.compile(r"^WORKERS = \(.*?\)", re.M | re.S),
            lambda: python_block("WORKERS =", data["context"], "tuple"),
        ),
        files[5]: (
            re.compile(r"(?:        <file>two_hop/[^\n]*</file>\n)+"),
            lambda: "        <!-- " + MARKER + " -->\n" + "".join(
                f'        <file>two_hop/{name}</file>\n'
                for name in sorted(set(data["bundle"]) | set(data["delivery"]))),
        ),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="fail when any derived site differs from modules.json")
    arguments = parser.parse_args()
    data = load()
    drifted = []
    for path, (pattern, render) in sites(data).items():
        text = path.read_text(encoding="utf-8")
        updated = replace_site(text, pattern, render())
        if updated != text:
            drifted.append(path)
            if not arguments.check:
                path.write_text(updated, encoding="utf-8")
    if drifted:
        for path in drifted:
            print(f"drifted: {path.relative_to(REPO)}")
        action = "rerun scripts/sync-two-hop-modules.py" if arguments.check \
            else "regenerated"
        print(f"{action} from {MODULES_FILE.relative_to(REPO)}")
        return 1 if arguments.check else 0
    print(f"all module rosters match {MODULES_FILE.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, json.JSONDecodeError, re.error) as failure:
        print(f"sync-two-hop-modules: {failure}", file=sys.stderr)
        sys.exit(2)
