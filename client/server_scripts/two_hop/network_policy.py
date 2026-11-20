#!/usr/bin/env python3
"""Fail-closed policy for an exclusively owned two-hop network namespace.

Entry and hop-client containers share this namespace, not their PID namespaces.
The hop client marks its transport UPLINK_MARK; IP entry servers mark encrypted
transport ENTRY_MARK. Proxy entry replies are recognized by conntrack, while
their newly originated connections go through the second tunnel.

Not a deployment orchestrator. Install before starting listeners/clients. Never
apply in a host or ordinary single-server namespace. Requires nftables and a
kernel supporting IPv4 route hooks and inet filter hooks.
"""
import argparse
import json
import re
import subprocess

UPLINK_MARK = "0xa200"
ENTRY_MARK = "0xa201"
VPN_MARK = "0xa202"
PROBE_MARK = "0xa203"
MASK = "0xffff"
TABLE = "202"
PRIORITIES = (10200, 10201, 10202, 10203)
NFT_TABLE = "amnezia_two_hop"


def interface(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,14}", value):
        raise ValueError("invalid_interface")
    return value


def plan(wan, tunnel, entry=None, ready=False, lease_seconds=10):
    wan, tunnel = interface(wan), interface(tunnel)
    entry = interface(entry) if entry is not None else None
    names = [name for name in (wan, tunnel, entry) if name is not None]
    if len(set(names)) != len(names) or "lo" in names:
        raise ValueError("interfaces_must_be_distinct_non_loopback")
    if not isinstance(ready, bool):
        raise ValueError("invalid_readiness")
    if type(lease_seconds) is not int or not 1 <= lease_seconds <= 60:
        raise ValueError("invalid_readiness_lease")
    entry_output = f'oifname "{entry}" oifname @transit accept' if entry else ""
    entry_forward = (
        f'iifname "{entry}" oifname "{tunnel}" oifname @transit accept\n'
        f'iifname "{tunnel}" oifname "{entry}" oifname @transit ct state established,related accept'
        if entry else "")
    ingress_mark = (
        f'iifname "{entry}" meta mark set (meta mark & 0xffff0000) | {VPN_MARK}'
        if entry else "")
    admitted = f'add element ip {NFT_TABLE} admitted {{ "{wan}" timeout {lease_seconds}s }}' if ready else ""
    transit_names = [tunnel, *([entry] if entry else [])]
    transit = (f'add element ip {NFT_TABLE} transit {{ ' + ", ".join(f'"{name}" timeout {lease_seconds}s' for name in transit_names)
               + " }") if ready else ""
    # Native nft expressions avoid dependence on the host's xtables compatibility
    # modules/backend. Replacing our tables is one atomic transaction. No flush
    # ruleset, foreign tables or global firewall policies are touched.
    nft = f"""
add table ip {NFT_TABLE}
flush table ip {NFT_TABLE}
table ip {NFT_TABLE} {{
    set admitted {{
        type ifname; flags timeout; timeout {lease_seconds}s;
    }}
    set transit {{
        type ifname; flags timeout; timeout {lease_seconds}s;
    }}
    chain route_output {{
        type route hook output priority -155; policy accept;
        ip daddr 127.0.0.0/8 return
        meta mark & {MASK} == 0 ct direction reply meta mark set (meta mark & 0xffff0000) | {ENTRY_MARK}
        meta mark & {MASK} == 0 meta mark set (meta mark & 0xffff0000) | {VPN_MARK}
    }}
    chain route_ingress {{
        type filter hook prerouting priority -155; policy accept;
        {ingress_mark}
    }}
    chain input {{
        type filter hook input priority -10; policy accept;
        iifname "{wan}" ct direction original iifname @admitted accept
        iifname "{wan}" ct direction original drop
    }}
    chain egress {{
        type filter hook postrouting priority 110; policy drop;
        oifname "lo" accept
        oifname "{tunnel}" meta mark & {MASK} == {PROBE_MARK} accept
        oifname "{tunnel}" oifname @transit accept
        {entry_output}
        oifname "{wan}" meta mark & {MASK} == {UPLINK_MARK} accept
        oifname "{wan}" meta mark & {MASK} == {ENTRY_MARK} oifname @admitted accept
    }}
    chain forward {{
        type filter hook forward priority -10; policy drop;
        {entry_forward}
    }}
    chain nat {{
        type nat hook postrouting priority 90; policy accept;
        oifname "{tunnel}" masquerade
    }}
}}
flush set ip {NFT_TABLE} admitted
flush set ip {NFT_TABLE} transit
{admitted}
{transit}
add table ip6 {NFT_TABLE}
flush table ip6 {NFT_TABLE}
table ip6 {NFT_TABLE} {{
    chain egress {{
        type filter hook postrouting priority 110; policy drop;
        oifname "lo" accept
    }}
    chain forward {{
        type filter hook forward priority -10; policy drop;
    }}
}}
"""
    rules = []
    for priority, mark, table in zip(PRIORITIES, (UPLINK_MARK, ENTRY_MARK, VPN_MARK, PROBE_MARK),
                                     ("main", "main", TABLE, TABLE)):
        rules.append(["ip", "-4", "rule", "add", "priority", str(priority),
                      "fwmark", f"{mark}/{MASK}", "lookup", table])
    return {
        "version": 1, "wan": wan, "tunnel": tunnel, "entry": entry, "ready": ready,
        "leaseSeconds": lease_seconds, "nft": nft,
        "rules": rules,
        "closedRoute": ["ip", "-4", "route", "replace", "blackhole", "default",
                        "table", TABLE, "metric", "32767"],
        "tunnelRoute": ["ip", "-4", "route", "replace", "default", "dev", tunnel,
                        "table", TABLE, "metric", "10"],
    }


def run(argv, data=None, check=True):
    result = subprocess.run(argv, input=data.encode() if data is not None else None,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            check=False, timeout=30)
    if check and result.returncode:
        raise RuntimeError("network_policy_command_failed")
    return result.returncode


def check_rule(item, priority):
    index = PRIORITIES.index(priority)
    expected_table = ("main", "main", TABLE, TABLE)[index]
    expected_mark = (UPLINK_MARK, ENTRY_MARK, VPN_MARK, PROBE_MARK)[index]
    allowed = {"priority", "src", "dst", "table", "fwmark", "fwmask"}
    return (
        str(item.get("table")) == expected_table
        and not (set(item) - allowed)
        and item.get("src", "all") == "all" and item.get("dst", "all") == "all"
        and int(str(item.get("fwmark", "0")), 0) == int(expected_mark, 0)
        and int(str(item.get("fwmask", "0xffffffff")), 0) == int(MASK, 0)
    )


def apply(policy):
    # Egress guards become effective atomically before routing is changed. Until
    # the marked route exists, an original user packet falling through to main
    # is still dropped on WAN. Postrouting sees the effective interface after
    # OUTPUT's mark-based reroute; an OUTPUT oif check would see the initial WAN
    # route on some kernels. No tunnel is needed to install the guard.
    run(["nft", "-f", "-"], policy["nft"])
    run(policy["closedRoute"])
    existing = json.loads(subprocess.check_output(["ip", "-j", "-4", "rule", "show"], timeout=30))
    for rule in policy["rules"]:
        priority = int(rule[5])
        at_priority = [item for item in existing if item["priority"] == priority]
        if at_priority:
            if len(at_priority) != 1 or not check_rule(at_priority[0], priority):
                raise RuntimeError("network_policy_rule_conflict")
        else:
            run(rule)
    if run(["ip", "link", "show", "dev", policy["tunnel"]], check=False) == 0:
        run(policy["tunnelRoute"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("render", "apply"))
    parser.add_argument("--wan", required=True)
    parser.add_argument("--tunnel", default="hop0")
    parser.add_argument("--entry")
    parser.add_argument("--ready", action="store_true",
                        help="open user admission only after an end-to-end health check")
    parser.add_argument("--lease-seconds", type=int, default=10)
    parser.add_argument("--dedicated-namespace", action="store_true")
    args = parser.parse_args()
    policy = plan(args.wan, args.tunnel, args.entry, args.ready, args.lease_seconds)
    if args.action == "render":
        print(json.dumps(policy, sort_keys=True))
    else:
        if not args.dedicated_namespace:
            parser.error("apply requires --dedicated-namespace; never use on the host")
        apply(policy)


if __name__ == "__main__":
    main()
