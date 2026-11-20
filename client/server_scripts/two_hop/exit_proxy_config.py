#!/usr/bin/env python3
"""Narrow private-health exception for an independently terminated exit proxy.

The host owner assigns the private /32 and starts the signed/HMAC responders.
This function only renders proxy routing; it neither deploys nor opens a port.
Existing user routing/outbounds remain unchanged except for this exact health
destination, which must be reachable even with a private-address egress guard.
"""
import copy
import ipaddress
import uuid

from gateway_runtime import require, private_v4


def render(native, pair_id, health_address, admin_port, client_port):
    require(isinstance(pair_id, str) and str(uuid.UUID(pair_id)) == pair_id
            and uuid.UUID(pair_id).int != 0, "invalid_exit_pair")
    address = ipaddress.ip_address(health_address)
    require(private_v4(address) and str(address) == health_address, "invalid_exit_health_address")
    require(type(admin_port) is int and type(client_port) is int
            and 1 <= admin_port <= 65535 and 1 <= client_port <= 65535
            and admin_port != client_port, "invalid_exit_health_ports")
    require(isinstance(native, dict) and isinstance(native.get("inbounds"), list)
            and isinstance(native.get("outbounds"), list) and bool(native["outbounds"]),
            "invalid_exit_proxy_config")
    result = copy.deepcopy(native)
    tag = "amnezia-two-hop-health-" + pair_id
    require(all(isinstance(outbound, dict) and outbound.get("tag") != tag
                for outbound in result["outbounds"]), "exit_health_outbound_conflict")
    routing = result.setdefault("routing", {})
    require(isinstance(routing, dict), "invalid_exit_proxy_routing")
    rules = routing.setdefault("rules", [])
    require(isinstance(rules, list) and all(isinstance(rule, dict) for rule in rules),
            "invalid_exit_proxy_rules")
    # finalRules are enforced after destination resolution, unlike a generic
    # routing exception alone. There is no freedom path to other private hosts.
    ports = f"{admin_port},{client_port}"
    result["outbounds"].append({
        "tag": tag, "protocol": "freedom",
        "settings": {"finalRules": [
            {"action": "allow", "ip": [health_address + "/32"], "port": ports},
            {"action": "block"},
        ]},
    })
    rules.insert(0, {
        "type": "field", "ip": [health_address + "/32"], "port": ports,
        "network": "tcp,udp", "outboundTag": tag,
    })
    return result
