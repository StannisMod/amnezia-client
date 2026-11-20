"""Pair-owned exit protocol data; returned values are PRIVATE, never receipts.

This renderer neither publishes data nor starts listeners. A durable host job
must retain its output before acknowledging generation or transferring a client.
Only WireGuard-family material is implemented here so far.
"""
import ipaddress
import subprocess

from client_config import AWG_FIELDS, WG_PROTOCOLS, address, key, wireguard
from gateway_runtime import private_v4, require


def command(arguments, data=None):
    result = subprocess.run(arguments, input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=15, check=False)
    require(result.returncode == 0 and len(result.stdout) <= 4096,
            "exit_protocol_key_generation_failed")
    return result.stdout


def create_wireguard(spec, run=command):
    require(isinstance(spec, dict) and set(spec) == {
        "protocol", "endpoint", "port", "network", "mtu", "awg"
    }, "invalid_exit_wireguard_spec")
    protocol = spec["protocol"]
    require(protocol in WG_PROTOCOLS, "unsupported_exit_wireguard_protocol")
    endpoint = address(spec["endpoint"])
    require(endpoint == spec["endpoint"], "noncanonical_exit_endpoint")
    require(type(spec["port"]) is int and 1 <= spec["port"] <= 65535,
            "invalid_exit_wireguard_port")
    require(type(spec["mtu"]) is int and 576 <= spec["mtu"] <= 1420,
            "invalid_exit_wireguard_mtu")
    network = ipaddress.ip_network(spec["network"], strict=True)
    require(network.version == 4 and 16 <= network.prefixlen <= 29
            and str(network) == spec["network"]
            and private_v4(network.network_address) and private_v4(network.broadcast_address)
            and ipaddress.ip_address(endpoint) not in network, "invalid_exit_wireguard_network")
    parameters = spec["awg"]
    require(isinstance(parameters, dict) and set(parameters) <= AWG_FIELDS
            and (protocol != "amnezia-wireguard" or not parameters),
            "invalid_exit_awg_parameters")
    for value in parameters.values():
        require(isinstance(value, str) and 1 <= len(value) <= 4096
                and all(32 <= ord(c) < 127 for c in value)
                and "$" not in value and "#" not in value,
                "invalid_exit_awg_value")
    tool = "wg" if protocol == "amnezia-wireguard" else "awg"

    def generate(option, data=None):
        return key(run([tool, option], data).decode("ascii").strip())

    server_private = generate("genkey")
    server_public = generate("pubkey", (server_private + "\n").encode())
    client_private = generate("genkey")
    client_public = generate("pubkey", (client_private + "\n").encode())
    psk = generate("genpsk")
    require(server_public != client_public, "duplicate_exit_wireguard_keys")
    server_address, client_address = str(network[1]), str(network[2])
    awg = "".join(name + " = " + value + "\n" for name, value in sorted(parameters.items()))
    server = (f"[Interface]\nPrivateKey = {server_private}\nListenPort = {spec['port']}\n{awg}"
              f"[Peer]\nPublicKey = {client_public}\nPresharedKey = {psk}\n"
              f"AllowedIPs = {client_address}/32\n")
    native = (f"[Interface]\nPrivateKey = {client_private}\nAddress = {client_address}/32\n"
              f"MTU = {spec['mtu']}\n{awg}[Peer]\nPublicKey = {server_public}\n"
              f"PresharedKey = {psk}\nAllowedIPs = 0.0.0.0/0\n"
              f"Endpoint = {endpoint}:{spec['port']}\nPersistentKeepalive = 15\n")
    # Apply the same adapter boundary used by the gateway before publishing.
    wireguard(protocol, native, endpoint, spec["mtu"])
    return {"serverConfig": server, "nativeProfile": native,
            "serverAddress": f"{server_address}/{network.prefixlen}", "mtu": spec["mtu"]}
