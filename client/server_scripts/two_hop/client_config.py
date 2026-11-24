"""Convert an issued service-client profile to a server-side hop client.

Only generated native profiles, not arbitrary user scripts, enter this boundary.
Returned strings contain secrets and must be written to private files, never
printed in logs, command arguments or journal receipts.
"""
import base64
import copy
import ipaddress
import json
import re
import shlex

from network_policy import UPLINK_MARK

WG_PROTOCOLS = {"amnezia-awg", "amnezia-awg2", "amnezia-wireguard"}
PROXY_PROTOCOLS = {"amnezia-xray", "amnezia-ssxray"}
PROTOCOLS = WG_PROTOCOLS | PROXY_PROTOCOLS | {"amnezia-openvpn"}
AWG_FIELDS = {
    "Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4",
    "I1", "I2", "I3", "I4", "I5", "HeaderProtectionKey", "ContentPaddingAddition",
    "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout",
    "MaxHandshakeAttempts", "RandomTrailers", "DisableCookies",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def key(value):
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        raise ValueError("invalid_vpn_key") from None
    require(len(decoded) == 32 and base64.b64encode(decoded).decode() == value, "invalid_vpn_key")
    return value


def address(value):
    result = ipaddress.ip_address(value)
    require(result.version == 4, "hop_transport_requires_ipv4")
    require(not result.is_unspecified and not result.is_multicast, "invalid_endpoint")
    return str(result)


def port(value):
    require(str(value).isdecimal() and 1 <= int(value) <= 65535, "invalid_port")
    return int(value)


def wireguard(protocol, native, endpoint_ip, mtu):
    sections = {}
    current = None
    for raw in native.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line in ("[Interface]", "[Peer]"):
            current = line[1:-1]
            require(current not in sections, "multiple_vpn_sections")
            sections[current] = {}
            continue
        require(current is not None and "=" in line, "invalid_vpn_profile")
        name, value = (item.strip() for item in line.split("=", 1))
        require(name not in sections[current], "duplicate_vpn_field")
        require(len(value) <= 4096 and not any(ord(c) < 32 for c in value), "invalid_vpn_value")
        require("$" not in value, "unresolved_vpn_template")
        sections[current][name] = value
    require(set(sections) == {"Interface", "Peer"}, "invalid_vpn_sections")
    interface, peer = sections["Interface"], sections["Peer"]
    allowed_interface = {"Address", "DNS", "PrivateKey", "MTU", "ListenPort"}
    if protocol != "amnezia-wireguard":
        allowed_interface |= AWG_FIELDS
    require(not (set(interface) - allowed_interface), "unsupported_vpn_interface_field")
    require(not (set(peer) - {"PublicKey", "PresharedKey", "AllowedIPs", "Endpoint", "PersistentKeepalive"}),
            "unsupported_vpn_peer_field")
    require({"Address", "PrivateKey"} <= set(interface), "missing_vpn_identity")
    require({"PublicKey", "Endpoint", "AllowedIPs"} <= set(peer), "missing_vpn_peer")
    addresses = [ipaddress.ip_interface(item.strip()) for item in interface["Address"].split(",")]
    ipv4 = [item for item in addresses if item.version == 4]
    require(len(ipv4) == 1, "hop_requires_one_ipv4_address")
    endpoint = peer["Endpoint"]
    require(endpoint.count(":") == 1, "invalid_vpn_endpoint")
    host, raw_port = endpoint.rsplit(":", 1)
    require(bool(host.strip()), "invalid_vpn_endpoint")
    allowed = [ipaddress.ip_network(item.strip(), strict=False) for item in peer["AllowedIPs"].split(",")]
    require(ipaddress.ip_network("0.0.0.0/0") in allowed, "hop_requires_default_allowed_ip")
    lines = [
        "[Interface]", f"PrivateKey = {key(interface['PrivateKey'])}",
        f"Address = {ipv4[0]}", f"MTU = {mtu}", "Table = off", f"FwMark = {UPLINK_MARK}",
    ]
    if "ListenPort" in interface:
        lines.append(f"ListenPort = {port(interface['ListenPort'])}")
    for name in sorted(AWG_FIELDS & set(interface)):
        if interface[name]:
            lines.append(f"{name} = {interface[name]}")
    lines += ["", "[Peer]", f"PublicKey = {key(peer['PublicKey'])}"]
    if peer.get("PresharedKey"):
        lines.append(f"PresharedKey = {key(peer['PresharedKey'])}")
    keepalive = peer.get("PersistentKeepalive", "25")
    require(keepalive.isdecimal() and 0 <= int(keepalive) <= 65535, "invalid_keepalive")
    lines += ["AllowedIPs = 0.0.0.0/0", f"Endpoint = {endpoint_ip}:{port(raw_port)}",
              f"PersistentKeepalive = {int(keepalive)}", ""]
    return {"kind": "ip", "fileName": "hop0.conf", "content": "\n".join(lines),
            "interface": "hop0", "tool": "wg-quick" if protocol == "amnezia-wireguard" else "awg-quick"}


def openvpn(native, endpoint_ip, mtu):
    # Route and resolver ownership belongs to the namespace policy, not pushed
    # OpenVPN configuration. External files, plugins and executable hooks are
    # never admitted to this generated service profile.
    safe = {
        "client", "proto", "resolv-retry", "nobind", "persist-key", "persist-tun", "disable-dco",
        "ncp-disable", "cipher", "data-ciphers", "data-ciphers-fallback", "auth",
        "verb", "mute", "tls-client", "tls-version-min", "tls-version-max",
        "tls-cipher", "tls-ciphersuites", "key-direction", "remote-cert-tls",
        "verify-x509-name", "auth-nocache", "reneg-sec", "ping", "ping-restart",
        "connect-timeout", "connect-retry", "connect-retry-max", "explicit-exit-notify",
        "sndbuf", "rcvbuf", "fast-io", "mssfix", "fragment", "allow-compression",
        "compress", "comp-lzo", "pull",
    }
    dropped = {"dev", "dev-type", "redirect-gateway", "dhcp-option", "block-outside-dns",
               "tun-mtu", "route", "route-ipv6"}
    blocks = {"ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"}
    lines, found_blocks, remotes = [], set(), []
    current = None
    for raw in native.splitlines():
        line = raw.strip()
        if current is not None:
            if line == f"</{current}>":
                current = None
            elif line.startswith("<"):
                raise ValueError("invalid_inline_vpn_block")
            lines.append(raw)
            continue
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("<"):
            name = line[1:-1] if line.endswith(">") else ""
            require(name in blocks and name not in found_blocks, "unsupported_inline_vpn_block")
            found_blocks.add(name)
            current = name
            lines.append(line)
            continue
        tokens = shlex.split(line, comments=True)
        require(bool(tokens), "invalid_openvpn_directive")
        directive = tokens[0].removeprefix("--")
        if directive == "remote":
            require(3 <= len(tokens) <= 4, "invalid_openvpn_remote")
            transport = tokens[3] if len(tokens) == 4 else None
            require(transport is None or transport in ("udp", "udp4", "tcp", "tcp4", "tcp-client", "tcp4-client"),
                    "unsupported_openvpn_remote_transport")
            remotes.append((port(tokens[2]), transport))
        elif directive in safe:
            lines.append(" ".join(shlex.quote(token) for token in [directive, *tokens[1:]]))
        else:
            require(directive in dropped, "unsupported_openvpn_directive")
    require(current is None and len(remotes) == 1, "invalid_openvpn_profile")
    require({"ca", "cert", "key"} <= found_blocks, "missing_openvpn_identity")
    remote_port, remote_transport = remotes[0]
    lines += [
        f"remote {endpoint_ip} {remote_port}" + (f" {remote_transport}" if remote_transport else ""),
        "dev hop0", "dev-type tun", "verb 0",
        f"tun-mtu {mtu}", f"mark {int(UPLINK_MARK, 0)}",
        "script-security 1", "route-noexec", "route-nopull",
        'pull-filter ignore "redirect-gateway"', 'pull-filter ignore "dhcp-option"',
        "",
    ]
    return {"kind": "ip", "fileName": "hop0.ovpn", "content": "\n".join(lines),
            "interface": "hop0", "tool": "openvpn"}


def proxy(protocol, native, endpoint_ip):
    try:
        config = json.loads(native)
    except (ValueError, TypeError):
        raise ValueError("invalid_proxy_profile") from None
    require(isinstance(config, dict) and isinstance(config.get("outbounds"), list)
            and len(config["outbounds"]) == 1, "one_proxy_outbound_required")
    outbound = copy.deepcopy(config["outbounds"][0])
    expected = "vless" if protocol == "amnezia-xray" else "shadowsocks"
    require(isinstance(outbound, dict) and outbound.get("protocol") == expected, "wrong_proxy_protocol")
    require(not (set(outbound) - {"protocol", "settings", "streamSettings", "mux", "tag"}),
            "unsupported_proxy_outbound")
    settings = outbound.get("settings")
    require(isinstance(settings, dict), "invalid_proxy_settings")
    collection = "vnext" if expected == "vless" else "servers"
    servers = settings.get(collection)
    require(isinstance(servers, list) and len(servers) == 1 and isinstance(servers[0], dict),
            "one_proxy_endpoint_required")
    port(servers[0].get("port"))
    servers[0]["address"] = endpoint_ip
    stream = outbound.setdefault("streamSettings", {})
    require(isinstance(stream, dict), "invalid_proxy_transport")
    sockopt = stream.setdefault("sockopt", {})
    require(isinstance(sockopt, dict) and not sockopt.get("dialerProxy"), "proxy_detour_not_allowed")
    sockopt["mark"] = int(UPLINK_MARK, 0)
    sockopt["domainStrategy"] = "UseIPv4"
    outbound["tag"] = "hop-client"
    # No freedom fallback, DNS interception, remote SOCKS listener or inherited
    # routing/API hooks from an administrator-device profile.
    rendered = {
        "log": {"loglevel": "none"},
        "inbounds": [{"tag": "hop-bridge", "listen": "127.0.0.1", "port": 10820,
                      "protocol": "socks", "settings": {"auth": "noauth", "udp": True,
                                                       "ip": "127.0.0.1"}}],
        "outbounds": [outbound],
    }
    return {"kind": "proxy", "fileName": "hop-client.json",
            "content": json.dumps(rendered, separators=(",", ":")),
            "interface": "hop0", "tool": "xray", "socksPort": 10820}


def render(protocol, native, endpoint_ip, mtu=1420):
    require(protocol in PROTOCOLS, "unsupported_two_hop_protocol")
    require(isinstance(native, str) and len(native.encode()) <= 1024 * 1024 and "\x00" not in native,
            "invalid_native_profile")
    require(type(mtu) is int and 576 <= mtu <= 1500, "invalid_mtu")
    endpoint_ip = address(endpoint_ip)
    if protocol in WG_PROTOCOLS:
        return wireguard(protocol, native, endpoint_ip, mtu)
    if protocol == "amnezia-openvpn":
        return openvpn(native, endpoint_ip, mtu)
    return proxy(protocol, native, endpoint_ip)
