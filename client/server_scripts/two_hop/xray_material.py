"""Durable pair-owned VLESS/Reality identities, not an installation adapter.

Only the public key, short ID and client UUID enter the private native profile.
The Reality private key stays in the root-owned server material journal.
"""
import base64
import ipaddress
import json
import re
import secrets
import uuid

from exit_protocol_data import _initialize_material, canonical, command, validate_wireguard
from gateway_runtime import require


def validate(spec):
    require(isinstance(spec, dict) and set(spec) == {
        "protocol", "endpoint", "port", "network", "mtu", "transport",
        "serverName", "realityTarget",
    }, "invalid_xray_material_spec")
    require(spec["protocol"] == "amnezia-xray" and spec["transport"] == "tcp",
            "unsupported_xray_material_transport")
    validate_wireguard({name: spec[name] for name in ("endpoint", "port", "network", "mtu")}
                       | {"protocol": "amnezia-wireguard", "awg": {}})
    # Names, not URLs, ports, shell expressions or configurable socket routes.
    for name in ("serverName", "realityTarget"):
        value = spec[name]
        if name == "realityTarget" and isinstance(value, str):
            try:
                target = ipaddress.ip_address(value)
            except ValueError:
                pass
            else:
                require(target.version == 4 and target.is_global and str(target) == value,
                        "invalid_xray_reality_target_address")
                continue
        require(isinstance(value, str) and len(value) <= 253 and "." in value
                and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                        for label in value.split(".")), "invalid_xray_reality_name")
        try:
            ipaddress.ip_address(value)
        except ValueError:
            pass
        else:
            raise ValueError("xray_reality_name_is_numeric")


def _key(value):
    require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", value),
            "invalid_xray_reality_key")
    raw = base64.urlsafe_b64decode(value + "=")
    require(len(raw) == 32 and base64.urlsafe_b64encode(raw).decode().rstrip("=") == value,
            "noncanonical_xray_reality_key")
    return raw


def _public(private_key, run=command):
    # OpenSSL consumes the private key on stdin, never in argv or logs.
    der = bytes.fromhex("302e020100300506032b656e04220420") + _key(private_key)
    public_der = run(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"], der)
    prefix = bytes.fromhex("302a300506032b656e032100")
    require(len(public_der) == len(prefix) + 32 and public_der.startswith(prefix),
            "invalid_xray_derived_public_key")
    return base64.urlsafe_b64encode(public_der[len(prefix):]).decode().rstrip("=")


def _material(spec, private_key, public_key, client_id, short_id):
    server = {
        "log": {"loglevel": "none"},
        "inbounds": [{
            "tag": "pair-listener", "listen": "0.0.0.0", "port": spec["port"],
            "protocol": "vless",
            "settings": {"decryption": "none", "clients": [
                {"id": client_id, "flow": "xtls-rprx-vision"}]},
            "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
                "dest": spec["realityTarget"] + ":443", "serverNames": [spec["serverName"]],
                "privateKey": private_key, "shortIds": [short_id]}},
        }],
        "outbounds": [{"protocol": "freedom", "tag": "pair-egress"}],
    }
    native = {"outbounds": [{
        "protocol": "vless", "settings": {"vnext": [{
            "address": spec["endpoint"], "port": spec["port"],
            "users": [{"id": client_id, "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
        "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
            "serverName": spec["serverName"], "fingerprint": "chrome",
            "publicKey": public_key, "shortId": short_id}},
    }]}
    network = ipaddress.ip_network(spec["network"])
    return {"serverConfig": canonical(server).decode(), "nativeProfile": canonical(native).decode(),
            "serverAddress": f"{network[1]}/{network.prefixlen}", "mtu": spec["mtu"]}


def create(spec, run=command):
    validate(spec)
    private = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
    return _material(spec, private, _public(private, run), str(uuid.uuid4()), secrets.token_hex(8))


def validate_material(spec, material, run=command):
    validate(spec)
    try:
        server = json.loads(material["serverConfig"])
        reality = server["inbounds"][0]["streamSettings"]["realitySettings"]
        private, short_id = reality["privateKey"], reality["shortIds"][0]
        client_id = server["inbounds"][0]["settings"]["clients"][0]["id"]
        require(isinstance(client_id, str) and str(uuid.UUID(client_id)) == client_id
                and uuid.UUID(client_id).version == 4, "invalid_xray_client_id")
        require(isinstance(short_id, str) and re.fullmatch(r"[0-9a-f]{16}", short_id),
                "invalid_xray_short_id")
        expected = _material(spec, private, _public(private, run), client_id, short_id)
    except (KeyError, TypeError, IndexError):
        raise ValueError("invalid_xray_material") from None
    require(material == expected, "xray_material_changed")
    from client_config import proxy
    proxy(spec["protocol"], material["nativeProfile"], spec["endpoint"])


def initialize(directory, spec, binding):
    validate(spec)
    return _initialize_material(directory, spec, binding, lambda: create(spec), validate_material)
