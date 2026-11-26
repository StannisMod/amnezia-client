"""Private entry-user issuance adapters; no listener mutation or export authority.

The caller must journal desired membership before applying it, and bind private
profile delivery to the active pair. This module never changes base identities.
"""
import copy
import datetime
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import uuid

from client_config import key, openvpn, wireguard
from exit_protocol_data import canonical, command, publish_bytes
from gateway_runtime import require
from import_staged import check_directory


def user_id(value):
    require(isinstance(value, str) and str(uuid.UUID(value)) == value
            and uuid.UUID(value).version == 4, "invalid_entry_user_id")
    return value


def _replace_field(native, field, value):
    pattern = rf"(?m)^{re.escape(field)} = [^\n]*$"
    require(len(re.findall(pattern, native)) == 1, "ambiguous_entry_user_field")
    return re.sub(pattern, lambda _: f"{field} = {value}", native)


def _block(native, name):
    matches = list(re.finditer(rf"<{name}>\n(.*?)</{name}>", native, re.S))
    require(len(matches) == 1, "ambiguous_entry_user_identity_block")
    return matches[0]


def issue(spec, material, identifier, directory, address=None, run=command):
    """Return PRIVATE native profile and listener membership, never a receipt."""
    user_id(identifier)
    check_directory(Path(directory), os.geteuid())
    protocol = spec["protocol"]
    if protocol in ("amnezia-wireguard", "amnezia-awg2"):
        from exit_protocol_data import validate_wireguard, _validate_wireguard_material
        _, _, network, _ = validate_wireguard(spec)
        _validate_wireguard_material(spec, material)
        assigned = ipaddress.ip_address(address)
        require(assigned.version == 4 and assigned in network
                and assigned not in (network.network_address, network.broadcast_address, network[1], network[2]),
                "invalid_entry_user_address")
        tool = "wg" if protocol == "amnezia-wireguard" else "awg"
        private = key(run([tool, "genkey"]).decode().strip())
        public = key(run([tool, "pubkey"], (private + "\n").encode()).decode().strip())
        psk = key(run([tool, "genpsk"]).decode().strip())
        native = _replace_field(material["nativeProfile"], "PrivateKey", private)
        native = _replace_field(native, "Address", f"{assigned}/32")
        native = _replace_field(native, "PresharedKey", psk)
        wireguard(protocol, native, spec["endpoint"], spec["mtu"])
        return {"nativeProfile": native, "membership": {
            "publicKey": public, "presharedKey": psk, "address": str(assigned)}}
    require(address is None, "address_on_nonip_entry_user")
    if protocol == "amnezia-xray":
        from xray_material import validate_material
        validate_material(spec, material)
        native = json.loads(material["nativeProfile"])
        # Public management IDs must never double as VLESS bearer credentials.
        identity = str(uuid.uuid4())
        native["outbounds"][0]["settings"]["vnext"][0]["users"][0]["id"] = identity
        return {"nativeProfile": canonical(native).decode(),
                "membership": {"id": identity, "flow": "xtls-rprx-vision"}}
    require(protocol == "amnezia-openvpn", "entry_protocol_has_no_individual_users")
    from openvpn_material import validate_material
    validate_material(spec, material)
    native = material["nativeProfile"]
    ca = _block(native, "ca").group(1)
    with tempfile.TemporaryDirectory(prefix=".entry-user-", dir=directory) as scratch:
        root = Path(scratch)
        publish_bytes(root / "ca.crt", ca.encode())
        publish_bytes(root / "ca.key", material["caPrivateKey"].encode())
        publish_bytes(root / "extensions", b"basicConstraints=critical,CA:FALSE\n"
                      b"keyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n")
        subject = "two-hop-user-" + identifier
        serial = secrets.token_hex(16)
        run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-nodes", "-keyout", str(root / "client.key"), "-out", str(root / "client.csr"),
             "-subj", "/CN=" + subject])
        run(["openssl", "x509", "-req", "-in", str(root / "client.csr"), "-CA", str(root / "ca.crt"),
             "-CAkey", str(root / "ca.key"), "-set_serial", "0x" + serial,
             "-out", str(root / "client.crt"), "-days", "3650", "-extfile", str(root / "extensions")])
        for name, file in (("cert", root / "client.crt"), ("key", root / "client.key")):
            block = _block(native, name)
            native = native[:block.start(1)] + file.read_text() + native[block.end(1):]
        openvpn(native, spec["endpoint"], spec["mtu"])
        return {"nativeProfile": native, "membership": {"serial": serial, "subject": subject}}


def _openvpn_member(member):
    require(isinstance(member, dict) and set(member) == {"serial", "subject"}
            and isinstance(member["serial"], str)
            and re.fullmatch(r"[0-9a-f]{32}", member["serial"])
            and int(member["serial"], 16) > 2
            and isinstance(member["subject"], str)
            and member["subject"].startswith("two-hop-user-"),
            "invalid_entry_user_openvpn_membership")
    user_id(member["subject"][len("two-hop-user-"):])


def render_server(spec, material, active, revoked=(), directory=None, run=command):
    """Render desired membership; the owner must persist it before application."""
    require(isinstance(active, list) and len(active) <= 1024, "invalid_entry_user_membership")
    protocol = spec["protocol"]
    if protocol == "amnezia-ssxray":
        from exit_protocol_data import _shadowsocks_material, _validate_shadowsocks_material
        require(len(active) == 1 and not revoked and isinstance(active[0], dict)
                and set(active[0]) == {"password"}, "invalid_shared_shadowsocks_identity")
        candidate = _shadowsocks_material(spec, active[0]["password"])
        _validate_shadowsocks_material(spec, candidate)
        return candidate["serverConfig"]
    if protocol == "amnezia-openvpn":
        from openvpn_material import validate_material
        validate_material(spec, material)
        require(isinstance(revoked, (list, tuple)) and len(revoked) <= 4096,
                "invalid_entry_user_revocations")
        serials, subjects = set(), set()
        for member in [*active, *revoked]:
            _openvpn_member(member)
            require(member["serial"] not in serials and member["subject"] not in subjects,
                    "conflicting_entry_user_openvpn_membership")
            serials.add(member["serial"])
            subjects.add(member["subject"])
        if not revoked:
            return material["serverConfig"]
        require(directory is not None, "private_openvpn_revocation_directory_required")
        check_directory(Path(directory), os.geteuid())
        with tempfile.TemporaryDirectory(prefix=".entry-crl-", dir=directory) as scratch:
            root = Path(scratch)
            require(re.fullmatch(r"[A-Za-z0-9_./-]+", str(root)), "unsafe_openvpn_crl_path")
            publish_bytes(root / "ca.crt", _block(material["nativeProfile"], "ca").group(1).encode())
            publish_bytes(root / "ca.key", material["caPrivateKey"].encode())
            now = datetime.datetime.now(datetime.timezone.utc)
            revoked_at = now.strftime("%y%m%d%H%M%SZ")
            expires = (now + datetime.timedelta(days=3660)).strftime("%y%m%d%H%M%SZ")
            index = "".join(f"R\t{expires}\t{revoked_at}\t{member['serial'].upper()}\tunknown\t"
                            f"/CN={member['subject']}\n" for member in revoked)
            publish_bytes(root / "index", index.encode())
            publish_bytes(root / "crlnumber", b"01\n")
            config = (f"[ca]\ndefault_ca=pair\n[pair]\ndatabase={root}/index\n"
                      f"certificate={root}/ca.crt\nprivate_key={root}/ca.key\n"
                      f"crlnumber={root}/crlnumber\ndefault_md=sha256\ndefault_crl_days=3650\n")
            publish_bytes(root / "openssl.cnf", config.encode())
            run(["openssl", "ca", "-gencrl", "-batch", "-config", str(root / "openssl.cnf"),
                 "-out", str(root / "crl.pem")])
            crl = (root / "crl.pem").read_text()
            require(crl.startswith("-----BEGIN X509 CRL-----\n")
                    and crl.endswith("-----END X509 CRL-----\n"), "invalid_entry_user_crl")
            return material["serverConfig"] + f"\n<crl-verify>\n{crl}</crl-verify>\n"
    if protocol in ("amnezia-wireguard", "amnezia-awg2"):
        addresses, identities = set(), set()
        network = ipaddress.ip_network(spec["network"])
        result = material["serverConfig"]
        for member in active:
            require(isinstance(member, dict) and set(member) == {"publicKey", "presharedKey", "address"},
                    "invalid_entry_user_wireguard_membership")
            public, psk = key(member["publicKey"]), key(member["presharedKey"])
            address = ipaddress.ip_address(member["address"])
            require(address in network and address not in
                    (network.network_address, network.broadcast_address, network[1], network[2])
                    and str(address) == member["address"]
                    and address not in addresses and public not in identities
                    and f"PublicKey = {public}\n" not in material["serverConfig"],
                    "conflicting_entry_user_wireguard_membership")
            addresses.add(address)
            identities.add(public)
            result += (f"\n[Peer]\nPublicKey = {public}\nPresharedKey = {psk}\n"
                       f"AllowedIPs = {address}/32\n")
        return result
    require(protocol == "amnezia-xray", "entry_membership_requires_protocol_owner")
    result = json.loads(material["serverConfig"])
    clients = result["inbounds"][0]["settings"]["clients"]
    identities = {client["id"] for client in clients}
    for member in active:
        require(isinstance(member, dict) and set(member) == {"id", "flow"}
                and member["flow"] == "xtls-rprx-vision"
                and user_id(member["id"]) not in identities, "invalid_entry_user_vless_membership")
        identities.add(member["id"])
        clients.append(copy.deepcopy(member))
    return canonical(result).decode()
