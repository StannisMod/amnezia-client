"""Private OpenVPN material primitive; not an installation authorization API."""
import ipaddress
import os
from pathlib import Path
import tempfile

from client_config import address, openvpn
from exit_protocol_data import _initialize_material, command
from gateway_runtime import private_v4, require
from import_staged import check_directory


def validate(spec):
    require(isinstance(spec, dict) and set(spec) == {
        "protocol", "endpoint", "port", "network", "mtu", "transport"
    } and spec["protocol"] == "amnezia-openvpn", "invalid_openvpn_material_spec")
    require(address(spec["endpoint"]) == spec["endpoint"], "invalid_openvpn_material_endpoint")
    require(type(spec["port"]) is int and 1 <= spec["port"] <= 65535,
            "invalid_openvpn_material_port")
    require(type(spec["mtu"]) is int and 576 <= spec["mtu"] <= 1420,
            "invalid_openvpn_material_mtu")
    require(spec["transport"] in ("udp", "tcp"), "invalid_openvpn_material_transport")
    network = ipaddress.ip_network(spec["network"], strict=True)
    require(network.version == 4 and 16 <= network.prefixlen <= 29
            and str(network) == spec["network"]
            and private_v4(network.network_address) and private_v4(network.broadcast_address)
            and ipaddress.ip_address(spec["endpoint"]) not in network,
            "invalid_openvpn_material_network")
    return network


def create(directory, spec, run=command):
    network = validate(spec)
    check_directory(Path(directory), os.geteuid())
    # Scratch keys never use argv/stdout and remain inside the private mount.
    with tempfile.TemporaryDirectory(prefix=".openvpn-", dir=directory) as scratch:
        root = Path(scratch)

        def openssl(*args):
            run(["openssl", *map(str, args)])

        ca, ca_key = root / "ca.crt", root / "ca.key"
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-keyout", ca_key, "-out", ca, "-days", "3650",
                "-subj", "/CN=two-hop-ca", "-addext", "basicConstraints=critical,CA:TRUE")
        for role, usage in (("server", "serverAuth"), ("client", "clientAuth")):
            extension = root / (role + ".extensions")
            extension.write_text("basicConstraints=critical,CA:FALSE\n"
                                 "keyUsage=critical,digitalSignature\n"
                                 f"extendedKeyUsage={usage}\n")
            openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-keyout", root / (role + ".key"), "-out", root / (role + ".csr"),
                    "-subj", "/CN=two-hop-" + role)
            openssl("x509", "-req", "-in", root / (role + ".csr"), "-CA", ca,
                    "-CAkey", ca_key, "-set_serial", "1" if role == "server" else "2",
                    "-out", root / (role + ".crt"), "-days", "3650", "-extfile", extension)
        static = os.urandom(256).hex()
        tls = ("-----BEGIN OpenVPN Static key V1-----\n"
               + "\n".join(static[i:i + 32] for i in range(0, len(static), 32))
               + "\n-----END OpenVPN Static key V1-----\n")

        def identity(role):
            return "".join(f"<{tag}>\n{file.read_text()}</{tag}>\n"
                           for tag, file in (("ca", ca), ("cert", root / (role + ".crt")),
                                             ("key", root / (role + ".key")))) + f"<tls-crypt>\n{tls}</tls-crypt>\n"

        transport = "udp4" if spec["transport"] == "udp" else "tcp4-server"
        server = (f"port {spec['port']}\nproto {transport}\ndev exitovpn\ndev-type tun\n"
                  f"topology subnet\nserver {network.network_address} {network.netmask}\n"
                  "dh none\nremote-cert-tls client\ntls-version-min 1.2\n"
                  # Without duplicate-cn, authenticated reconnection replaces
                  # the stale same-identity session. max-clients 1 would reject
                  # it before replacement until the old keepalive expires.
                  "data-ciphers AES-256-GCM\nkeepalive 2 10\n"
                  f"tun-mtu {spec['mtu']}\nverb 0\n" + identity("server"))
        transport = "udp4" if spec["transport"] == "udp" else "tcp4-client"
        native = (f"client\nproto {transport}\nremote {spec['endpoint']} {spec['port']}\n"
                  # Device health probes authorize the actual owned TUN fd,
                  # not a guessed interface or a kernel DCO transport.
                  f"dev tun\ndev-type tun\ntun-mtu {spec['mtu']}\ndisable-dco\n"
                  "remote-cert-tls server\nverify-x509-name two-hop-server name\n"
                  "tls-version-min 1.2\ndata-ciphers AES-256-GCM\nnobind\n"
                  "ping 2\nping-restart 10\n" + identity("client"))
        openvpn(native, spec["endpoint"], spec["mtu"])
        return {"serverConfig": server, "nativeProfile": native,
                "serverAddress": f"{network[1]}/{network.prefixlen}", "mtu": spec["mtu"],
                "caPrivateKey": ca_key.read_text()}


def validate_material(spec, material):
    network = validate(spec)
    require(set(material) == {"serverConfig", "nativeProfile", "serverAddress", "mtu", "caPrivateKey"}
            and all(isinstance(material[name], str) for name in
                    ("serverConfig", "nativeProfile", "serverAddress", "caPrivateKey"))
            and material["mtu"] == spec["mtu"]
            and material["serverAddress"] == f"{network[1]}/{network.prefixlen}",
            "invalid_openvpn_private_material")
    openvpn(material["nativeProfile"], spec["endpoint"], spec["mtu"])


def initialize(directory, spec, binding, run=command):
    validate(spec)
    return _initialize_material(directory, spec, binding,
                                lambda: create(directory, spec, run), validate_material)
