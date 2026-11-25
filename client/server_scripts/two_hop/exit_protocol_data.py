"""Pair-owned exit protocol data; returned values are PRIVATE, never receipts.

The initializer privately publishes data with a replay journal; it starts no
listeners. A durable host job must independently validate the supplied binding
before using this primitive or transferring a client. Only WireGuard-family
material is implemented here so far.
"""
import ipaddress
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import base64
import secrets

from client_config import AWG_FIELDS, WG_PROTOCOLS, address, key, wireguard
from gateway_runtime import object_pairs, private_v4, require
from import_staged import check_directory


def validate_shadowsocks(spec):
    require(isinstance(spec, dict) and set(spec) == {
        "protocol", "endpoint", "port", "network", "mtu", "transport"
    }, "invalid_shadowsocks_spec")
    require(spec["protocol"] == "amnezia-ssxray"
            and spec["transport"] == "tcp+udp", "unsupported_shadowsocks_transport")
    # Reuse canonical endpoint/network/MTU checks, not a second address policy.
    validate_wireguard({key: value for key, value in spec.items() if key != "transport"}
                       | {"protocol": "amnezia-wireguard", "awg": {}})


def _shadowsocks_material(spec, password):
    server = {
        "log": {"loglevel": "none"},
        "inbounds": [{"tag": "pair-listener", "listen": "0.0.0.0", "port": spec["port"],
                      "protocol": "shadowsocks", "settings": {
                          "method": "aes-256-gcm", "password": password, "network": "tcp,udp"}}],
        "outbounds": [{"protocol": "freedom", "tag": "pair-egress"}],
    }
    client = {"outbounds": [{"protocol": "shadowsocks", "settings": {"servers": [{
        "address": spec["endpoint"], "port": spec["port"],
        "method": "aes-256-gcm", "password": password}]}}]}
    return {"serverConfig": canonical(server).decode(),
            "nativeProfile": canonical(client).decode(),
            "serverAddress": f'{ipaddress.ip_network(spec["network"])[1]}/{ipaddress.ip_network(spec["network"]).prefixlen}',
            "mtu": spec["mtu"]}


def create_shadowsocks(spec):
    validate_shadowsocks(spec)
    return _shadowsocks_material(spec, base64.b64encode(secrets.token_bytes(32)).decode())


def _validate_shadowsocks_material(spec, material):
    from client_config import proxy
    try:
        native = json.loads(material["nativeProfile"])
        password = native["outbounds"][0]["settings"]["servers"][0]["password"]
        decoded = base64.b64decode(password, validate=True)
    except (ValueError, KeyError, TypeError, IndexError):
        raise ValueError("invalid_shadowsocks_material") from None
    require(len(decoded) == 32 and base64.b64encode(decoded).decode() == password
            and material == _shadowsocks_material(spec, password),
            "invalid_shadowsocks_material")
    proxy(spec["protocol"], material["nativeProfile"], spec["endpoint"])


def initialize_shadowsocks(directory, spec, binding):
    validate_shadowsocks(spec)
    return _initialize_material(directory, spec, binding,
                                lambda: create_shadowsocks(spec),
                                _validate_shadowsocks_material)


def command(arguments, data=None):
    result = subprocess.run(arguments, input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=15, check=False)
    require(result.returncode == 0 and len(result.stdout) <= 4096,
            "exit_protocol_key_generation_failed")
    return result.stdout


def validate_wireguard(spec):
    require(isinstance(spec, dict) and set(spec) - {"headerProtection"} == {
        "protocol", "endpoint", "port", "network", "mtu", "awg"
    }, "invalid_exit_wireguard_spec")
    protocol = spec["protocol"]
    require(protocol in WG_PROTOCOLS, "unsupported_exit_wireguard_protocol")
    if "headerProtection" in spec:
        require(protocol == "amnezia-awg2" and type(spec["headerProtection"]) is bool,
                "invalid_generated_header_protection")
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
    require(len(canonical(spec)) <= 16384, "oversized_exit_wireguard_spec")
    return protocol, endpoint, network, parameters


def protected_awg_parameters(parameters, shared_key):
    parameters = dict(parameters)
    require("HeaderProtectionKey" not in parameters, "ambiguous_header_protection_key")
    require(key(shared_key) != base64.b64encode(bytes(32)).decode(), "zero_header_protection_key")
    parameters["HeaderProtectionKey"] = shared_key
    used = set()
    # Same minimum nonce length and packet-size collision rule as AWG3 rollout.
    for name, size in zip(("S1", "S2", "S3", "S4"), (148, 92, 64, 32)):
        raw = parameters.get(name, "0")
        require(re.fullmatch(r"[0-9]{1,10}", raw) is not None,
                "invalid_header_protection_padding")
        padding = max(12, int(raw))
        while size + padding in used:
            padding += 1
        require(size + padding <= 65535, "header_protection_padding_too_large")
        used.add(size + padding)
        parameters[name] = str(padding)
    return parameters


def create_wireguard(spec, run=command):
    protocol, endpoint, network, parameters = validate_wireguard(spec)
    if spec.get("headerProtection"):
        # Public requests carry only a generation policy. The shared secret is
        # created here and leaves this host only as private issued material.
        parameters = protected_awg_parameters(parameters, base64.b64encode(secrets.token_bytes(32)).decode())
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


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def private_record(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as source:
        before = os.fstat(source.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
                and before.st_nlink == 1 and before.st_mode & 0o7777 == 0o600
                and before.st_size <= 131072, "unsafe_exit_material_record")
        raw = source.read(131073)
        after = os.fstat(source.fileno())
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_nlink")
    require(len(raw) == before.st_size and all(getattr(before, name) == getattr(after, name)
                                             for name in fields), "exit_material_changed_during_read")
    value = json.loads(raw, object_pairs_hook=object_pairs)
    require(isinstance(value, dict), "invalid_exit_material_record")
    return value


def publish_bytes(path, raw):
    # Unique exclusive staging avoids truncating a pre-existing pending inode.
    fd, temporary = tempfile.mkstemp(prefix=".exit-material-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def publish_record(path, value):
    publish_bytes(path, canonical(value))


def initialize_wireguard(directory, spec, binding, run=command):
    validate_wireguard(spec)
    return _initialize_material(directory, spec, binding,
                                lambda: create_wireguard(spec, run), _validate_wireguard_material)


def _validate_wireguard_material(spec, material):
    require(set(material) == {"serverConfig", "nativeProfile", "serverAddress", "mtu"}
            and material["mtu"] == spec["mtu"]
            and all(isinstance(material[field], str)
                    for field in ("serverConfig", "nativeProfile", "serverAddress")),
            "invalid_exit_wireguard_material")
    wireguard(spec["protocol"], material["nativeProfile"], spec["endpoint"], spec["mtu"])
    if spec.get("headerProtection"):
        def interface_fields(raw):
            require(raw.startswith("[Interface]\n") and "\n[Peer]\n" in raw,
                    "invalid_protected_awg_interface")
            fields = {}
            for line in raw.split("\n[Peer]\n", 1)[0].splitlines()[1:]:
                require(" = " in line, "invalid_protected_awg_field")
                name, value = line.split(" = ", 1)
                require(name not in fields, "duplicate_protected_awg_field")
                fields[name] = value
            return fields
        native = interface_fields(material["nativeProfile"])
        server = interface_fields(material["serverConfig"])
        expected = protected_awg_parameters(spec["awg"], native.get("HeaderProtectionKey", ""))
        require(all(native.get(name) == value and server.get(name) == value
                    for name, value in expected.items()), "protected_awg_material_changed")


def _initialize_material(directory, spec, binding, create, validate_material):
    """Persist private material, returning only its public digest acknowledgement.

    The host job must supply a digest binding image/source/bundle/topology and
    operation, and must validate that binding independently. This is not an
    authorization boundary, listener startup, health or profile-issuance API.
    """
    require(isinstance(binding, str) and re.fullmatch(r"[0-9a-f]{64}", binding),
            "invalid_exit_material_binding")
    directory = Path(directory)
    check_directory(directory, os.geteuid())
    fd = os.open(directory / "material.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW
                 | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_nlink == 1 and info.st_mode & 0o7777 == 0o600,
                "unsafe_exit_material_lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        journal_path, material_path = directory / "material-job.json", directory / "material.json"
        try:
            journal = private_record(journal_path)
        except FileNotFoundError:
            # An orphan material without its journal must never be adopted.
            require(not os.path.lexists(material_path), "exit_material_without_journal")
            journal = {"version": 1, "binding": binding, "spec": spec,
                       "complete": False, "materialDigest": None}
            publish_record(journal_path, journal)
        require(set(journal) == {"version", "binding", "spec", "complete", "materialDigest"}
                and type(journal["version"]) is int and journal["version"] == 1
                and journal["binding"] == binding and journal["spec"] == spec
                and type(journal["complete"]) is bool, "exit_material_job_conflict")
        require((journal["complete"] and isinstance(journal["materialDigest"], str)
                 and re.fullmatch(r"[0-9a-f]{64}", journal["materialDigest"]))
                or (not journal["complete"] and journal["materialDigest"] is None),
                "invalid_exit_material_journal")
        try:
            record = private_record(material_path)
        except FileNotFoundError:
            require(not journal["complete"], "completed_exit_material_missing")
            record = {"version": 1, "binding": binding, "spec": spec,
                       "material": create()}
            record["materialDigest"] = hashlib.sha256(canonical(record["material"])).hexdigest()
            publish_record(material_path, record)
        require(set(record) == {"version", "binding", "spec", "material", "materialDigest"}
                and type(record["version"]) is int and record["version"] == 1
                and record["binding"] == binding and record["spec"] == spec
                and isinstance(record["material"], dict), "exit_material_record_conflict")
        material = record["material"]
        require(record["materialDigest"] == hashlib.sha256(canonical(material)).hexdigest(),
                "exit_material_payload_changed")
        validate_material(spec, material)
        digest = hashlib.sha256(canonical(record)).hexdigest()
        if journal["complete"]:
            require(journal["materialDigest"] == digest, "completed_exit_material_changed")
        else:
            journal.update(complete=True, materialDigest=digest)
            publish_record(journal_path, journal)
        return {"version": 1, "binding": binding, "complete": True, "materialDigest": digest}
    finally:
        os.close(fd)
