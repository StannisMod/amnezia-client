"""Authenticated hop readiness and expiring admission control.

The exit responder is reachable only at an allocated private transit address.
Requests/responses bind a fresh challenge and pair identity; neither handshake
nor a merely existing TUN interface is enough to admit users.
"""
import hashlib
import hmac
import ipaddress
import secrets
import socket
import struct
import threading
import time
import uuid

from network_policy import PROBE_MARK, apply, plan

MAGIC = b"AMZ2"
CHALLENGE_SIZE = 32
REQUEST_SIZE = 68
RESPONSE_SIZE = 69


def identity(pair_id, key):
    if str(uuid.UUID(pair_id)) != pair_id or uuid.UUID(pair_id).int == 0:
        raise ValueError("invalid_health_identity")
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("invalid_health_key")
    return pair_id.encode("ascii") + b"\x00"


def signature(pair_id, key, kind, data):
    return hmac.new(key, identity(pair_id, key) + kind + data, hashlib.sha256).digest()


def request(pair_id, key, nonce):
    if len(nonce) != CHALLENGE_SIZE:
        raise ValueError("invalid_health_challenge")
    return MAGIC + nonce + signature(pair_id, key, b"request", nonce)


def response(pair_id, key, packet, healthy):
    if len(packet) != REQUEST_SIZE or packet[:4] != MAGIC:
        return None
    nonce = packet[4:36]
    if not hmac.compare_digest(packet[36:], signature(pair_id, key, b"request", nonce)):
        return None
    payload = nonce + bytes([1 if healthy else 0])
    return MAGIC + payload + signature(pair_id, key, b"response", payload)


def authenticated_state(pair_id, key, nonce, packet):
    """Tri-state observation; only authenticated, nonce-bound 0/1 is evidence."""
    valid = (
        len(packet) == RESPONSE_SIZE and packet[:4] == MAGIC and packet[4:36] == nonce
        and packet[36] in (0, 1)
        and hmac.compare_digest(packet[37:], signature(pair_id, key, b"response", packet[4:37]))
    )
    return bool(packet[36]) if valid else None


def accepted(pair_id, key, nonce, packet):
    return authenticated_state(pair_id, key, nonce, packet) is True


def probe_result(pair_id, key, host, port, timeout=1.5):
    """Bounded secret-free codes; timeout is not proof of a broken transit."""
    if type(timeout) not in (int, float) or not 0 < timeout <= 1.5:
        raise ValueError("invalid_health_timeout")
    host = str(ipaddress.IPv4Address(host))
    nonce = secrets.token_bytes(CHALLENGE_SIZE)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as connection:
            connection.settimeout(timeout)
            # Readiness probes may traverse a closed namespace, but have no WAN
            # bypass: this mark always looks up the fail-closed tunnel table.
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, int(PROBE_MARK, 0))
            connection.connect((host, port))
            connection.send(request(pair_id, key, nonce))
            packet = connection.recv(RESPONSE_SIZE + 1)
            state = authenticated_state(pair_id, key, nonce, packet)
            return "ready" if state is True else (
                "exit-readiness-failed" if state is False else "transit-unconfirmed")
    except OSError:
        return "transit-unconfirmed"


def probe(pair_id, key, host, port, timeout=1.5):
    return probe_result(pair_id, key, host, port, timeout) == "ready"


def path_diagnostic(entry_reachable, observation, pair_id, instance_id, now_ms):
    """Project whitelisted observations only; never forward tool/remote output.

    False entry_reachable means a failed entry control-channel connection, not
    authenticated knowledge of the host being down. Observation age is local
    to the remote monotonic clock; callers must supply that same clock.
    """
    if entry_reachable is False:
        return "entry-unreachable"
    if entry_reachable is not True or not isinstance(observation, dict):
        return "unknown"
    observed = observation.get("observedMonotonicMs")
    if type(observed) is not int or type(now_ms) is not int \
            or observation.get("pairId") != pair_id or observation.get("instanceId") != instance_id:
        return "unknown"
    if now_ms - observed >= 5000:
        return "stale"
    if now_ms < observed:
        return "unknown"
    reason = observation.get("hopDiagnostic")
    if type(observation.get("hopHealthy")) is not bool \
            or (reason == "ready") != observation["hopHealthy"]:
        return "unknown"
    return reason if reason in ("ready", "exit-readiness-failed", "transit-unconfirmed",
                                "adapter-unavailable") else "unknown"


def name_end(packet, start):
    """Validate a bounded DNS name, including backward compression pointers."""
    position, end, visited = start, None, set()
    while True:
        if position >= len(packet) or position in visited or len(visited) > 128:
            raise ValueError("invalid_dns_name")
        visited.add(position)
        length = packet[position]
        if length & 0xc0 == 0xc0:
            if position + 1 >= len(packet):
                raise ValueError("invalid_dns_pointer")
            target = ((length & 0x3f) << 8) | packet[position + 1]
            if target < 12 or target >= position:
                raise ValueError("invalid_dns_pointer")
            if end is None:
                end = position + 2
            position = target
        elif length & 0xc0:
            raise ValueError("invalid_dns_label")
        elif length == 0:
            return end if end is not None else position + 1
        else:
            position += 1 + length


def dns_answer(query, packet):
    if len(packet) < 17 or packet[:2] != query[:2]:
        return False
    _, flags, questions, answers, authority, additional = struct.unpack("!6H", packet[:12])
    valid_header = (
        flags & 0x8000 != 0 and flags & 0x7800 == 0 and flags & 0x0200 == 0
        and flags & 0x000f == 0 and questions == 1 and answers > 0
        and packet[12:17] == query[12:17]
    )
    if not valid_header or answers + authority + additional > 128:
        return False
    position, found_ns = 17, False
    try:
        for index in range(answers + authority + additional):
            position = name_end(packet, position)
            if position + 10 > len(packet):
                return False
            kind, klass, _, length = struct.unpack("!HHIH", packet[position:position + 10])
            position += 10
            if position + length > len(packet):
                return False
            if index < answers and kind == 2 and klass == 1:
                if length == 0 or name_end(packet, position) != position + length:
                    return False
                found_ns = True
            position += length
    except (ValueError, IndexError):
        return False
    return found_ns and position == len(packet)


def read_exact(connection, length):
    result = b""
    while len(result) < length:
        block = connection.recv(length - len(result))
        if not block:
            raise OSError("short_dns_response")
        result += block
    return result


def egress_ready(resolver, port=53, timeout=1.0):
    """Check exit UDP and TCP egress against the configured IPv4 resolver.

    A root NS query reveals no user's destination. This is bounded connectivity
    evidence, not a claim that every Internet service is reachable.
    """
    resolver = str(ipaddress.IPv4Address(resolver))
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        query = secrets.token_bytes(2) + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + b"\x00\x00\x02\x00\x01"
        try:
            with socket.socket(socket.AF_INET, kind) as connection:
                connection.settimeout(timeout)
                connection.connect((resolver, port))
                if kind == socket.SOCK_DGRAM:
                    connection.send(query)
                    packet = connection.recv(4097)
                else:
                    connection.sendall(struct.pack("!H", len(query)) + query)
                    length = struct.unpack("!H", read_exact(connection, 2))[0]
                    if length > 4096:
                        return False
                    packet = read_exact(connection, length)
                if len(packet) > 4096 or not dns_answer(query, packet):
                    return False
        except OSError:
            return False
    return True


class ExitHealth:
    """Cache bounded exit checks; authenticated UDP requests never trigger I/O."""
    def __init__(self, pair_id, key, check, freshness=5.0):
        identity(pair_id, key)
        if not isinstance(freshness, (int, float)) or isinstance(freshness, bool) or not 0 < freshness <= 60:
            raise ValueError("invalid_health_freshness")
        self.pair_id, self.key, self.check = pair_id, key, check
        self.freshness = freshness
        self._lock = threading.Lock()
        self._last_success = None

    def refresh(self):
        try:
            healthy = self.check() is True
        except Exception:
            healthy = False
        with self._lock:
            self._last_success = time.monotonic() if healthy else None
        return healthy

    def answer(self, packet):
        with self._lock:
            healthy = self._last_success is not None \
                and time.monotonic() - self._last_success < self.freshness
        return response(self.pair_id, self.key, packet, healthy)


class Admission:
    """One health iteration; the caller owns process supervision and cadence."""
    def __init__(self, wan, tunnel, entry=None, lease_seconds=10, install=apply):
        self.wan, self.tunnel, self.entry = wan, tunnel, entry
        self.lease_seconds = lease_seconds
        self.install = install
        self.ready = False
        self.close()  # Must succeed before the caller starts any entry listener.

    def close(self):
        self.ready = False
        self.install(plan(self.wan, self.tunnel, self.entry, False, self.lease_seconds))

    def refresh(self, check):
        try:
            healthy = check() is True
        except Exception:
            healthy = False
        # Local state is pessimistic if applying an update raises. A previous
        # kernel lease expires even if this process cannot close it immediately.
        self.ready = False
        self.install(plan(self.wan, self.tunnel, self.entry, healthy, self.lease_seconds))
        self.ready = healthy
        return healthy
