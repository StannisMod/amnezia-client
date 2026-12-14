#!/usr/bin/env python3
"""Authenticated in-memory status API over a unix socket in the state directory.

Replaces periodic status.json publication (constant fsync churn on HDD hosts):
supervision loops publish to memory, host pollers query on demand. A socket
inode writes nothing to disk. A stale in-memory record is never answered,
preserving the fail-closed liveness contract of the old freshness window: a
dead or hung supervision loop cannot keep claiming processes are running.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import stat
import threading
import time

MAGIC = b"AMZS"
NONCE_SIZE = 32
MAC_SIZE = 32
REQUEST_SIZE = 4 + NONCE_SIZE + MAC_SIZE
MAX_STATUS = 4096
RESPONSE_LIMIT = 4 + NONCE_SIZE + MAX_STATUS + MAC_SIZE
FRESHNESS_SECONDS = 5.0
SOCKET_NAME = "status.sock"


def require(condition, category):
    if not condition:
        raise ValueError(category)


def decode_key(encoded):
    """Status keys are base64(32 raw bytes), matching gateway health keys."""
    require(isinstance(encoded, str), "invalid_status_key")
    raw = base64.b64decode(encoded, validate=True)
    require(len(raw) == 32 and base64.b64encode(raw).decode() == encoded, "invalid_status_key")
    return raw


def derive_key(*parts):
    """Domain-separated key derivation from shared secret material.

    Public digests (binding/materialDigest) hash the same bytes WITHOUT this
    label, so publishing those digests never reveals the derived status key.
    """
    material = b"amnezia-two-hop-status-v1" + b"".join(parts)
    return hashlib.sha256(material).digest()


def _mac(key, kind, data):
    return hmac.new(key, kind + data, hashlib.sha256).digest()


class StatusServer:
    """Serves the latest in-memory record; never answers stale state."""

    def __init__(self, path, key, clock=time.monotonic):
        require(isinstance(key, bytes) and len(key) == 32, "invalid_status_key")
        self.path, self.key, self.clock = path, key, clock
        self._lock = threading.Lock()
        self._record = None
        self._observed = 0.0
        self._listener = None
        self._thread = None
        self._bound_inode = None
        self._stopping = False

    def publish(self, record):
        with self._lock:
            self._record = record
            self._observed = self.clock()

    def start(self):
        # A stale socket left by a SIGKILLed owner only refuses connections;
        # replacing it is safe because the directory is pair-private (0700).
        if os.path.lexists(self.path):
            info = os.lstat(self.path)
            require(stat.S_ISSOCK(info.st_mode), "unsafe_status_socket")
            os.unlink(self.path)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(self.path))
        os.chmod(self.path, 0o600)
        # Remember the inode this instance created: stop() must never remove
        # a path it does not currently own (a second runtime that failed its
        # flock must not delete the live owner's socket).
        self._bound_inode = os.lstat(self.path).st_ino
        listener.listen(4)
        listener.settimeout(1.0)
        self._listener = listener
        self._stopping = False
        self._thread = threading.Thread(target=self._accept, daemon=True)
        self._thread.start()

    def _accept(self):
        while not self._stopping:
            try:
                connection, _ = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._serve, args=(connection,), daemon=True).start()

    def _serve(self, connection):
        try:
            connection.settimeout(2.0)
            request = b""
            while len(request) < REQUEST_SIZE:
                block = connection.recv(REQUEST_SIZE - len(request))
                if not block:
                    return
                request += block
            if request[:4] != MAGIC:
                return
            nonce = request[4:4 + NONCE_SIZE]
            if not hmac.compare_digest(request[4 + NONCE_SIZE:],
                                       _mac(self.key, b"status-request", nonce)):
                return
            with self._lock:
                fresh = self._observed > 0 and self.clock() - self._observed < FRESHNESS_SECONDS
                record = self._record if fresh else None
            if record is None:
                # Fail closed: no fresh supervision evidence, no answer.
                return
            payload = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
            if len(payload) > MAX_STATUS:
                return
            connection.sendall(MAGIC + nonce + payload
                                + _mac(self.key, b"status-response", nonce + payload))
        except OSError:
            pass
        finally:
            try:
                connection.close()
            except OSError:
                pass

    def stop(self):
        self._stopping = True
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None
        if self._listener is not None:
            try:
                self._listener.close()
            except OSError:
                pass
            self._listener = None
        # Unlink only the socket this instance created and still owns: a
        # never-started server, or one whose path was already replaced by a
        # newer owner, must not delete the current file. A foreign regular
        # file planted at the path stays as evidence for the S_ISSOCK checks.
        inode = self._bound_inode
        self._bound_inode = None
        if inode is None:
            return
        try:
            info = os.lstat(self.path)
            if stat.S_ISSOCK(info.st_mode) and info.st_ino == inode:
                os.unlink(self.path)
        except OSError:
            pass


def query(path, key, timeout=0.75):
    """Return the fresh status record, or None on any doubt (fail closed).

    The default must stay well under a second: reconcile and supervision
    callers run under the entry service job lock, and a wedged listener
    leaves a connectable-but-silent socket whose full timeout is burned
    while holding that lock (measured 2026-12-13: 2 s at a 0.5 s tick
    cadence starved every user operation into "busy"). Healthy replies
    are in-memory and answer in milliseconds; the freshness window is 5 s.
    """
    if not isinstance(key, bytes) or len(key) != 32:
        return None
    nonce = secrets.token_bytes(NONCE_SIZE)
    response = b""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            connection.connect(str(path))
            connection.sendall(MAGIC + nonce + _mac(key, b"status-request", nonce))
            while len(response) < RESPONSE_LIMIT:
                block = connection.recv(4096)
                if not block:
                    break
                response += block
    except (OSError, ValueError):
        return None
    minimum = 4 + NONCE_SIZE + MAC_SIZE
    if len(response) < minimum or len(response) > RESPONSE_LIMIT \
            or response[:4] != MAGIC or response[4:4 + NONCE_SIZE] != nonce:
        return None
    payload, signature = response[4 + NONCE_SIZE:-MAC_SIZE], response[-MAC_SIZE:]
    if not hmac.compare_digest(signature, _mac(key, b"status-response", nonce + payload)):
        return None
    try:
        value = json.loads(payload)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None
