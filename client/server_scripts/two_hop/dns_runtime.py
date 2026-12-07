#!/usr/bin/env python3
"""Pair-local AmneziaDNS: one dnsmasq kept in sync with a durable state file.

The host owner publishes a validated record via `host_service.py --set-dns`
into the runtime state directory bind-mounted into this container; the
in-container runtime starts/stops/reconfigures dnsmasq to match the record.
Fail-closed by placement, not by extra rules:

- transit (entry role): caching forwarder. Its only upstream is the exit
  resolver, which is reached through the hop tunnel: the namespace egress
  policy marks unmarked output VPN_MARK (route through hop0) and drops WAN
  egress anyway. DNS cannot leave the transit host.
- exit role: resolver bound to the pair health address (the only private
  address the exit policy admits from the tunnel). Upstream limited to the
  bound health resolvers by the exit nft egress rules.

This module never touches nftables, routes or admission state; the namespace
owners do. A missing or invalid record means DNS disabled, which is the
default state of every pair.
"""
import hashlib
import ipaddress
from pathlib import Path
import subprocess

from exit_protocol_data import canonical, publish_bytes
from gateway_runtime import private_json, require, spawn_bound

# First-leg client/server network is fixed by the client-side deployment
# inputs (twoHopInstallUiController.cpp: entry spec network 10.201.0.0/24);
# the listener always owns network[1]. Used only by the transit forwarder.
ENTRY_SERVER_ADDRESS = "10.201.0.1"
PROXY_PROTOCOLS = ("amnezia-xray", "amnezia-ssxray")


def validate_record(record, pair):
    require(isinstance(record, dict) and set(record) == {"version", "pairId", "enabled", "digest"},
            "invalid_dns_record")
    require(type(record["version"]) is int and record["version"] == 1
            and record["pairId"] == pair, "invalid_dns_record")
    require(type(record["enabled"]) is bool, "invalid_dns_record")
    digest = hashlib.sha256(canonical({"version": 1, "pairId": pair,
                                       "enabled": record["enabled"]})).hexdigest()
    require(record["digest"] == digest, "invalid_dns_record_digest")
    return record["enabled"]


class DnsService:
    """Reconcile one dnsmasq child with <directory>/dns.json.

    sync() is deliberately non-fatal: a missing dnsmasq binary (host image
    older than the worker bundle) or a bind race must not take down the
    tunnel. The failure stays visible through `running`/`lastError` in the
    runtime status until the next reconcile cycle.
    """

    def __init__(self, pair, directory, upstream, listen=None):
        self.pair = pair
        self.directory = Path(directory)
        targets = upstream if isinstance(upstream, list) else [upstream]
        require(targets, "invalid_dns_upstream")
        for target in targets:
            address = ipaddress.ip_address(target)
            require(address.version == 4 and not address.is_unspecified
                    and not address.is_multicast and not address.is_loopback,
                    "invalid_dns_upstream")
        self.upstream = [str(ipaddress.ip_address(target)) for target in targets]
        if listen is not None:
            address = ipaddress.ip_address(listen)
            require(address.version == 4 and address.is_private, "invalid_dns_listen")
        self.listen = listen
        self.path = self.directory / "dns.json"
        self.config_path = self.directory / "dnsmasq.conf"
        self.child = None
        self.applied = False
        self.last_error = None

    def desired(self):
        try:
            return validate_record(private_json(self.path, maximum=4096), self.pair)
        except (OSError, ValueError, TypeError):
            # Missing or invalid record: DNS disabled is the default state.
            return False

    def _start(self):
        options = ["port=53", "user=root", "no-resolv", "no-hosts",
                   "cache-size=10000", "dns-forward-max=150",
                   "domain-needed", "bogus-priv", "bind-interfaces"]
        if self.listen is not None:
            options.append("listen-address=" + self.listen)
        options += ["server=" + target for target in self.upstream]
        publish_bytes(self.config_path, ("\n".join(options) + "\n").encode())
        self.child = spawn_bound(["dnsmasq", "-k", "-C", str(self.config_path)])
        self.applied = True

    def _stop(self):
        if self.child is not None:
            if self.child.poll() is None:
                self.child.terminate()
                try:
                    self.child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.child.kill()
                    self.child.wait(timeout=5)
            self.child = None
        self.config_path.unlink(missing_ok=True)
        self.applied = False

    def sync(self):
        wanted = self.desired()
        running = self.child is not None and self.child.poll() is None
        if self.applied == wanted and running == wanted:
            return
        self._stop()
        if not wanted:
            self.last_error = None
            return
        try:
            self._start()
            self.last_error = None
        except (OSError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError):
            self._stop()
            self.last_error = "dns_process_start_failed"

    @property
    def running(self):
        return self.child is not None and self.child.poll() is None

    def stop(self):
        self._stop()
        self.last_error = None
