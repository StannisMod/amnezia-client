"""Controlled DNS answers for real-device domain-routing acceptance only."""
import socket
import struct


def domain_answer(packet, fallback, address="192.0.2.2"):
    if len(packet) < 12 or packet[4:6] != b"\0\1":
        return fallback(packet)
    offset = 12
    labels = []
    while offset < len(packet):
        length = packet[offset]
        offset += 1
        if length == 0:
            break
        if length > 63 or offset + length > len(packet):
            return None
        labels.append(packet[offset:offset + length].lower())
        offset += length
    if offset + 4 != len(packet):
        return fallback(packet)
    kind, cls = struct.unpack("!HH", packet[offset:])
    if b".".join(labels) not in (b"vpn.fixture.test", b"direct.fixture.test") or cls != 1:
        return fallback(packet)
    question = packet[12:]
    if kind == 1:
        return (packet[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + question
                + b"\xc0\x0c\0\1\0\1\0\0\0\x05\0\4" + socket.inet_aton(address))
    # No synthetic IPv6 endpoint; preserve a valid empty answer for AAAA.
    return packet[:2] + b"\x81\x80\0\1\0\0\0\0\0\0" + question
