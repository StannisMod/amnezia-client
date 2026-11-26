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
    if offset + 4 > len(packet):
        return fallback(packet)
    question_end = offset + 4
    # Managed DNS lookups carry EDNS0. Accept one bounded OPT record but do
    # not copy it into the answer's question or advertise additional records.
    additional = struct.unpack("!H", packet[10:12])[0]
    if packet[6:10] != bytes(4):
        return fallback(packet)
    if additional == 0:
        if question_end != len(packet):
            return fallback(packet)
    elif additional == 1:
        opt = packet[question_end:]
        if (len(opt) < 11 or opt[:3] != b"\0\0\x29"
                or 11 + struct.unpack("!H", opt[9:11])[0] != len(opt)):
            return fallback(packet)
    else:
        return fallback(packet)
    kind, cls = struct.unpack("!HH", packet[offset:question_end])
    if b".".join(labels) not in (b"vpn.fixture.test", b"direct.fixture.test") or cls != 1:
        return fallback(packet)
    question = packet[12:question_end]
    if kind == 1:
        return (packet[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + question
                + b"\xc0\x0c\0\1\0\1\0\0\0\x05\0\4" + socket.inet_aton(address))
    # No synthetic IPv6 endpoint; preserve a valid empty answer for AAAA.
    return packet[:2] + b"\x81\x80\0\1\0\0\0\0\0\0" + question
