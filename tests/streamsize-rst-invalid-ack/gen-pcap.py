#!/usr/bin/env python3
"""Generate input.pcap: four short HTTP sessions, each ended by a RST
with an ack value that must not be used to set next_seq."""

import socket
import struct

FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16

CLIENT = socket.inet_aton("10.0.0.1")
SERVER = socket.inet_aton("192.168.1.2")

CLIENT_ISN = 0x46480000
SERVER_ISN = 0x10000000

REQUEST = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
BODY = b"hello world\n"
RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(BODY) + BODY


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def packet(sport, to_server, seq, ack, flags, payload=b"", win=65535):
    src, dst = (CLIENT, SERVER) if to_server else (SERVER, CLIENT)
    sp, dp = (sport, 80) if to_server else (80, sport)
    tcp = struct.pack(
        "!HHIIBBHHH", sp, dp, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, win, 0, 0
    )
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(tcp) + len(payload))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp + payload)) + tcp[18:]
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(payload), 1, 0, 64, 6, 0, src, dst
    )
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    if to_server:
        eth = b"\x02" * 6 + b"\x04" * 6
    else:
        eth = b"\x04" * 6 + b"\x02" * 6
    return eth + b"\x08\x00" + ip + tcp + payload


def session(sport, rst):
    """rst is a function returning the RST packet, given the client and
    server next sequence numbers."""
    ci, si = CLIENT_ISN, SERVER_ISN
    cn = ci + 1 + len(REQUEST)
    sn = si + 1 + len(RESPONSE)
    return [
        packet(sport, True, ci, 0, SYN),
        packet(sport, False, si, ci + 1, SYN | ACK),
        packet(sport, True, ci + 1, si + 1, ACK),
        packet(sport, True, ci + 1, si + 1, PSH | ACK, REQUEST),
        packet(sport, False, si + 1, cn, ACK),
        packet(sport, False, si + 1, cn, PSH | ACK, RESPONSE),
        packet(sport, True, cn, sn, ACK),
        rst(cn, sn),
    ]


packets = []
# RST without ACK to client, ack value 0
packets += session(40000, lambda cn, sn: packet(40000, False, sn, 0, RST, win=0))
# RST|ACK to client, ack value 0
packets += session(40001, lambda cn, sn: packet(40001, False, sn, 0, RST | ACK, win=0))
# RST|ACK to server, ack value 0
packets += session(40002, lambda cn, sn: packet(40002, True, cn, 0, RST | ACK, win=0))
# RST|ACK to client, ack value in the window but before the client ISN
packets += session(40003, lambda cn, sn: packet(40003, False, sn, cn - 30000, RST | ACK))

with open("input.pcap", "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i, pkt in enumerate(packets):
        f.write(struct.pack("<IIII", 1700000000 + i, 0, len(pkt), len(pkt)) + pkt)
