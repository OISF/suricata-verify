#!/usr/bin/env python3
"""Generate input.pcap: five short HTTP sessions, each closed with a FIN
that has no ACK flag but carries an ack value far ahead of next_seq. The
ack value of such a FIN must not be used to update next_seq, in each TCP
state that handles FIN packets."""

import socket
import struct

FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16

CLIENT = socket.inet_aton("10.0.0.1")
SERVER = socket.inet_aton("192.168.1.2")

CLIENT_ISN = 0x46480000
SERVER_ISN = 0x10000000

# ack value far ahead of next_seq: makes the stream size larger than 1GB
BOGUS = 0x50000000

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


def session(sport, close):
    """close is a function returning the closing packets, given a packet
    function for this session and the client and server next sequence
    numbers."""
    ci, si = CLIENT_ISN, SERVER_ISN
    cn = ci + 1 + len(REQUEST)
    sn = si + 1 + len(RESPONSE)

    def pkt(to_server, seq, ack, flags, payload=b""):
        return packet(sport, to_server, seq, ack, flags, payload)

    return [
        pkt(True, ci, 0, SYN),
        pkt(False, si, ci + 1, SYN | ACK),
        pkt(True, ci + 1, si + 1, ACK),
        pkt(True, ci + 1, si + 1, PSH | ACK, REQUEST),
        pkt(False, si + 1, cn, ACK),
        pkt(False, si + 1, cn, PSH | ACK, RESPONSE),
        pkt(True, cn, sn, ACK),
    ] + close(pkt, cn, sn)


packets = []
# ESTABLISHED: FIN without ACK to server
packets += session(40001, lambda pkt, cn, sn: [pkt(True, cn, sn + BOGUS, FIN)])
# ESTABLISHED: FIN without ACK to client
packets += session(40002, lambda pkt, cn, sn: [pkt(False, sn, cn + BOGUS, FIN)])
# CLOSE_WAIT: client FIN|ACK, then FIN without ACK from the server
packets += session(
    40003,
    lambda pkt, cn, sn: [
        pkt(True, cn, sn, FIN | ACK),
        pkt(False, sn, cn + BOGUS, FIN),
    ],
)
# FIN_WAIT1: server FIN|ACK, then FIN without ACK from the client
packets += session(
    40004,
    lambda pkt, cn, sn: [
        pkt(False, sn, cn, FIN | ACK),
        pkt(True, cn, sn + BOGUS, FIN),
    ],
)
# FIN_WAIT2: server FIN|ACK, client ACKs it, then FIN without ACK from the
# client
packets += session(
    40005,
    lambda pkt, cn, sn: [
        pkt(False, sn, cn, FIN | ACK),
        pkt(True, cn, sn + 1, ACK),
        pkt(True, cn, sn + 1 + BOGUS, FIN),
    ],
)

with open("input.pcap", "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i, pkt in enumerate(packets):
        f.write(struct.pack("<IIII", 1700000000 + i, 0, len(pkt), len(pkt)) + pkt)
