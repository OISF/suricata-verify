#!/usr/bin/env python3
"""Generate input.pcap: six HTTP downloads, one per connection, of files that
start with "MZ" and are 1000, 1001, 40959, 40960, 40961 and 50000 bytes long,
sent in 1400-byte segments. 40960 bytes is the default
response-body-minimal-inspect-size."""

import sys

from scapy.all import IP, TCP, Raw, Ether, wrpcap

SIZES = [1000, 1001, 40959, 40960, 40961, 50000]


def tcp_session(client, server, sport, dport, exchanges, seg=1400):
    """Build a TCP session. exchanges is a list of (from_client, payload)."""
    mc, ms = "00:11:22:33:44:01", "00:11:22:33:44:02"
    seq = {True: 1000, False: 5000}
    pkts = []

    def pkt(from_client, flags, payload=b""):
        src, dst = (client, server) if from_client else (server, client)
        sp, dp = (sport, dport) if from_client else (dport, sport)
        p = Ether(src=mc if from_client else ms, dst=ms if from_client else mc) / IP(
            src=src, dst=dst) / TCP(sport=sp, dport=dp, flags=flags,
                                    seq=seq[from_client], ack=seq[not from_client])
        if payload:
            p = p / Raw(load=payload)
        return p

    pkts.append(pkt(True, "S"))
    seq[True] += 1
    pkts.append(pkt(False, "SA"))
    seq[False] += 1
    pkts.append(pkt(True, "A"))
    for from_client, data in exchanges:
        for off in range(0, len(data), seg):
            chunk = data[off:off + seg]
            pkts.append(pkt(from_client, "PA", chunk))
            seq[from_client] += len(chunk)
            pkts.append(pkt(not from_client, "A"))
    for side in (False, True):
        pkts.append(pkt(side, "FA"))
        seq[side] += 1
        pkts.append(pkt(not side, "A"))
    return pkts


pkts = []
for i, size in enumerate(SIZES):
    body = b"MZ" + b"\x00" * (size - 2)
    req = b"GET /f" + str(size).encode() + b".bin HTTP/1.1\r\nHost: example.com\r\n\r\n"
    resp = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
            b"Content-Length: " + str(size).encode() + b"\r\n\r\n" + body)
    pkts += tcp_session("192.168.1.50", "192.168.1.100", 50100 + i, 80,
                        [(True, req), (False, resp)])
wrpcap(sys.argv[1] if len(sys.argv) > 1 else "input.pcap", pkts)
