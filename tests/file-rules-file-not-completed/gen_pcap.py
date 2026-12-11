#!/usr/bin/env python3
"""Generate input.pcap: three HTTP downloads of files that start with "MZ" and
do not arrive whole, each on its own connection:
- big.bin: 150000 bytes, longer than the default 100 KiB response-body-limit;
- short.bin: Content-Length 80000, but the server closes the connection after
  60000 bytes;
- gap.bin: 60000 bytes with the 1400-byte segment at offset 42000 missing."""

import sys

from scapy.all import IP, TCP, Raw, Ether, wrpcap


def tcp_session(client, server, sport, dport, exchanges, seg=1400, skip=None):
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
            if skip is not None and not from_client and off == skip:
                # leave a gap: the segment is never sent
                seq[from_client] += len(chunk)
                continue
            pkts.append(pkt(from_client, "PA", chunk))
            seq[from_client] += len(chunk)
            pkts.append(pkt(not from_client, "A"))
    for side in (False, True):
        pkts.append(pkt(side, "FA"))
        seq[side] += 1
        pkts.append(pkt(not side, "A"))
    return pkts


def response(name, body, length):
    return (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
            b"Content-Length: " + str(length).encode() + b"\r\n\r\n" + body)


def request(name):
    return b"GET /" + name + b" HTTP/1.1\r\nHost: example.com\r\n\r\n"


def body(size):
    return b"MZ" + b"\x00" * (size - 2)


client, server = "192.168.1.50", "192.168.1.100"
pkts = []
pkts += tcp_session(client, server, 50200, 80,
                    [(True, request(b"big.bin")), (False, response(b"big.bin", body(150000), 150000))])
pkts += tcp_session(client, server, 50201, 80,
                    [(True, request(b"short.bin")), (False, response(b"short.bin", body(60000), 80000))])
# The HTTP headers take the first bytes of the response, so offset 42000 of
# the response is inside the body.
pkts += tcp_session(client, server, 50202, 80,
                    [(True, request(b"gap.bin")), (False, response(b"gap.bin", body(60000), 60000))],
                    skip=42000)
wrpcap(sys.argv[1] if len(sys.argv) > 1 else "input.pcap", pkts)
