#!/usr/bin/env python3
"""Generate input.pcap: HTTP multipart uploads, client ports 45010 and up. The
server responds with "Server: srv1" after the request headers and that many
packets of the request body, which has 700 bytes in each packet."""

from scapy.all import IP, TCP, Raw, Ether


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


import sys
from scapy.all import wrpcap

FILLER = b"filler line\r\n" * 400


def field(value):
    return b"--XX\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\n" + value + b"\r\n"


def http(parts, port, after):
    chunks = []
    for name, data in parts:
        chunks.append(b"--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"" +
                      name.encode() + b"\"\r\n\r\n" + data + b"\r\n")
    chunks.append(b"--XX--\r\n")
    body = b"".join(chunks)
    req = (b"POST /upload HTTP/1.1\r\nHost: example.com\r\n"
           b"Content-Type: multipart/form-data; boundary=XX\r\n"
           b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n")
    msgs = [(True, body[i:i + 700]) for i in range(0, len(body), 700)]
    msgs.insert(after, (False, b"HTTP/1.1 200 OK\r\nServer: srv1\r\nContent-Length: 0\r\n\r\n"))
    return tcp_session("192.168.1.50", "192.168.1.100", port, 80, [(True, req)] + msgs)


def mz(size, value):
    return b"MZ" + str(value).encode() + b"A" * (size - 3)


UPLOADS = {
    # only b.bin is large enough, and has the value of the response
    45010: [("a.txt", mz(600, 2)), ("b.bin", mz(2900, 1))],
    # b.bin has another value
    45020: [("a.txt", mz(600, 1)), ("b.bin", mz(2900, 2))],
}

pkts = []
for port, parts in UPLOADS.items():
    for after in range(7):
        pkts += http(parts, port + after, after)
wrpcap(sys.argv[1] if len(sys.argv) > 1 else "input.pcap", pkts)
