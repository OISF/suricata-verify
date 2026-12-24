#!/usr/bin/env python3
"""Generate input.pcap: HTTP multipart uploads, client ports 44010 and up, with
the files and form fields listed below."""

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


def http(parts, port, response=b"", early=None, split=False):
    """parts are files, as (name, data), or the values of form fields. With split,
    each part starts in a packet of its own. With early, the response comes after
    that many bytes of the body."""
    chunks = []
    for part in parts:
        if isinstance(part, bytes):
            chunks.append(field(part))
            continue
        name, data = part
        chunks.append(b"--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"" +
                      name.encode() + b"\"\r\n\r\n" + data + b"\r\n")
    chunks.append(b"--XX--\r\n")
    req = (b"POST /upload HTTP/1.1\r\nHost: example.com\r\n"
           b"Content-Type: multipart/form-data; boundary=XX\r\n"
           b"Content-Length: " + str(sum(map(len, chunks))).encode() + b"\r\n\r\n")
    res = (b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(response)).encode() +
           b"\r\n\r\n" + response)
    if early is None:
        msgs = [(True, c) for c in chunks] if split else [(True, b"".join(chunks))]
        msgs.append((False, res))
    else:
        body = b"".join(chunks)
        msgs = [(True, body[:early]), (False, res), (True, body[early:])]
    return tcp_session("192.168.1.50", "192.168.1.100", port, 80, [(True, req)] + msgs)


def mz(size, value=1):
    return b"MZ" + bytes([value]) + b"\0" * (size - 3)


def text(size):
    return (b"plain text file " * (size // 16 + 1))[:size]


def evil(size, pos):
    return b"A" * pos + b"EVIL" + b"A" * (size - pos - 4)


MARK7 = b"LASTMARK\x07"
MARK9 = b"LASTMARK\x09"

UPLOADS = {
    44010: [("a.txt", text(3000)), ("b.bin", mz(3000))],
    44020: [MARK7, ("a.txt", text(60000)), ("b.bin", mz(3000))],
    44030: [("a.bin", evil(60000, 59900)), ("b.txt", text(300))],
    44040: [("a.bin", text(400)), ("b.txt", b"xyz"), text(3000)],
    44050: [MARK7, ("a.bin", mz(100000, 7))],
    44060: [("a.bin", mz(60500, 7)), ("b.bin", mz(73, 9)), MARK7],
    44061: [("a.bin", mz(60500, 7)), ("b.bin", mz(73, 9)), MARK9],
    44070: [("a.bin", mz(3000)), text(5000) + b"END_MARK" + text(3000)],
    44080: [("a.txt", b"id=AAA " + text(2000)), ("b.txt", b"id=BBB ")],
    44081: [("a.txt", b"id=AAA "), ("b.txt", b"id=BBB " + text(2000))],
    44090: [("a.bin", mz(40000)), MARK7, ("b.txt", text(9000)), ("c.bin", mz(3000, 7))],
    44100: [("a.bin", mz(3000, 7)), ("b.bin", mz(4000, 9)), text(3000), MARK7],
    44101: [("a.bin", mz(3000, 7)), ("b.bin", mz(4000, 9)), text(3000), MARK9],
    44110: [MARK9, ("a.txt", mz(1390, 9)), text(3000), ("b.bin", mz(1390, 7))],
    44120: [text(300), ("a.txt", mz(7000, 7)), MARK7, text(3000), ("b.bin", mz(1390, 9)), MARK7],
    44130: [MARK7, ("a.bin", mz(3000, 7)), MARK9, ("b.bin", mz(300, 1))],
    44140: [MARK7, ("a.bin", mz(60000)), ("s.bin", mz(400))],
    44150: [MARK7, ("s.bin", mz(400)), text(60000), ("s2.bin", mz(500))],
}
A = ("a.bin", mz(400))
T = ("b.txt", text(400))
# the response has a file and comes after so many bytes of the request body
EARLY = {
    44160: (12900, [("a.txt", mz(7000)), ("b.bin", mz(7000)), MARK7]),
    44170: (2800, [("a.bin", mz(4000))]),
    44180: (5000, [("a.bin", mz(3000)), ("b.txt", text(3000)), ("a.bin", mz(3000))]),
}
SPLIT = {
    44190: [A, T, MARK7],
    44191: [T, A, MARK7],
    44200: [A, ("b.txt", text(20000)), text(20000)],
    44210: [A, T, T, MARK7],
    44220: [("a.bin", mz(600)), ("b.bin", mz(1300)), ("c.bin", mz(60))],
}

pkts = []
for port, parts in UPLOADS.items():
    pkts += http(parts, port)
for port, (early, parts) in EARLY.items():
    pkts += http(parts, port, mz(7000), early=early)
for port, parts in SPLIT.items():
    pkts += http(parts, port, split=True)
wrpcap(sys.argv[1] if len(sys.argv) > 1 else "input.pcap", pkts)
