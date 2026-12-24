#!/usr/bin/env python3
"""Generate input.pcap: HTTP multipart uploads (client ports 43010 and up), each
carrying one to three files and a form field with "LASTMARK" and a byte, which
comes last unless noted. On ports ending in 0 the files follow each other
directly; on ports ending in 1 a form field comes between them."""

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


def http(parts, gap, port, response=b"", split=False, early=False):
    """parts are files, as (name, data), or the values of form fields. With split,
    the headers are in a packet of their own; with early, the response comes before
    the last 1400 bytes of the request."""
    body = b""
    for part in parts:
        if isinstance(part, bytes):
            body += field(part)
            continue
        name, data = part
        body += (b"--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"" +
                 name.encode() + b"\"\r\nContent-Type: application/octet-stream\r\n\r\n" +
                 data + b"\r\n")
        if gap:
            body += field(FILLER)
    body += b"--XX--\r\n"
    req = (b"POST /upload HTTP/1.1\r\nHost: example.com\r\n"
           b"Content-Type: multipart/form-data; boundary=XX\r\n"
           b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n")
    res = (b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(response)).encode() +
           b"\r\n\r\n" + response)
    if early:
        return tcp_session("192.168.1.50", "192.168.1.100", port, 80,
                           [(True, (req + body)[:-1400]), (False, res), (True, body[-1400:])])
    return tcp_session("192.168.1.50", "192.168.1.100", port, 80,
                       ([(True, req), (True, body)] if split else [(True, req + body)]) +
                       [(False, res)])


def mz(size, value=1):
    return b"MZ" + bytes([value]) + b"\0" * (size - 3)


def text(size):
    return (b"plain text file " * (size // 16 + 1))[:size]


MARK = b"LASTMARK\x07"
LAST = FILLER + MARK

LAYOUTS = {
    1: [("a.bin", mz(3000, 7)), ("b.txt", text(4000)), LAST],
    2: [("a.txt", text(4000)), ("b.bin", mz(3000, 7)), LAST],
    3: [("a.bin", mz(3000, 7)), ("b.bin", mz(7000)), LAST],
    4: [("a.bin", mz(7000)), ("b.txt", text(48)), LAST],
    5: [("a.bin", mz(3000, 7)), ("b.txt", text(4000)), ("c.txt", text(80000)), LAST],
    6: [("a.txt", text(300)), ("b.bin", mz(3000, 7)), ("c.txt", text(48)), LAST],
    7: [("a.bin", mz(7000)), ("b.bin", mz(3000, 7)), LAST],
    # no large form field before LASTMARK
    8: [("a.bin", mz(7000)), ("b.txt", text(4000)), MARK],
    # LASTMARK comes before the file that matches
    10: [("a.bin", mz(40000)), MARK, ("b.txt", text(9000)), ("c.bin", mz(3000, 7))],
    11: [("a.bin", mz(3000, 7)), ("b.bin", mz(4000, 7)), LAST],
    12: [("a.bin", mz(100, 7)), ("b.bin", mz(200, 7)), LAST],
    # neither file has the content that the firewall rule of
    # ruletype-firewall-596 looks for
    13: [("upload1.txt", text(250)), ("upload2.txt", text(4000)), LAST],
    # the body match comes right after the file
    14: [("a.bin", mz(3000, 7)), MARK],
    15: [("a.txt", text(4000)), ("b.bin", mz(3000, 7)), MARK],
    # the byte after LASTMARK is from the file that is too large
    16: [("a.bin", mz(7000, 7)), MARK, ("b.bin", mz(3000, 1))],
    17: [("a.bin", mz(3000, 7)), ("b.txt", text(48)), MARK],
    # b.bin ends in one packet and c.txt starts in the next one
    19: [("a.txt", text(762)), ("b.bin", mz(3000, 7)), ("c.txt", text(300)), FILLER],
}

pkts = []
for i, parts in LAYOUTS.items():
    for gap in (0, 1):
        pkts += http(parts, gap, 43000 + 10 * i + gap, split=i == 13)
# the response has a body
pkts += http(LAYOUTS[1], 0, 43090, text(500))
# the response comes before the end of the request
pkts += http(LAYOUTS[1], 0, 43180, text(500), early=True)
wrpcap(sys.argv[1] if len(sys.argv) > 1 else "input.pcap", pkts)
