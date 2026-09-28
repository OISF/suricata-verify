#!/usr/bin/env python3
"""Craft the pcap for the http-fileext-reopen tests (Redmine #9088).

One multipart POST to /up carrying three files in this order:

  a.txt  "first"                      -> ASCII text
  b.bin  "second"                     -> ASCII text
  c.bin  b"%PDF-1.6"                  -> PDF document

The LAYOUT argument selects how the bytes are spread over the stream:

  split  - the request headers and each part in their own acked segment,
           so each file is inspected in a pass of its own;
  joined - all the bytes in a single segment, so all files are inspected
           in the same pass.

Run from the test directory: python3 writepcap.py [split|joined]

This test uses the "split" layout; http-fileext-reopen-joined has the
"joined" one.
"""

import sys

from scapy.all import IP, Raw, TCP, wrpcap

CLIENT = "192.168.1.100"
SERVER = "192.168.1.1"
PORT = 80
BOUNDARY = b"xyzBOUNDARYxyz"

# "split" or "joined"; overridable from the command line.
LAYOUT = "split"

# name, content. The last part is closed by the epilogue appended below.
FILES = [
    (b"a.txt", b"first"),
    (b"b.bin", b"second"),
    (b"c.bin", b"%PDF-1.6"),
]


def part(name, data):
    return (
        b"--"
        + BOUNDARY
        + b"\r\nContent-Disposition: form-data; name=\"f\"; filename=\""
        + name
        + b"\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        + data
        + b"\r\n"
    )


def segments():
    body = [part(name, data) for name, data in FILES]
    body[-1] += b"--" + BOUNDARY + b"--\r\n"
    headers = (
        b"POST /up HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Content-Type: multipart/form-data; boundary=" + BOUNDARY + b"\r\n"
        b"Content-Length: " + str(sum(len(b) for b in body)).encode() + b"\r\n"
        b"\r\n"
    )
    if LAYOUT == "joined":
        return [headers + b"".join(body)]
    return [headers] + body


def build(sport):
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
    cli, srv = 100, 200
    pkts = [
        IP(src=CLIENT, dst=SERVER) / TCP(sport=sport, dport=PORT, flags="S", seq=cli),
        IP(src=SERVER, dst=CLIENT) / TCP(sport=PORT, dport=sport, flags="SA", seq=srv, ack=cli + 1),
    ]
    cli += 1
    srv += 1
    pkts.append(IP(src=CLIENT, dst=SERVER) / TCP(sport=sport, dport=PORT, flags="A", seq=cli, ack=srv))
    for seg in segments():
        pkts.append(
            IP(src=CLIENT, dst=SERVER) / TCP(sport=sport, dport=PORT, flags="PA", seq=cli, ack=srv)
            / Raw(load=seg)
        )
        cli += len(seg)
        pkts.append(IP(src=SERVER, dst=CLIENT) / TCP(sport=PORT, dport=sport, flags="A", seq=srv, ack=cli))
        pkts.append(IP(src=CLIENT, dst=SERVER) / TCP(sport=sport, dport=PORT, flags="A", seq=cli, ack=srv))
    pkts.append(
        IP(src=SERVER, dst=CLIENT) / TCP(sport=PORT, dport=sport, flags="PA", seq=srv, ack=cli)
        / Raw(load=response)
    )
    srv += len(response)
    pkts.append(IP(src=CLIENT, dst=SERVER) / TCP(sport=sport, dport=PORT, flags="FA", seq=cli, ack=srv))
    pkts.append(IP(src=SERVER, dst=CLIENT) / TCP(sport=PORT, dport=sport, flags="FA", seq=srv, ack=cli + 1))
    pkts.append(IP(src=CLIENT, dst=SERVER) / TCP(sport=sport, dport=PORT, flags="A", seq=cli + 1, ack=srv + 1))
    return pkts


if __name__ == "__main__":
    if len(sys.argv) > 1:
        LAYOUT = sys.argv[1]
    assert LAYOUT in ("split", "joined"), LAYOUT
    wrpcap(f"{LAYOUT}.pcap", build(40002 if LAYOUT == "split" else 40003))
