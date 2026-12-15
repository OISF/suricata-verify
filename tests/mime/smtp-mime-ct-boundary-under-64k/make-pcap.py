#!/usr/bin/env python3
"""Writes input.pcap: one SMTP session whose multipart Content-Type is
folded over padding parameters, boundary= last, then a base64 attachment
evil.exe. PAD sets the padding before boundary=.

usage: make-pcap.py [outfile]
"""
import base64
import sys

from scapy.all import IP, TCP, Ether, Raw, wrpcap

PAD = 60 * 1024

CLI, SRV = "10.0.0.1", "10.0.0.2"
CPORT, SPORT = 40000, 25
PAYLOAD = b"MZ" + b"EVIL-PAYLOAD-0123456789-" * 40


def session(message):
    pkts = []
    seq = {"c": 1000, "s": 5000}
    ts = [1700000000.0]

    def add(from_client, flags, data=b""):
        if from_client:
            p = Ether() / IP(src=CLI, dst=SRV) / TCP(
                sport=CPORT, dport=SPORT, flags=flags, seq=seq["c"], ack=seq["s"])
        else:
            p = Ether() / IP(src=SRV, dst=CLI) / TCP(
                sport=SPORT, dport=CPORT, flags=flags, seq=seq["s"], ack=seq["c"])
        if data:
            p = p / Raw(data)
        ts[0] += 0.001
        p.time = ts[0]
        pkts.append(p)
        key = "c" if from_client else "s"
        seq[key] += len(data) + (1 if ("S" in flags or "F" in flags) else 0)

    ts[0] += 0.001
    p = Ether() / IP(src=CLI, dst=SRV) / TCP(sport=CPORT, dport=SPORT, flags="S", seq=seq["c"])
    p.time = ts[0]
    pkts.append(p)
    seq["c"] += 1
    ts[0] += 0.001
    p = Ether() / IP(src=SRV, dst=CLI) / TCP(sport=SPORT, dport=CPORT, flags="SA",
                                             seq=seq["s"], ack=seq["c"])
    p.time = ts[0]
    pkts.append(p)
    seq["s"] += 1
    add(True, "A")

    def client(data):
        for off in range(0, len(data), 1400):
            add(True, "PA", data[off:off + 1400])
            add(False, "A")

    def server(data):
        add(False, "PA", data)
        add(True, "A")

    server(b"220 mx.example ESMTP\r\n")
    client(b"EHLO client.example\r\n")
    server(b"250 mx.example\r\n")
    client(b"MAIL FROM:<a@client.example>\r\n")
    server(b"250 ok\r\n")
    client(b"RCPT TO:<b@mx.example>\r\n")
    server(b"250 ok\r\n")
    client(b"DATA\r\n")
    server(b"354 go ahead\r\n")
    client(message + b".\r\n")
    server(b"250 queued\r\n")
    client(b"QUIT\r\n")
    server(b"221 bye\r\n")
    add(True, "FA")
    add(False, "FA")
    add(True, "A")
    return pkts


def message():
    folds = b"".join(b" x-p%d=\"" % k + b"a" * 900 + b"\";\r\n" for k in range(PAD // 900))
    b64 = base64.encodebytes(PAYLOAD).replace(b"\n", b"\r\n")
    return (b"Subject: probe\r\n"
            b"Content-Type: multipart/mixed;\r\n" + folds +
            b" boundary=\"BND\"\r\n"
            b"\r\n"
            b"--BND\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"hello\r\n"
            b"--BND\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Content-Disposition: attachment; filename=\"evil.exe\"\r\n"
            b"Content-Transfer-Encoding: base64\r\n"
            b"\r\n" + b64 +
            b"--BND--\r\n")


if __name__ == "__main__":
    wrpcap(sys.argv[1] if len(sys.argv) > 1 else "input.pcap", session(message()))
