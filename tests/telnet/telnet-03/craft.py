#!/usr/bin/env python3
"""Craft the telnet tx-model capture: a realistic login exchange
(success) followed by a re-login (failure). The server prompts without
a line end and waits; the stream carries IAC commands (WILL, suboptions,
EL, DO, an escaped IAC).

  python3 craft.py telnet.pcap
"""
import sys
from scapy.all import IP, TCP, Ether, wrpcap

cli, srv, cport = "10.0.0.1", "10.0.0.2", 40000
pkts = []
cseq, sseq = 1000, 5000


def add(src, sport, dst, dport, flags, seq, ack, payload=b""):
    pkts.append(
        Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags,
                                             seq=seq, ack=ack) / payload)


add(cli, cport, srv, 23, "S", cseq, 0); cseq += 1
add(srv, 23, cli, cport, "SA", sseq, cseq); sseq += 1
add(cli, cport, srv, 23, "A", cseq, sseq)

for d, data in [
    ("s", b"\xff\xfb\x01login: "),          # WILL ECHO, login prompt (no line end)
    ("c", b"root\r\n"),
    ("s", b"root\r\n\xff\xfa\x18\x01\x00\x15\x00\xff\xf0Password: "),  # echo, SB TTYPE, password prompt
    ("c", b"\xff\xf8secret\r\n"),           # EL, password
    ("s", b"\r\n\xff\xfa\x22\x01\x0f\xff\xf0Last login: Mon Nov 17 10:00:00 2026\r\n"),
    ("c", b"ls\r\n"),                       # shell (no tx)
    ("s", b"total 0\r\n"),
    ("s", b"logout\r\nlogin: "),            # re-login prompt
    ("c", b"bob\r\n"),
    ("s", b"Password: "),
    ("c", b"wrong\r\n"),
    ("s", b"Login incorrect\r\n"),
    ("s", b"\xff\xff\xff\xfd\x03"),         # escaped IAC, DO SUPPRESS GO AHEAD
]:
    if d == "s":
        add(srv, 23, cli, cport, "PA", sseq, cseq, data); sseq += len(data)
        add(cli, cport, srv, 23, "A", cseq, sseq)
    else:
        add(cli, cport, srv, 23, "PA", cseq, sseq, data); cseq += len(data)
        add(srv, 23, cli, cport, "A", sseq, cseq)

add(cli, cport, srv, 23, "FA", cseq, sseq); cseq += 1
add(srv, 23, cli, cport, "FA", sseq, cseq); sseq += 1
add(cli, cport, srv, 23, "A", cseq, sseq)

wrpcap(sys.argv[1], pkts)
