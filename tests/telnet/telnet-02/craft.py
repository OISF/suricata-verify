#!/usr/bin/env python3
"""Craft the port-23 telnet probe capture: the server sends a banner
line before the login prompt, and the first bytes of either direction
carry no IAC sequence. Detection on port 23 is port based and must
not require telnet specific data at the start of the stream.

  python3 craft.py telnet.pcap
"""
import sys
from scapy.all import IP, TCP, Ether, wrpcap

cli, srv, cport = "10.0.0.1", "10.0.0.2", 40000
pkts = []
cseq, sseq = 1000, 5000

def add(src, sport, dst, dport, flags, seq, ack, payload=b""):
    pkts.append(Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack) / payload)

add(cli, cport, srv, 23, "S", cseq, 0); cseq += 1
add(srv, 23, cli, cport, "SA", sseq, cseq); sseq += 1
add(cli, cport, srv, 23, "A", cseq, sseq)
for d, data in [("s", b"\r\nUbuntu 24.04.1 LTS\r\nhost login: "),
                ("c", b"root\r\n"),
                ("s", b"root\r\nPassword: "),
                ("c", b"secret\r\n"),
                ("s", b"\r\nWelcome to Ubuntu 24.04.1 LTS\r\n$ "),
                ("c", b"exit\r\n")]:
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
