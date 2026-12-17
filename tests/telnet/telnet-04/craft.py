#!/usr/bin/env python3
"""MR 254 review repro: server data delivered together with EOF.

A failed telnet login where the server sends its result line and then
resets the connection before the client ACKs that data. The stream
engine hands the unACKed server data to the app-layer in the same call
that carries STREAM_EOF (session TCP_CLOSED).

  python3 craft.py telnet.pcap
"""
import sys
from scapy.all import IP, TCP, Ether, wrpcap

cli, srv, cport = "10.0.0.1", "10.0.0.2", 40001
pkts = []
cseq, sseq = 1000, 5000


def add(src, sport, dst, dport, flags, seq, ack, payload=b""):
    pkts.append(Ether() / IP(src=src, dst=dst) /
                TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack) / payload)


add(cli, cport, srv, 23, "S", cseq, 0); cseq += 1
add(srv, 23, cli, cport, "SA", sseq, cseq); sseq += 1
add(cli, cport, srv, 23, "A", cseq, sseq)
for d, data in [("s", b"login: "),
                ("c", b"bob\r\n"),
                ("s", b"bob\r\nPassword: "),
                ("c", b"wrong\r\n")]:
    if d == "s":
        add(srv, 23, cli, cport, "PA", sseq, cseq, data); sseq += len(data)
        add(cli, cport, srv, 23, "A", cseq, sseq)
    else:
        add(cli, cport, srv, 23, "PA", cseq, sseq, data); cseq += len(data)
        add(srv, 23, cli, cport, "A", sseq, cseq)
# result line, then the server resets before the client ACKs it
res = b"\r\nLogin incorrect\r\n"
add(srv, 23, cli, cport, "PA", sseq, cseq, res); sseq += len(res)
add(srv, 23, cli, cport, "R", sseq, 0)
wrpcap(sys.argv[1], pkts)
