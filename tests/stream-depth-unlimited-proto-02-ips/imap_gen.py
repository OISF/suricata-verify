#!/usr/bin/env python3
"""IMAP flow: the client sends 30690 bytes of NOOP commands, then a command
with the marker split over two packets: "a3 EV" + "IL". Each data packet is
ACKed by the peer, the flow closes with FINs.

usage: imap_gen.py out.pcap
"""
import sys
from scapy.all import IP, TCP, Raw, wrpcap

CLI, SRV, SPORT, DPORT = '10.0.0.1', '10.0.0.2', 40000, 143
pkts = []
t = [1700000000.0]


def put(p):
    t[0] += 0.001
    p.time = t[0]
    pkts.append(p)


steps = [('s', b'* OK ready\r\n'), ('c', b'a1 NOOP\r\n'), ('s', b'a1 OK\r\n')]
steps += [('c', b'a2 NOOP\r\n' * 155)] * 22
steps += [('c', b'a3 EV'), ('c', b'IL\r\n'), ('s', b'a3 BAD\r\n')]

cseq, sseq = 1000, 5000
C = dict(src=CLI, dst=SRV)
S = dict(src=SRV, dst=CLI)
cp = dict(sport=SPORT, dport=DPORT)
sp = dict(sport=DPORT, dport=SPORT)
put(IP(**C) / TCP(**cp, flags='S', seq=cseq))
put(IP(**S) / TCP(**sp, flags='SA', seq=sseq, ack=cseq + 1))
cseq += 1
sseq += 1
put(IP(**C) / TCP(**cp, flags='A', seq=cseq, ack=sseq))
for d, data in steps:
    if d == 'c':
        put(IP(**C) / TCP(**cp, flags='PA', seq=cseq, ack=sseq) / Raw(data))
        cseq += len(data)
        put(IP(**S) / TCP(**sp, flags='A', seq=sseq, ack=cseq))
    else:
        put(IP(**S) / TCP(**sp, flags='PA', seq=sseq, ack=cseq) / Raw(data))
        sseq += len(data)
        put(IP(**C) / TCP(**cp, flags='A', seq=cseq, ack=sseq))
put(IP(**C) / TCP(**cp, flags='FA', seq=cseq, ack=sseq))
put(IP(**S) / TCP(**sp, flags='FA', seq=sseq, ack=cseq + 1))
put(IP(**C) / TCP(**cp, flags='A', seq=cseq + 1, ack=sseq + 1))
wrpcap(sys.argv[1], pkts)
