#!/usr/bin/env python3
# The first four packets alternate direction over one address pair. Packets
# five through seven exercise a second pair. by_both alerts on packets 3, 4,
# and 7; by_src and by_dst produce different alert sets for this fixture.
from scapy.all import Ether, IP, UDP, Raw, wrpcap

A, B, C = "10.0.0.1", "10.0.0.2", "10.0.0.3"
pairs = [
    (A, B),
    (B, A),
    (A, B),
    (B, A),
    (A, C),
    (C, A),
    (C, A),
]

pkts = []
for i, (src, dst) in enumerate(pairs):
    pkt = Ether() / IP(src=src, dst=dst) / UDP(sport=40000 + i, dport=9999) / Raw(b"DFMATCH")
    pkt.time = 1700000000 + i * 0.01
    pkts.append(pkt)

wrpcap("input.pcap", pkts)
