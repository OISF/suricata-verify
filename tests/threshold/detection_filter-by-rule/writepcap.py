#!/usr/bin/env python3
# Four UDP matches with different source and destination addresses. The
# by_rule counters are shared across all four packets but separate per sid.
from scapy.all import Ether, IP, UDP, Raw, wrpcap

pairs = [
    ("10.0.0.1", "10.0.0.2"),
    ("10.0.0.3", "10.0.0.4"),
    ("10.0.0.1", "10.0.0.5"),
    ("10.0.0.3", "10.0.0.6"),
]

pkts = []
for i, (src, dst) in enumerate(pairs):
    pkt = Ether() / IP(src=src, dst=dst) / UDP(sport=40000 + i, dport=9999) / Raw(b"DFMATCH")
    pkt.time = 1700000000 + i * 0.01
    pkts.append(pkt)

wrpcap("input.pcap", pkts)
