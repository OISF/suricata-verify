#!/usr/bin/env python3
from scapy.all import *
C, S = "02:00:00:00:00:01", "02:00:00:00:00:02"
def wr(p):
    for i, x in enumerate(p):
        x.time = 1700000000 + i * 0.01
    wrpcap("input.pcap", p)
e = Ether(src=C, dst=S)
wr([Ether(src=C, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc="10.0.0.1", pdst="10.0.0.2"),
    Ether(src=C, dst=S, type=0x88B5) / Raw(b"x" * 46),
    e / Dot1Q(vlan=1) / Dot1Q(vlan=2) / Dot1Q(vlan=3) / Dot1Q(vlan=4)
        / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1000, dport=22, flags="S"),
    e / IP(src="192.168.1.1", dst="10.0.0.2") / UDP(sport=1000, dport=2000) / Raw(b"x")])
