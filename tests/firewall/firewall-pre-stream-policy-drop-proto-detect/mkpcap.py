#!/usr/bin/env python3
"""SMTP session: the server's first packet after EHLO is a plain ACK."""
from scapy.all import IP, TCP, Ether, wrpcap

C, S = "10.0.0.1", "10.0.0.2"
seq = {C: 1000, S: 5000}
pkts = []


def add(src, flags, data=b""):
    dst = S if src == C else C
    sport, dport = (4000, 25) if src == C else (25, 4000)
    ack = 0 if flags == "S" else seq[dst]
    p = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) /
         TCP(sport=sport, dport=dport, flags=flags, seq=seq[src], ack=ack) / data)
    p.time = 1700000000 + len(pkts) * 0.01
    pkts.append(p)
    seq[src] += len(data) + (1 if "S" in flags or "F" in flags else 0)


add(C, "S")
add(S, "SA")
add(C, "A")
add(S, "PA", b"220 mail ESMTP\r\n")
add(C, "A")
add(C, "PA", b"EHLO client\r\n")
add(S, "A")
add(S, "PA", b"250 mail\r\n")
add(C, "A")
wrpcap("input.pcap", pkts)
