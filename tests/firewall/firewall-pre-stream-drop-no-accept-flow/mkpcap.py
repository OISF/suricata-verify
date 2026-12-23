#!/usr/bin/env python3
"""TCP session whose SYN/ACK is sent twice, as a stock server does when the first one is lost."""
from scapy.all import Ether, IP, TCP, Raw, wrpcap
C, S = "10.0.0.1", "10.0.0.2"
G = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"
R = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
def p(d, fl, seq, ack, pl=b""):
    m = ("02:00:00:00:00:01", "02:00:00:00:00:02")
    a, b = (0, 1) if d == "c" else (1, 0)
    ip, po = (C, S), (41000, 80)
    x = Ether(src=m[a], dst=m[b]) / IP(src=ip[a], dst=ip[b]) / TCP(
        sport=po[a], dport=po[b], flags=fl, seq=seq, ack=ack, window=65000)
    return x / Raw(pl) if pl else x
pk = [p("c", "S", 1000, 0), p("s", "SA", 5000, 1001), p("s", "SA", 5000, 1001),
      p("c", "A", 1001, 5001), p("c", "PA", 1001, 5001, G),
      p("s", "A", 5001, 1001 + len(G)), p("s", "PA", 5001, 1001 + len(G), R)]
for i, x in enumerate(pk):
    x.time = 1700000000 + i * 0.01
wrpcap("input.pcap", pk)
