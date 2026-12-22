#!/usr/bin/env python3
# two HTTP transactions, /a and /b, on one flow
import sys
from scapy.all import *
c, s = "10.0.0.1", "10.0.0.2"
pk = []; sq = {1: 1000, 0: 5000}
def t(d, fl, pl=b""):
    a, b = ((c, 40000), (s, 80)) if d else ((s, 80), (c, 40000))
    p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=a[0], dst=b[0]) / TCP(sport=a[1], dport=b[1], flags=fl, seq=sq[d], ack=0 if fl == "S" else sq[1 - d])
    if pl: p = p / Raw(pl)
    p.time = 1700000000 + len(pk) * 0.01
    pk.append(p); sq[d] += len(pl) + (1 if "S" in fl or "F" in fl else 0)
t(1, "S"); t(0, "SA"); t(1, "A")
for u in (b"/a", b"/b"):
    t(1, "PA", b"GET " + u + b" HTTP/1.1\r\nHost: x\r\n\r\n"); t(0, "PA", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); t(1, "A")
t(1, "FA"); t(0, "FA"); t(1, "A")
wrpcap(sys.argv[1], pk)
