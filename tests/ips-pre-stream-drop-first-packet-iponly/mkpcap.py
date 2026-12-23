#!/usr/bin/env python3
from scapy.all import *
C, S = "02:00:00:00:00:01", "02:00:00:00:00:02"
def wr(p):
    for i, x in enumerate(p):
        x.time = 1700000000 + i * 0.01
    wrpcap("input.pcap", p)
seq = {"c": 1000, "s": 5000}
p = []
def add(d, fl, pl=b""):
    o = "s" if d == "c" else "c"
    ip, po = {"c": "10.0.0.1", "s": "10.0.0.2"}, {"c": 41000, "s": 80}
    x = Ether(src=C, dst=S) / IP(src=ip[d], dst=ip[o]) / TCP(sport=po[d], dport=po[o], flags=fl,
        seq=seq[d], ack=seq[o] if "A" in fl else 0, window=65000)
    p.append(x / Raw(pl) if pl else x)
    seq[d] += len(pl) + (1 if "S" in fl or "F" in fl else 0)
add("c", "S"); add("s", ""); add("s", "SA"); add("c", "A")
add("c", "PA", b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n")
add("s", "PA", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
add("c", "A"); add("c", "FA"); add("s", "FA"); add("c", "A")
wr(p)
