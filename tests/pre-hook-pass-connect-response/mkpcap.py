#!/usr/bin/env python3
"""HTTP CONNECT through a proxy: request, response, ACK, first TLS bytes, close."""
from scapy.all import Ether, IP, TCP, Raw, wrpcap
ip = {"c": "10.0.0.1", "s": "10.0.0.2"}
po = {"c": 41000, "s": 80}
seq = {"c": 1000, "s": 5000}
pk = []
t = 1700000000.0
def add(d, fl, pl=b""):
    global t
    o = "s" if d == "c" else "c"
    p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=ip[d], dst=ip[o]) / TCP(
        sport=po[d], dport=po[o], flags=fl, seq=seq[d], ack=seq[o] if "A" in fl else 0, window=65000)
    if pl:
        p = p / Raw(pl)
    p.time = t
    t += 0.001
    pk.append(p)
    seq[d] += len(pl) + (1 if "S" in fl or "F" in fl else 0)
add("c", "S"); add("s", "SA"); add("c", "A")
add("c", "PA", b"CONNECT b.example:443 HTTP/1.1\r\nHost: b.example:443\r\n\r\n")
add("s", "A")
add("s", "PA", b"HTTP/1.1 200 Connection established\r\nX-Evil: NASTY\r\n\r\n")
add("c", "A")
add("c", "PA", b"\x16\x03\x01\x00\x05hello")
add("s", "A")
add("c", "FA"); add("s", "FA"); add("c", "A")
wrpcap("input.pcap", pk)
