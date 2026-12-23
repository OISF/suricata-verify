#!/usr/bin/env python3
from scapy.all import IP, TCP, Ether, Raw, wrpcap
pk, seq, t = [], {"c": 1000, "s": 5000}, 1700000000.0
def add(d, fl, pl=b""):
    global t
    o = "s" if d == "c" else "c"
    ip = {"c": "10.0.0.1", "s": "10.0.0.2"}; po = {"c": 41000, "s": 80}
    p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=ip[d], dst=ip[o]) / TCP(
        sport=po[d], dport=po[o], flags=fl, seq=seq[d], ack=seq[o] if "A" in fl else 0, window=65000)
    if pl:
        p = p / Raw(pl)
    p.time = t; t += 0.001; pk.append(p)
    seq[d] += len(pl) + (1 if "S" in fl or "F" in fl else 0)
add("c", "S"); add("s", "SA"); add("c", "A")
for i in range(600):
    add("c", "PA", b"GET /%d HTTP/1.1\r\nHost: a\r\n\r\n" % i)
    add("s", "PA", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
add("c", "A"); add("c", "FA"); add("s", "FA"); add("c", "A")
wrpcap("input.pcap", pk)
