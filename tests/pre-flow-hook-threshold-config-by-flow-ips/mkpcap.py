#!/usr/bin/env python3
"""Two complete HTTP sessions from the same client: ports 40001 and 40002."""
from scapy.all import Ether, IP, TCP, Raw, wrpcap

C, S = "10.0.0.1", "10.0.0.2"
pkts = []
t = 1700000000.0


def add(src, dst, sport, dport, flags, seq, ack, data=b""):
    global t
    p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) / TCP(
        sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, window=8192)
    if data:
        p = p / Raw(data)
    p.time = t
    t += 0.01
    pkts.append(p)


for port in (40001, 40002):
    req = b"GET /%d HTTP/1.1\r\nHost: example.com\r\n\r\n" % port
    rsp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    c, s = 1000, 5000
    add(C, S, port, 80, "S", c, 0)
    add(S, C, 80, port, "SA", s, c + 1)
    c, s = c + 1, s + 1
    add(C, S, port, 80, "A", c, s)
    add(C, S, port, 80, "PA", c, s, req)
    c += len(req)
    add(S, C, 80, port, "PA", s, c, rsp)
    s += len(rsp)
    add(C, S, port, 80, "FA", c, s)
    add(S, C, 80, port, "FA", s, c + 1)
    add(C, S, port, 80, "A", c + 1, s + 1)
wrpcap("input.pcap", pkts)
