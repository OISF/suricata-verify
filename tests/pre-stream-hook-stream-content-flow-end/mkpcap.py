#!/usr/bin/env python3
"""HTTP request that is ACKed and gets no response; the session is not closed."""
from scapy.all import Ether, IP, TCP, Raw, wrpcap
C, S = "10.0.0.1", "10.0.0.2"
req = b"GET /EVIL HTTP/1.1\r\nHost: a\r\n\r\n"
def p(src, dst, sp, dp, fl, seq, ack, pl=b"", t=0):
    x = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) / TCP(
        sport=sp, dport=dp, flags=fl, seq=seq, ack=ack, window=65000)
    if pl:
        x = x / Raw(pl)
    x.time = 1700000000.0 + t
    return x
wrpcap("input.pcap", [
    p(C, S, 41000, 80, "S", 1000, 0, t=0),
    p(S, C, 80, 41000, "SA", 5000, 1001, t=.001),
    p(C, S, 41000, 80, "A", 1001, 5001, t=.002),
    p(C, S, 41000, 80, "PA", 1001, 5001, req, t=.003),
    p(S, C, 80, 41000, "A", 5001, 1001 + len(req), t=.004)])
