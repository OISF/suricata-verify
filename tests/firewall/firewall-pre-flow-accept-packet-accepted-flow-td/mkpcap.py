#!/usr/bin/env python3
from scapy.all import Ether, IP, TCP, wrpcap

C, S = "10.0.0.1", "10.0.0.2"
REQ = b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n"
RSP = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
pkts = []
seq = {C: 100, S: 500}


def send(src, flags, data=b""):
    dst, sport, dport = (S, 1024, 80) if src == C else (C, 80, 1024)
    p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, seq=seq[src],
                                             ack=seq[dst] if "A" in flags else 0) / data
    p.time = 1000 + len(pkts) * 0.01
    pkts.append(p)
    seq[src] += len(data) + ("S" in flags) + ("F" in flags)


for args in ((C, "S"), (S, "SA"), (C, "A"), (C, "PA", REQ), (S, "A"), (S, "PA", RSP), (C, "A"),
             (C, "FA"), (S, "FA"), (C, "A")):
    send(*args)
wrpcap("input.pcap", pkts)
