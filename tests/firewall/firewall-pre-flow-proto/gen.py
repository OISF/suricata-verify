#!/usr/bin/env python3
# 1: UDP datagram "foobar"; 2: ICMP echo "foobar"; 3-5: TCP handshake;
# 6: TCP data "foobar"; 7: ACK; 8-10: FIN exchange. Same addresses, same ports.
from scapy.all import Ether, IP, TCP, UDP, ICMP, Raw, wrpcap

c, s = "10.0.0.1", "10.0.0.2"
cp, sp = 40000, 8080
pkts = []
t = 1700000000.0


def add(src, p):
    global t
    if src == c:
        e = Ether(src="00:00:00:00:00:01", dst="00:00:00:00:00:02") / p
    else:
        e = Ether(src="00:00:00:00:00:02", dst="00:00:00:00:00:01") / p
    e.time = t
    t += 0.01
    pkts.append(e)


add(c, IP(src=c, dst=s) / UDP(sport=cp, dport=sp) / Raw(b"foobar"))
add(c, IP(src=c, dst=s) / ICMP(type=8, id=1, seq=1) / Raw(b"foobar"))
cs, ss = 1000, 5000
add(c, IP(src=c, dst=s) / TCP(sport=cp, dport=sp, flags="S", seq=cs))
cs += 1
add(s, IP(src=s, dst=c) / TCP(sport=sp, dport=cp, flags="SA", seq=ss, ack=cs))
ss += 1
add(c, IP(src=c, dst=s) / TCP(sport=cp, dport=sp, flags="A", seq=cs, ack=ss))
d = b"foobar"
add(c, IP(src=c, dst=s) / TCP(sport=cp, dport=sp, flags="PA", seq=cs, ack=ss) / Raw(d))
cs += len(d)
add(s, IP(src=s, dst=c) / TCP(sport=sp, dport=cp, flags="A", seq=ss, ack=cs))
add(c, IP(src=c, dst=s) / TCP(sport=cp, dport=sp, flags="FA", seq=cs, ack=ss))
cs += 1
add(s, IP(src=s, dst=c) / TCP(sport=sp, dport=cp, flags="FA", seq=ss, ack=cs))
ss += 1
add(c, IP(src=c, dst=s) / TCP(sport=cp, dport=sp, flags="A", seq=cs, ack=ss))

wrpcap("input.pcap", pkts)
