#!/usr/bin/env python3
# A UDP flow and an ICMP echo flow with two packets per direction, then a TCP
# session: handshake, three client data segments, each ACKed, FIN exchange.
from scapy.all import Ether, IP, UDP, ICMP, TCP, Raw, wrpcap

c, s = "10.0.0.1", "10.0.0.2"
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


# packets 1-4
for d in [b"udp first", b"udp second"]:
    add(c, IP(src=c, dst=s) / UDP(sport=40000, dport=5000) / Raw(d + b" ts"))
    add(s, IP(src=s, dst=c) / UDP(sport=5000, dport=40000) / Raw(d + b" tc"))

# packets 5-8
for seq, d in [(1, b"icmp ping one"), (2, b"icmp ping two")]:
    add(c, IP(src=c, dst=s) / ICMP(type=8, id=7, seq=seq) / Raw(d))
    add(s, IP(src=s, dst=c) / ICMP(type=0, id=7, seq=seq) / Raw(d))

# packets 9-20
cp, sp = 40000, 8080
cs, ss = 1000, 5000
add(c, IP(src=c, dst=s) / TCP(sport=cp, dport=sp, flags="S", seq=cs))
cs += 1
add(s, IP(src=s, dst=c) / TCP(sport=sp, dport=cp, flags="SA", seq=ss, ack=cs))
ss += 1
add(c, IP(src=c, dst=s) / TCP(sport=cp, dport=sp, flags="A", seq=cs, ack=ss))
for d in [b"hello foo", b"bar and ", b"more data here\n"]:
    add(c, IP(src=c, dst=s) / TCP(sport=cp, dport=sp, flags="PA", seq=cs, ack=ss) / Raw(d))
    cs += len(d)
    add(s, IP(src=s, dst=c) / TCP(sport=sp, dport=cp, flags="A", seq=ss, ack=cs))
add(c, IP(src=c, dst=s) / TCP(sport=cp, dport=sp, flags="FA", seq=cs, ack=ss))
cs += 1
add(s, IP(src=s, dst=c) / TCP(sport=sp, dport=cp, flags="FA", seq=ss, ack=cs))
ss += 1
add(c, IP(src=c, dst=s) / TCP(sport=cp, dport=sp, flags="A", seq=cs, ack=ss))

wrpcap("input.pcap", pkts)
