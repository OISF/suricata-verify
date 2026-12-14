#!/usr/bin/env python3
"""Generate PCAP for the byte variable order warning test.

Four HTTP transactions on one connection. Each URI holds eight one-digit
values after "/o/", and each response body is seven bytes, so a rule that
sets a variable in one buffer and reads it in another can alert on all
four.
"""
from scapy.all import IP, TCP, Raw, wrpcap

PORT = 40028
# (uri, response body), one transaction each
TXS = [
    (b"/o/15191111/", b"abXYZcd"),
    (b"/o/12191111/", b"abXYZcd"),
    (b"/o/11121111/", b"abcdXYZ"),
    (b"/o/11141111/", b"abcdXYZ"),
]

SRC, DST, SPORT, DPORT = "192.168.1.100", "192.168.1.1", PORT, 80


def request(uri):
    return b"GET " + uri + b" HTTP/1.1\r\nHost: example.com\r\n\r\n"


def response(body):
    return (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
            + str(len(body)).encode() + b"\r\n\r\n" + body)


reqs = [request(u) for u, _ in TXS]
resps = [response(b) for _, b in TXS]

c, s = 100, 200
pkts = [IP(src=SRC, dst=DST) / TCP(sport=SPORT, dport=DPORT, flags="S", seq=c),
        IP(src=DST, dst=SRC) / TCP(sport=DPORT, dport=SPORT, flags="SA", seq=s, ack=c + 1)]
c += 1
s += 1
pkts.append(IP(src=SRC, dst=DST) / TCP(sport=SPORT, dport=DPORT, flags="A", seq=c, ack=s))
# all requests go out before any response: one transaction each, one flow
for r in reqs:
    pkts.append(IP(src=SRC, dst=DST) / TCP(sport=SPORT, dport=DPORT, flags="PA", seq=c, ack=s) / Raw(load=r))
    c += len(r)
pkts.append(IP(src=DST, dst=SRC) / TCP(sport=DPORT, dport=SPORT, flags="A", seq=s, ack=c))
for r in resps:
    pkts.append(IP(src=DST, dst=SRC) / TCP(sport=DPORT, dport=SPORT, flags="PA", seq=s, ack=c) / Raw(load=r))
    s += len(r)
    pkts.append(IP(src=SRC, dst=DST) / TCP(sport=SPORT, dport=DPORT, flags="A", seq=c, ack=s))
pkts.append(IP(src=SRC, dst=DST) / TCP(sport=SPORT, dport=DPORT, flags="FA", seq=c, ack=s))
pkts.append(IP(src=DST, dst=SRC) / TCP(sport=DPORT, dport=SPORT, flags="FA", seq=s, ack=c + 1))
pkts.append(IP(src=SRC, dst=DST) / TCP(sport=SPORT, dport=DPORT, flags="A", seq=c + 1, ack=s + 1))

wrpcap("input.pcap", pkts)
