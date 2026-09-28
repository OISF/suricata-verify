#!/usr/bin/env python3
# Generates input.pcap: a valid DNS/UDP query and response, then a malformed
# query (QDCOUNT=5, junk body with a marker) and a valid query again. The
# malformed datagram must still own a dns.pdu frame (frame-first creation),
# even though it never becomes a transaction.
import os
from scapy.all import IP, UDP, DNS, DNSQR, DNSRR, Raw, wrpcap

c, s = "10.9.0.1", "10.9.0.2"
t = 1700000000.0
def at(p):
    global t
    t += 0.01
    p.time = t
    return p

q = DNS(id=0x1111, rd=1, qd=DNSQR(qname="example.com"))
bad = bytes.fromhex("2222 0100 0005 0000 0000 0000") + b"MALFORMEDX" + b"\x00" * 6
q2 = DNS(id=0x3333, rd=1, qd=DNSQR(qname="example.org"))
r = DNS(id=0x1111, qr=1, aa=1, qd=DNSQR(qname="example.com"),
        an=DNSRR(rrname="example.com", rdata="1.2.3.4"))
dns = [at(IP(src=c, dst=s) / UDP(sport=33333, dport=53) / q),
       at(IP(src=s, dst=c) / UDP(sport=53, dport=33333) / r),
       at(IP(src=c, dst=s) / UDP(sport=33333, dport=53) / Raw(bad)),
       at(IP(src=c, dst=s) / UDP(sport=33333, dport=53) / q2)]

here = os.path.dirname(os.path.abspath(__file__))
wrpcap(os.path.join(here, "input.pcap"), dns)
