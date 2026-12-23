#!/usr/bin/env python3
# Copy of ../dns-over-http2/dns_over_https.pcap with a client ACK after each
# server segment, so IDS reassembly hands each response segment over alone.
import sys
from scapy.all import conf, rdpcap, wrpcap, IP, TCP, Ether
conf.layers.filter([Ether, IP, TCP])
pkts = rdpcap(sys.argv[1] if len(sys.argv) > 1 else "../dns-over-http2/dns_over_https.pcap")
out = []
cli = {}
for p in pkts:
    out.append(p)
    if TCP not in p:
        continue
    t = p[TCP]
    if t.dport == 443 or t.dport == 80:
        cli[(p[IP].src, t.sport)] = (t.seq + len(t.payload), p)
    elif len(t.payload) > 0 and (p[IP].dst, t.dport) in cli:
        cseq, cp = cli[(p[IP].dst, t.dport)]
        a = cp.copy()
        a[TCP].remove_payload()
        a[TCP].flags = "A"
        a[TCP].seq = cseq
        a[TCP].ack = t.seq + len(t.payload)
        del a[IP].len, a[IP].chksum, a[TCP].chksum
        a.time = p.time + 0.0001
        out.append(Ether(bytes(a)))
        out[-1].time = p.time + 0.0001
wrpcap(sys.argv[2] if len(sys.argv) > 2 else "input.pcap", out)
