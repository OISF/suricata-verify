#!/usr/bin/env python3
#
# Writes pcaps/1.pcap and pcaps/2.pcap: 256 GRE packets each, every one
# carrying a UDP datagram with the string the rule matches. The inner source
# address tells the two files apart.

from scapy.all import Ether, IP, GRE, UDP, wrpcap

COUNT = 256


def gen(filename, inner_src, start):
    pkts = []
    for i in range(COUNT):
        pkt = (
            Ether(src="00:01:02:03:04:05", dst="00:01:02:03:04:06")
            / IP(src="10.0.0.1", dst="10.0.0.2")
            / GRE()
            / IP(src=inner_src, dst="192.168.0.2")
            / UDP(sport=10000 + i, dport=514)
            / b"SVTESTMARKER9362"
        )
        pkt.time = start + i * 0.001
        pkts.append(pkt)
    wrpcap(filename, pkts)


gen("pcaps/1.pcap", "192.168.1.1", 1700000000)
gen("pcaps/2.pcap", "192.168.2.1", 1700000010)
