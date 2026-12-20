#!/usr/bin/env python3
#
# Writes pcaps/1.pcap and pcaps/2.pcap: GRE packets whose inner UDP datagram
# carries the marker matched by the test rule. The inner source address
# distinguishes the two files. The reader recycles packets from its small
# pool while reading the files, so inner packets in the second file can reuse
# a packet that still carries the first file's capture object pointer.

from scapy.all import Ether, IP, GRE, UDP, wrpcap

COUNT = 256
MARKER = b"SVTESTMARKER9362"
START = 1700000000


def gen(filename, inner_src, start):
    pkts = []
    for i in range(COUNT):
        pkt = (
            Ether(src="00:01:02:03:04:05", dst="00:01:02:03:04:06")
            / IP(src="10.0.0.1", dst="10.0.0.2", id=1 + i)
            / GRE()
            / IP(src=inner_src, dst="192.168.0.2", id=1 + i)
            / UDP(sport=10000 + i, dport=514)
            / MARKER
        )
        pkt.time = start + i * 0.001
        pkts.append(pkt)
    wrpcap(filename, pkts)


gen("pcaps/1.pcap", "192.168.1.1", START)
gen("pcaps/2.pcap", "192.168.2.1", START + 10)
