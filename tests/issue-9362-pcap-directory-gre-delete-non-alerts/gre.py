#!/usr/bin/env python3
#
# Writes pcaps/1.pcap and pcaps/2.pcap: 32 GRE packets each, every one
# carrying a UDP datagram. Only the datagrams in 1.pcap hold the string the
# rule matches.

from scapy.all import Ether, IP, GRE, UDP, wrpcap

COUNT = 32
MARKER = b"SVTESTMARKER9362"
NO_MARKER = b"SVTESTNOALERT9362"


def gen(filename, payload, start):
    pkts = []
    for i in range(COUNT):
        pkt = (
            Ether(src="00:01:02:03:04:05", dst="00:01:02:03:04:06")
            / IP(src="10.0.0.1", dst="10.0.0.2")
            / GRE()
            / IP(src="192.168.1.1", dst="192.168.0.2")
            / UDP(sport=10000 + i, dport=514)
            / payload
        )
        pkt.time = start + i * 0.001
        pkts.append(pkt)
    wrpcap(filename, pkts)


gen("pcaps/1.pcap", MARKER, 1700000000)
gen("pcaps/2.pcap", NO_MARKER, 1700000010)
