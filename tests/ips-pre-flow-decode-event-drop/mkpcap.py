#!/usr/bin/env python3
"""UDP packet whose IPv4 total length is larger than the frame."""
from scapy.all import Ether, IP, UDP, wrpcap
p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(
    src="10.0.0.1", dst="10.0.0.2", len=200) / UDP(sport=1000, dport=2000) / b"hello"
p.time = 1700000000
wrpcap("input.pcap", [p])
