#!/usr/bin/env python3
"""Regenerate input.pcap: a single IPv4/UDP packet at linktype 1.

Nothing here is IPv6, which is the point: the test filters on ip6.
"""
import logging

from scapy.all import IP, UDP, wrpcap

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

pkt = IP(src="192.168.1.1", dst="192.168.1.2") / UDP(sport=1234, dport=80) / b"test"
pkt.time = 1700000000.0

wrpcap("input.pcap", [pkt], linktype=1)
