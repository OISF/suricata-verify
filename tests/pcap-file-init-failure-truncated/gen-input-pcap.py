#!/usr/bin/env python3
"""Regenerate input.pcap: a valid header cut off inside the first record.

The record header starts at offset 24 and is 16 bytes; keeping 8 of them leaves
a file that cannot yield a first packet, so InitPcapFile() fails.
"""
import logging

from scapy.all import IP, UDP, wrpcap

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

pkt = IP(src="192.168.1.1", dst="192.168.1.2") / UDP(sport=1234, dport=80) / b"test"
pkt.time = 1700000000.0

wrpcap("tmp.pcap", [pkt], linktype=1)
data = open("tmp.pcap", "rb").read()[:24 + 8]
open("input.pcap", "wb").write(data)
