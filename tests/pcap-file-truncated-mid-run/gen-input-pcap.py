#!/usr/bin/env python3
"""Regenerate input.pcap: one complete record, then a cut-off second header.

Init succeeds because the first packet is readable, so the damage only shows up
as a read error partway through the run. 8 trailing zero bytes are half of the
16-byte record header.
"""
import logging

from scapy.all import IP, UDP, wrpcap

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

pkt = IP(src="192.168.1.1", dst="192.168.1.2") / UDP(sport=1234, dport=80) / b"test"
pkt.time = 1700000000.0

wrpcap("tmp.pcap", [pkt], linktype=1)
data = open("tmp.pcap", "rb").read() + b"\x00" * 8
open("input.pcap", "wb").write(data)
