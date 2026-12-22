#!/usr/bin/env python3
"""Regenerate input/: one readable pcap and two that are not.

good.pcap is a single IPv4/UDP packet at linktype 1, the same one the
pcap-file-init-failure tests derive from. bad-format.pcap is printable text, so no pcap magic of any variant
and bad-empty.pcap is 0 bytes.
"""
import logging
import os

from scapy.all import IP, UDP, wrpcap

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

os.makedirs("input", exist_ok=True)

pkt = IP(src="192.168.1.1", dst="192.168.1.2") / UDP(sport=1234, dport=80) / b"test"
pkt.time = 1700000000.0

wrpcap("input/good.pcap", [pkt], linktype=1)
open("input/bad-format.pcap", "wb").write(b"this is not a pcap file\n")
open("input/bad-empty.pcap", "wb").close()
