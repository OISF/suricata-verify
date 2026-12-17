#!/usr/bin/env python3
"""Regenerate input.pcap: a pcap whose linktype Suricata cannot read.

Linktype 147 is DLT_USER0, a user-defined type that is not in the set the
pcap-file source decodes, so InitPcapFile() fails before a single packet is
read and the run captures nothing. A user type is deliberate: a real one
could start being supported someday and quietly turn this into a run that
reads the file fine.

pkt.time is fixed so a regenerated file is byte-identical to the committed one.
"""
import logging

from scapy.all import IP, UDP, wrpcap

# scapy has no layer for DLT_USER0, so it warns that the declared linktype
# does not match what it would have picked for the packet. That is the point.
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

pkt = (
    IP(src="192.168.1.1", dst="192.168.1.2")
    / UDP(sport=1234, dport=80)
    / b"test"
)
pkt.time = 1700000000.0

wrpcap("input.pcap", [pkt], linktype=147)
