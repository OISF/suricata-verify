#!/usr/bin/env python3
"""Regenerate input.pcap: a valid pcap global header with no records."""
import logging

from scapy.all import wrpcap

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

wrpcap("input.pcap", [], linktype=1)
