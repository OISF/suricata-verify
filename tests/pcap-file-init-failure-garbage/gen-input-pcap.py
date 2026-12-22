#!/usr/bin/env python3
"""Regenerate input.pcap: printable text: no pcap magic of any variant."""
open("input.pcap", "wb").write(b"this is not a pcap file\n")
