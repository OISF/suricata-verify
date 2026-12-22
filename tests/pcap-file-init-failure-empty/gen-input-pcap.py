#!/usr/bin/env python3
"""Regenerate input.pcap: a 0-byte file, so not a pcap at all."""
open("input.pcap", "wb").close()
