#!/usr/bin/env python3
#
# Regenerate input.pcap for the TLS 1.3 HelloRetryRequest CCS firewall test.
#
# Needs the Redmine #7016 attachment:
#
#   2230016-1715022109-192.168.0.34-59785-20.150.125.193-443.pcap
#
# Usage: python3 make-pcap.py <attachment.pcap>
#
# Takes packets 1-16: TCP setup, first ClientHello, HelloRetryRequest,
# server CCS, client CCS + retried ClientHello, server handshake records,
# and the first client Application Data record (packet 16). That last
# record is where the client must enter client_data, not the CCS.
#
# Requires scapy. Validate with:
#   tshark -r input.pcap -Y tls.handshake

import sys
from pathlib import Path

from scapy.all import TCP, rdpcap, wrpcap

if len(sys.argv) != 2:
    sys.exit("usage: make-pcap.py <redmine-7016-attachment.pcap>")

out = Path(__file__).parent / "input.pcap"
pkts = rdpcap(sys.argv[1])[:16]
assert len(pkts) == 16
# packet 16 starts with a TLS Application Data record header
assert bytes(pkts[15][TCP].payload)[:5] == bytes.fromhex("1703030045")
wrpcap(str(out), pkts, linktype=101)
print("wrote", out)
