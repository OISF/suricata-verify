#!/usr/bin/env python3

# Copy of the sip-body-frames capture where the SIP response in packet 7,
# sent to server, has no colon after its Call-ID header name, so that
# parsing it fails and the app-layer error policy applies.

from scapy.all import *
from scapy.layers.inet import IP, UDP

packets = rdpcap("../sip-body-frames/public-cloudshark-sip-s0.pcap")

pkt = packets[6]
load = bytes(pkt[Raw].load)
assert load.startswith(b"SIP/2.0 200 OK")
offset = load.index(b"Call-ID: ") + len(b"Call-ID")
pkt[Raw].load = load[:offset] + b" " + load[offset + 1 :]
del pkt[UDP].chksum

wrpcap("input.pcap", packets)
