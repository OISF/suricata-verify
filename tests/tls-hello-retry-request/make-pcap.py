#!/usr/bin/env python3
#
# Regenerate input.pcap for the tls-hello-retry-request test.
#
# Needs the Redmine #7016 attachment, the original capture from
# 192.168.0.34:59785 to 20.150.125.193:443:
#
#   2230016-1715022109-192.168.0.34-59785-20.150.125.193-443.pcap
#
# Usage: python3 make-pcap.py <attachment.pcap>
#
# Takes the first 7 packets (SYN .. retried ClientHello) and drops the two
# optional middlebox-compatibility ChangeCipherSpec records (RFC 8446 D.4)
# so the retried ClientHello is parsed on unfixed builds. Without the CCS,
# Suricata reports MULTIPLE_SNI_EXTENSIONS for a valid HelloRetryRequest.
#
# The CCS variant of the same capture is the input of
# tests/tls-hello-retry-request-ccs.
#
# Requires scapy. Validate the result with:
#   tshark -r input.pcap -Y tls.handshake

import sys
from pathlib import Path

from scapy.all import IP, TCP, Raw, rdpcap, wrpcap

CCS = bytes.fromhex("140303000101")  # CCS record, legacy TLS 1.2 record version

if len(sys.argv) != 2:
    sys.exit("usage: make-pcap.py <redmine-7016-attachment.pcap>")

out = Path(__file__).parent / "input.pcap"
pkts = rdpcap(sys.argv[1])[:7]
assert len(pkts) == 7

# packet 5: ServerHello(HelloRetryRequest) followed by server CCS
raw = bytes(pkts[4][TCP].payload)
assert raw.endswith(CCS), raw[-6:].hex()
pkts[4][TCP].payload = Raw(raw[:-6])

# packet 7: client CCS followed by the retried ClientHello
raw = bytes(pkts[6][TCP].payload)
assert raw.startswith(CCS), raw[:6].hex()
pkts[6][TCP].payload = Raw(raw[6:])

# the server sent 6 bytes less, so the client ACKs move back
for i in (5, 6):
    pkts[i][TCP].ack -= len(CCS)

for i in (4, 5, 6):
    del pkts[i][IP].len
    del pkts[i][IP].chksum
    del pkts[i][TCP].chksum

wrpcap(str(out), pkts)
print("wrote", out)
