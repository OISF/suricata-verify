#!/usr/bin/env python3
#
# Regenerate input.pcap for the tls-hello-retry-request-no-first-sni test.
#
# Needs the Redmine #7016 attachment:
#
#   2230016-1715022109-192.168.0.34-59785-20.150.125.193-443.pcap
#
# Usage: python3 make-pcap.py <attachment.pcap>
#
# Takes the first 7 packets (SYN .. retried ClientHello), keeps the
# middlebox ChangeCipherSpec records, and rewrites the first ClientHello's
# server_name extension type to the GREASE value 0xfafa. The first hello
# then has no SNI; the retried hello does. RFC 8446 4.1.2 requires the retry
# to repeat the first hello, so adding an SNI is a change and has to raise
# an anomaly.
#
# Requires scapy. Validate the result with:
#   tshark -r input.pcap -Y tls.handshake \
#     -T fields -e frame.number -e tls.handshake.extensions_server_name

import sys
from pathlib import Path

from scapy.all import IP, TCP, Raw, rdpcap, wrpcap

NAME = b"steamcloudfrankfurt.blob.core.windows.net"
# ext type 0000, ext len 002e, list len 002c, name type 00, name len 0029
EXT = bytes.fromhex("0000002e002c000029") + NAME
GREASE = bytes.fromhex("fafa")

if len(sys.argv) != 2:
    sys.exit("usage: make-pcap.py <redmine-7016-attachment.pcap>")

out = Path(__file__).parent / "input.pcap"
pkts = rdpcap(sys.argv[1])[:7]
assert len(pkts) == 7

# packet 4: first ClientHello, drop its SNI by changing the extension type
raw = bytes(pkts[3][TCP].payload)
assert raw.count(EXT) == 1, raw.count(EXT)
pkts[3][TCP].payload = Raw(raw.replace(EXT, GREASE + EXT[2:]))

# packet 7: retried ClientHello keeps its SNI; the server CCS is in packet 5
assert EXT in bytes(pkts[6][TCP].payload)
assert bytes(pkts[4][TCP].payload).endswith(bytes.fromhex("140303000101"))

for i in (3,):
    del pkts[i][IP].len
    del pkts[i][IP].chksum
    del pkts[i][TCP].chksum

wrpcap(str(out), pkts)
print("wrote", out)
