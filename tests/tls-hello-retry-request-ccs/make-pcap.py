#!/usr/bin/env python3
#
# Regenerate input.pcap for the tls-hello-retry-request-ccs test.
#
# Needs the Redmine #7016 attachment:
#
#   2230016-1715022109-192.168.0.34-59785-20.150.125.193-443.pcap
#
# Usage: python3 make-pcap.py <attachment.pcap>
#
# Takes the first 7 packets (SYN .. retried ClientHello), keeping the
# middlebox-compatibility ChangeCipherSpec records, and changes the SNI in
# the retried ClientHello only. RFC 8446 4.1.2 requires the retry to repeat
# the first hello's SNI, so the changed value has to raise an anomaly. It
# also makes the test fail on builds that skip the retried hello after CCS.
#
# Requires scapy. Validate the result with:
#   tshark -r input.pcap -Y tls.handshake.type==1 \
#     -T fields -e frame.number -e tls.handshake.extensions_server_name

import sys
from pathlib import Path

from scapy.all import IP, TCP, Raw, rdpcap, wrpcap

OLD = b"steamcloudfrankfurt.blob.core.windows.net"
NEW = b"xxxxxcloudfrankfurt.blob.core.windows.net"
assert len(OLD) == len(NEW)

if len(sys.argv) != 2:
    sys.exit("usage: make-pcap.py <redmine-7016-attachment.pcap>")

out = Path(__file__).parent / "input.pcap"
pkts = rdpcap(sys.argv[1])[:7]
assert len(pkts) == 7

# packet 7: retried ClientHello, preceded by the client CCS
raw = bytes(pkts[6][TCP].payload)
assert raw.count(OLD) == 1, raw.count(OLD)
pkts[6][TCP].payload = Raw(raw.replace(OLD, NEW))

# packet 5: ServerHello(HelloRetryRequest) followed by the server CCS
assert bytes(pkts[4][TCP].payload).endswith(bytes.fromhex("140303000101"))
# packet 4: first ClientHello keeps the original SNI
assert OLD in bytes(pkts[3][TCP].payload)

for i in (4, 6):
    del pkts[i][IP].len
    del pkts[i][IP].chksum
    del pkts[i][TCP].chksum

wrpcap(str(out), pkts)
print("wrote", out)
