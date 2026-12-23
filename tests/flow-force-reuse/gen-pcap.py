#!/usr/bin/env python3
from scapy.all import IP, UDP, Ether, wrpcap

# 64 UDP flows of one packet each. A flow can only be reused once it has been
# idle for over a second, so start one every 100ms. The pcap is over before
# any flow reaches its (emergency) timeout.
packets = []
for i in range(64):
    packet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    packet /= IP(src=f"10.0.0.{i + 1}", dst="10.0.1.1")
    packet /= UDP(sport=10000 + i, dport=9999) / b"suricata"
    packet.time = i * 0.1
    packets.append(packet)

wrpcap("test.pcap", packets)
