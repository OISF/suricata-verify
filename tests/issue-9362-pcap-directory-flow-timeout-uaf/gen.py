#!/usr/bin/env python3
#
# Writes pcaps/input.pcap: synthetic TCP flows that are left open so their
# payload is inspected by the end-of-capture flow timeout pass. Each flow
# carries the marker matched by the test rules.

from scapy.all import Ether, IP, TCP, wrpcap

FLOWS = 8
PAYLOAD = b"GET /SVTESTMARKER9362 HTTP/1.0\r\n\r\n"
START = 1700000000


def gen(filename):
    pkts = []
    for i in range(FLOWS):
        sport = 20000 + i
        base = START + i * 0.01
        syn = (
            Ether(src="00:01:02:03:04:05", dst="00:01:02:03:04:06")
            / IP(src="10.1.0.1", dst="10.1.0.2")
            / TCP(sport=sport, dport=80, flags="S", seq=1000, ack=0)
        )
        synack = (
            Ether(src="00:01:02:03:04:06", dst="00:01:02:03:04:05")
            / IP(src="10.1.0.2", dst="10.1.0.1")
            / TCP(sport=80, dport=sport, flags="SA", seq=5000, ack=1001)
        )
        data = (
            Ether(src="00:01:02:03:04:05", dst="00:01:02:03:04:06")
            / IP(src="10.1.0.1", dst="10.1.0.2")
            / TCP(
                sport=sport,
                dport=80,
                flags="PA",
                seq=1001,
                ack=5001,
            )
            / PAYLOAD
        )
        for n, pkt in enumerate((syn, synack, data)):
            pkt.time = base + n * 0.001
            pkts.append(pkt)
    wrpcap(filename, pkts)


gen("pcaps/input.pcap")
