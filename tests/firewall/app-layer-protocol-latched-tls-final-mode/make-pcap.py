#!/usr/bin/env python3
"""Craft input.pcap: a server-only TLS flow that latches and never completes.

The server sends a record header that protocol detection latches on, then bulk
data. The handshake is never finished, so no tls hook is reached and no flow
rule can decide the connection. The client only acknowledges, so the to server
direction is done while the to client direction keeps its latched value.
"""

import struct

from scapy.all import Ether, IP, TCP, Raw, wrpcap

CLIENT, SERVER = "192.0.2.10", "198.51.100.20"
PORT = 443
CSN, SSN = 1000, 5000
BASE = 1700000000.0
SEGS, SEGLEN = 120, 1460

c2s = Ether(src="02:00:00:00:01:01", dst="02:00:00:00:02:02") / IP(src=CLIENT, dst=SERVER)
s2c = Ether(src="02:00:00:00:02:02", dst="02:00:00:00:01:01") / IP(src=SERVER, dst=CLIENT)


def build():
    pkts = [
        c2s / TCP(sport=4001, dport=PORT, seq=CSN, ack=SSN, flags="S",
                  window=65535, options=[("WScale", 7)]),
        s2c / TCP(sport=PORT, dport=4001, seq=SSN, ack=CSN + 1, flags="SA",
                  window=65535, options=[("WScale", 7)]),
        c2s / TCP(sport=4001, dport=PORT, seq=CSN + 1, ack=SSN + 1, flags="A"),
    ]
    # record header: handshake, version 3.1, a length that is never delivered
    greeting = b"\x16\x03\x01" + struct.pack("!H", 0) + b"\x01" + b"\x00" * (SEGLEN - 5)
    pkts.append(
        s2c / TCP(sport=PORT, dport=4001, seq=SSN + 1, ack=CSN + 1, flags="PA") / Raw(load=greeting)
    )
    sseq = SSN + 1 + SEGLEN
    for i in range(SEGS):
        data = b"\x17\x03\x03" + struct.pack("!H", SEGLEN - 5) + bytes([0x20 + (i % 60)]) * (SEGLEN - 5)
        pkts.append(
            s2c / TCP(sport=PORT, dport=4001, seq=sseq, ack=CSN + 1, flags="PA") / Raw(load=data)
        )
        sseq += SEGLEN
        # acknowledge, so reassembly hands the data over
        if i % 4 == 3:
            pkts.append(c2s / TCP(sport=4001, dport=PORT, seq=CSN + 1, ack=sseq, flags="A"))
    for i, p in enumerate(pkts):
        p.time = BASE + i * 0.001
    return pkts


if __name__ == "__main__":
    wrpcap("input.pcap", build())
