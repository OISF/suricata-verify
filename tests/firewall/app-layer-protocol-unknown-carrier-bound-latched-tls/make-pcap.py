#!/usr/bin/env python3
"""Craft input.pcap: TLS framed data whose handshake never completes.

Unlike the stalled record case, the record header here is valid so detection
does latch to tls. The handshake message claims a 16 MiB length that is never
delivered, so the tls:<client_hello hook is never reached and the flow rule
can not decide the connection.
"""

import struct

from scapy.all import Ether, IP, TCP, Raw, wrpcap

CLIENT, SERVER = "192.0.2.10", "198.51.100.20"
PORT = 443
CSN, SSN = 1000, 5000
BASE = 1700000000.0
SEGS, SEGLEN = 80, 1460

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
    # handshake record, length 16 MiB: client_hello is never complete
    hs = b"\x01" + b"\x00" + struct.pack(">I", 0x00FFFFFF)[1:] + b"\x03\x03" + bytes(32) + b"\x00"
    head = b"\x16\x03\x01" + struct.pack(">H", min(len(hs), 0xFFFF)) + hs
    seq = CSN + 1
    for i in range(SEGS):
        chunk = head + bytes([(0x41 + j) % 0x5e + 0x20 for j in range(SEGLEN - len(head))]) \
            if i == 0 else bytes([(0x41 + i + j) % 0x5e + 0x20 for j in range(SEGLEN)])
        pkts.append(c2s / TCP(sport=4001, dport=PORT, seq=seq, ack=SSN + 1, flags="PA",
                              window=65535) / Raw(load=chunk))
        seq += len(chunk)
        pkts.append(s2c / TCP(sport=PORT, dport=4001, seq=SSN + 1, ack=seq, flags="A",
                              window=65535))
    pkts.append(c2s / TCP(sport=4001, dport=PORT, seq=seq, ack=SSN + 1, flags="FA",
                          window=65535))
    pkts.append(s2c / TCP(sport=PORT, dport=4001, seq=SSN + 1, ack=seq + 1, flags="FA",
                          window=65535))
    for i, p in enumerate(pkts):
        p.time = BASE + i * 0.001
    return pkts


if __name__ == "__main__":
    wrpcap("input.pcap", build())
