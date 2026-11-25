#!/usr/bin/env python3
"""Craft input.pcap: two flows in a configuration where reassembly is uncapped.

``stream.reassembly.depth: 0`` means no reassembly limit, so the bound on
undecided data falls back to its floor and must not collapse to nothing.

Flow 1 (port 80): an HTTP request split into two segments, so the first
segment alone does not identify the protocol. It must still be classified.

Flow 2 (port 8080): a 60 KB upload of data no probing parser identifies,
below the floor. It must be carried while detection runs.
"""

from scapy.all import Ether, IP, TCP, Raw, wrpcap

CLIENT, SERVER = "192.0.2.10", "198.51.100.20"
CSN, SSN = 1000, 5000
SEGS, SEGLEN = 41, 1460
BASE = 1700000000.0

c2s = Ether(src="02:00:00:00:01:01", dst="02:00:00:00:02:02") / IP(src=CLIENT, dst=SERVER)
s2c = Ether(src="02:00:00:00:02:02", dst="02:00:00:00:01:01") / IP(src=SERVER, dst=CLIENT)

REQ_A = b"GET /sp"
REQ_B = b"lit HTTP/1.1\r\nHost: a.example.com\r\n\r\n"
RESP = (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi")


def build():
    pkts = []
    # flow 1, port 80: split request, then a response
    pkts += [
        c2s / TCP(sport=4001, dport=80, seq=CSN, ack=SSN, flags="S",
                  window=65535, options=[("WScale", 7)]),
        s2c / TCP(sport=80, dport=4001, seq=SSN, ack=CSN + 1, flags="SA",
                  window=65535, options=[("WScale", 7)]),
        c2s / TCP(sport=4001, dport=80, seq=CSN + 1, ack=SSN + 1, flags="A"),
    ]
    seq = CSN + 1
    for chunk in (REQ_A, REQ_B):
        pkts.append(c2s / TCP(sport=4001, dport=80, seq=seq, ack=SSN + 1, flags="PA",
                              window=65535) / Raw(load=chunk))
        seq += len(chunk)
        pkts.append(s2c / TCP(sport=80, dport=4001, seq=SSN + 1, ack=seq, flags="A",
                              window=65535))
    soff = SSN + 1
    pkts.append(s2c / TCP(sport=80, dport=4001, seq=soff, ack=seq, flags="PA",
                          window=65535) / Raw(load=RESP))
    soff += len(RESP)
    pkts += [
        c2s / TCP(sport=4001, dport=80, seq=seq, ack=soff, flags="A", window=65535),
        c2s / TCP(sport=4001, dport=80, seq=seq, ack=soff, flags="FA", window=65535),
        s2c / TCP(sport=80, dport=4001, seq=soff, ack=seq + 1, flags="FA", window=65535),
    ]
    # flow 2, port 8080: a small upload that no parser identifies
    pkts += [
        c2s / TCP(sport=4002, dport=8080, seq=CSN, ack=SSN, flags="S",
                  window=65535, options=[("WScale", 7)]),
        s2c / TCP(sport=8080, dport=4002, seq=SSN, ack=CSN + 1, flags="SA",
                  window=65535, options=[("WScale", 7)]),
        c2s / TCP(sport=4002, dport=8080, seq=CSN + 1, ack=SSN + 1, flags="A"),
    ]
    seq = CSN + 1
    for i in range(SEGS):
        chunk = bytes([(0x41 + i + j) % 0x5e + 0x20 for j in range(SEGLEN)])
        pkts.append(c2s / TCP(sport=4002, dport=8080, seq=seq, ack=SSN + 1, flags="PA",
                              window=65535) / Raw(load=chunk))
        seq += SEGLEN
        pkts.append(s2c / TCP(sport=8080, dport=4002, seq=SSN + 1, ack=seq, flags="A",
                              window=65535))
    pkts += [
        c2s / TCP(sport=4002, dport=8080, seq=seq, ack=SSN + 1, flags="FA", window=65535),
        s2c / TCP(sport=8080, dport=4002, seq=SSN + 1, ack=seq + 1, flags="FA", window=65535),
    ]
    for i, p in enumerate(pkts):
        p.time = BASE + i * 0.001
    return pkts


if __name__ == "__main__":
    wrpcap("input.pcap", build())
