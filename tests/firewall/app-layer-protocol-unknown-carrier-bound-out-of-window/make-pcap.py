#!/usr/bin/env python3
"""Craft input.pcap: an out-of-window spray, then one in-window data byte.

The client sends segments far beyond the advertised receive window, so the
stream engine rejects all of them, and then a single in-window byte so protocol
detection runs and stays undecided. The rejected spray must not count towards
the bound; only the byte the server could accept does.
"""

from scapy.all import Ether, IP, TCP, Raw, wrpcap

CLIENT, SERVER = "192.0.2.10", "198.51.100.20"
PORT = 443
CSN, SSN = 1000, 5000
BASE = 1700000000.0
SPRAY, SEGLEN, FAR = 200, 1460, 1000000

c2s = Ether(src="02:00:00:00:01:01", dst="02:00:00:00:02:02") / IP(src=CLIENT, dst=SERVER)
s2c = Ether(src="02:00:00:00:02:02", dst="02:00:00:00:01:01") / IP(src=SERVER, dst=CLIENT)


def build():
    pkts = [
        c2s / TCP(sport=4001, dport=PORT, seq=CSN, ack=SSN, flags="S", window=65535),
        s2c / TCP(sport=PORT, dport=4001, seq=SSN, ack=CSN + 1, flags="SA", window=65535),
        c2s / TCP(sport=4001, dport=PORT, seq=CSN + 1, ack=SSN + 1, flags="A", window=65535),
    ]
    # far beyond next_win: the stream engine rejects every one of these
    seq = CSN + 1 + FAR
    for i in range(SPRAY):
        chunk = bytes([(0x41 + i + j) % 0x5e + 0x20 for j in range(SEGLEN)])
        pkts.append(c2s / TCP(sport=4001, dport=PORT, seq=seq, ack=SSN + 1, flags="PA",
                              window=65535) / Raw(load=chunk))
        seq += SEGLEN
    # one in-window byte: detection runs, stays undecided
    pkts.append(c2s / TCP(sport=4001, dport=PORT, seq=CSN + 1, ack=SSN + 1, flags="PA",
                          window=65535) / Raw(load=b"G"))
    pkts.append(s2c / TCP(sport=PORT, dport=4001, seq=SSN + 1, ack=CSN + 2, flags="A",
                          window=65535))
    pkts.append(c2s / TCP(sport=4001, dport=PORT, seq=CSN + 2, ack=SSN + 1, flags="FA",
                          window=65535))
    pkts.append(s2c / TCP(sport=PORT, dport=4001, seq=SSN + 1, ack=CSN + 3, flags="FA",
                          window=65535))
    for i, p in enumerate(pkts):
        p.time = BASE + i * 0.001
    return pkts


if __name__ == "__main__":
    wrpcap("input.pcap", build())
