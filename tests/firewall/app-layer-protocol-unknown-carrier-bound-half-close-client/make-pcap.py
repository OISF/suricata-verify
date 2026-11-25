#!/usr/bin/env python3
"""Craft input.pcap: client half-close (ACKed), then server data that never resolves.

The client sends a bare FIN after the handshake and the server ACKs it, so the
toserver direction carries no payload. The server then pushes 80 x 1460 bytes
the client only acknowledges, so protocol detection can not conclude and the
carrier keeps matching. The bound has to fire on the one-sided path: toclient
carried > limit while the toserver direction carried zero.
"""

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
        # client half-closes without sending anything
        c2s / TCP(sport=4001, dport=PORT, seq=CSN + 1, ack=SSN + 1, flags="FA",
                  window=65535),
        # server ACKs the FIN, which moves next_seq past it
        s2c / TCP(sport=PORT, dport=4001, seq=SSN + 1, ack=CSN + 2, flags="A",
                  window=65535),
    ]
    seq = SSN + 1
    for i in range(SEGS):
        chunk = bytes([(0x41 + i + j) % 0x5e + 0x20 for j in range(SEGLEN)])
        pkts.append(s2c / TCP(sport=PORT, dport=4001, seq=seq, ack=CSN + 2, flags="PA",
                              window=65535) / Raw(load=chunk))
        seq += SEGLEN
        pkts.append(c2s / TCP(sport=4001, dport=PORT, seq=CSN + 2, ack=seq, flags="A",
                              window=65535))
    pkts.append(s2c / TCP(sport=PORT, dport=4001, seq=seq, ack=CSN + 2, flags="FA",
                          window=65535))
    pkts.append(c2s / TCP(sport=4001, dport=PORT, seq=CSN + 2, ack=seq + 1, flags="A",
                          window=65535))
    for i, p in enumerate(pkts):
        p.time = BASE + i * 0.001
    return pkts


if __name__ == "__main__":
    wrpcap("input.pcap", build())
