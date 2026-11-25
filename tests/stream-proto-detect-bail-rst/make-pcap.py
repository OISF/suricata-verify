#!/usr/bin/env python3
"""Craft input.pcap: a flow reset while protocol detection is still running.

The client sends an HTTP request on port 443, so no exact matcher applies and
a probing parser has to identify it. The server answers with an ACK that does
not cover the request and then resets the connection.

The reset is what matters: it leaves the stream's next sequence number
unanchored while the request is held in the out of order tree. Detection still
has to conclude http, and must not read the flow as having carried its limit
worth of undecided data.
"""

from scapy.all import Ether, IP, TCP, Raw, wrpcap

CLIENT, SERVER = "192.0.2.10", "198.51.100.20"
CSN, SSN = 2417623903, 2841309141
BASE = 1700000000.0

c2s = Ether(src="02:00:00:00:01:01", dst="02:00:00:00:02:02") / IP(src=CLIENT, dst=SERVER)
s2c = Ether(src="02:00:00:00:02:02", dst="02:00:00:00:01:01") / IP(src=SERVER, dst=CLIENT)

REQ = (b"GET /x2.txt HTTP/1.1\r\nHost: cc.example.net\r\n"
       b"User-Agent: Mozilla/4.0\r\nAccept: */*\r\nConnection: close\r\n\r\n")


def build():
    pkts = [
        c2s / TCP(sport=1037, dport=443, seq=CSN, ack=0, flags="S", window=65535),
        s2c / TCP(sport=443, dport=1037, seq=SSN, ack=CSN + 1, flags="SA", window=17520),
        c2s / TCP(sport=1037, dport=443, seq=CSN + 1, ack=SSN + 1, flags="A", window=65535),
        c2s / TCP(sport=1037, dport=443, seq=CSN + 1, ack=SSN + 1, flags="PA",
                  window=65535) / Raw(load=REQ),
        # acknowledged short: the request is still held when the reset arrives
        s2c / TCP(sport=443, dport=1037, seq=SSN + 1, ack=CSN + 1, flags="A", window=17520),
        s2c / TCP(sport=443, dport=1037, seq=SSN + 1, ack=0, flags="R", window=0),
        s2c / TCP(sport=443, dport=1037, seq=SSN + 1, ack=SSN + 1, flags="R", window=0),
    ]
    for i, p in enumerate(pkts):
        p.time = BASE + i * 0.02
    return pkts


if __name__ == "__main__":
    wrpcap("input.pcap", build())
