#!/usr/bin/env python3
"""Generate input.pcap: responses that finish before the request body is sent.

Two pairs of interleaved connections. The URI carries the value, v=300 or v=100:

  ports 40001 (300) and 40002 (100)
  ports 40003 (100) and 40004 (300)

Order of the packets in a pair:
  1. request headers, first connection, then second
  2. response headers and body, first connection, then second
  3. request body, first connection, then second

A packet with no new data follows each message: acked data is inspected on the
next packet in its direction.
"""
from scapy.all import IP, TCP, Raw, wrpcap

CLIENT, SERVER = "10.0.0.1", "10.0.0.2"

pkts = []


class Connection:
    def __init__(self, sport, value):
        self.sport = sport
        self.value = value
        self.seq = {"c": 1000, "s": 2000}
        self.send("c", "S")
        self.send("s", "SA")
        self.send("c", "A")

    def send(self, side, flags, data=b""):
        other = "s" if side == "c" else "c"
        src, dst, sp, dp = (
            (CLIENT, SERVER, self.sport, 80)
            if side == "c"
            else (SERVER, CLIENT, 80, self.sport)
        )
        ack = 0 if flags == "S" else self.seq[other]
        p = IP(src=src, dst=dst) / TCP(
            sport=sp, dport=dp, flags=flags, seq=self.seq[side], ack=ack
        )
        if data:
            p = p / Raw(load=data)
        p.time = 1700000000 + len(pkts) * 0.01
        pkts.append(p)
        self.seq[side] += len(data) + (1 if "S" in flags or "F" in flags else 0)

    def message(self, side, data):
        self.send(side, "PA", data)
        self.send("s" if side == "c" else "c", "A")
        self.send(side, "A")

    def request_headers(self):
        self.message("c", b"POST /v=%d HTTP/1.1\r\nHost: example.com\r\n"
                          b"Content-Length: 4\r\n\r\n" % self.value)

    def response(self):
        self.message("s", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")

    def request_body(self):
        self.message("c", b"body")

    def close(self):
        self.send("s", "FA")
        self.send("c", "FA")
        self.send("s", "A")


for pair in (((40001, 300), (40002, 100)), ((40003, 100), (40004, 300))):
    conns = [Connection(*c) for c in pair]
    for step in ("request_headers", "response", "request_body", "close"):
        for c in conns:
            getattr(c, step)()

wrpcap("input.pcap", pkts)
