#!/usr/bin/env python3
"""Generate input.pcap: responses that start before the request body is sent.

Each connection carries one POST. The rule has no flow direction, so it is
inspected once on the request and once on the response:

  http.header  X-Val: <n>   -> v
  file.data    two digits   -> compared with v

Order of the packets in a connection:
  1. request headers, X-Val 42
  2. response headers, X-Val 17
  3. request body
  4. response body

A packet with no new data follows each headers packet: acked data is inspected
on the next packet in its direction, so the headers are inspected before the
other side sends its own.

Connection  Port   Request body  Response body
1           40001  42            99             request body equals its own v
2           40002  17            99             request body equals the other v
3           40003  99            17             response body equals its own v
4           40004  99            42             response body equals the other v
"""
from scapy.all import IP, TCP, Raw, wrpcap

CLIENT, SERVER = "10.0.0.1", "10.0.0.2"

pkts = []


def connection(sport, req_body, resp_body):
    seq = {"c": 1000, "s": 2000}

    def send(side, flags, data=b""):
        other = "s" if side == "c" else "c"
        src, dst, sp, dp = (
            (CLIENT, SERVER, sport, 80) if side == "c" else (SERVER, CLIENT, 80, sport)
        )
        ack = 0 if flags == "S" else seq[other]
        p = IP(src=src, dst=dst) / TCP(
            sport=sp, dport=dp, flags=flags, seq=seq[side], ack=ack
        )
        if data:
            p = p / Raw(load=data)
        p.time = 1700000000 + len(pkts) * 0.01
        pkts.append(p)
        seq[side] += len(data) + (1 if "S" in flags or "F" in flags else 0)

    send("c", "S")
    send("s", "SA")
    send("c", "A")

    send("c", "PA", b"POST /early HTTP/1.1\r\nHost: example.com\r\n"
                    b"X-Val: 42\r\nContent-Length: 2\r\n\r\n")
    send("s", "A")
    send("c", "A")

    send("s", "PA", b"HTTP/1.1 200 OK\r\nX-Val: 17\r\nContent-Length: 2\r\n\r\n")
    send("c", "A")
    send("s", "A")

    send("c", "PA", req_body)
    send("s", "A")
    send("c", "A")

    send("s", "PA", resp_body)
    send("c", "A")
    send("s", "FA")
    send("c", "FA")
    send("s", "A")


connection(40001, b"42", b"99")
connection(40002, b"17", b"99")
connection(40003, b"99", b"17")
connection(40004, b"99", b"42")
wrpcap("input.pcap", pkts)
