#!/usr/bin/env python3
"""Generate input.pcap: an HTTP/1 request whose response completes while the
request body is still arriving, for a `=>` rule whose file.data halves inspect
both directions.

Layout (pcap_cnt):
  1-3  TCP handshake
  4    client: PUT /upload, headers complete, first 16 body bytes
       ("REQBODY-" plus padding)
  5    server: HTTP/1.1 200 OK with an 8 byte body RESPBODY. The toclient
       side of the transaction is inspected here
  6    client: the rest of the request body, which contains REQBODY
  7-9  teardown

At packet 5 the response body is a live file and the request body is live as
well (its headers are complete and 16 bytes have arrived). The `=>` rule's
toclient half inspects the response and matches; its toserver half must
inspect the request file, which does not contain RESPBODY.
"""

from scapy.all import Ether, IP, TCP, Raw, wrpcap

BODY = b"REQBODY-" + b"A" * (4000 - 8)
REQ1 = (
    b"PUT /upload HTTP/1.1\r\n"
    b"Host: example.com\r\n"
    b"Connection: REQMARK\r\n"
    b"X-Tail: 1\r\n"
    b"Content-Length: " + str(len(BODY)).encode() + b"\r\n"
    b"\r\n" + BODY[:16]
)
REQ2 = BODY[16:]
RESP = (
    b"HTTP/1.1 200 OK\r\n"
    b"Server: test\r\n"
    b"Content-Length: 8\r\n"
    b"\r\n"
    b"RESPBODY"
)


def c(flags, seq, ack, load=None):
    pkt = Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb") / \
        IP(src="192.168.0.1", dst="192.168.0.2") / \
        TCP(sport=44444, dport=80, flags=flags, seq=seq, ack=ack, window=65535)
    return pkt / Raw(load=load) if load else pkt


def s(flags, seq, ack, load=None):
    pkt = Ether(src="66:77:88:99:aa:bb", dst="00:11:22:33:44:55") / \
        IP(src="192.168.0.2", dst="192.168.0.1") / \
        TCP(sport=80, dport=44444, flags=flags, seq=seq, ack=ack, window=65535)
    return pkt / Raw(load=load) if load else pkt


def main():
    req2 = 1 + len(REQ1)
    end = req2 + len(REQ2)
    sfin = 1 + len(RESP)
    packets = [
        c("S", 0, 0),
        s("SA", 0, 1),
        c("A", 1, 1),
        c("PA", 1, 1, REQ1),
        s("PA", 1, 1 + len(REQ1), RESP),
        c("PA", req2, sfin, REQ2),
        c("FA", end, sfin),
        s("FA", sfin, end + 1),
        c("A", end + 1, sfin + 1),
    ]
    for i, pkt in enumerate(packets):
        pkt.time = 1700000000 + i * 0.01

    wrpcap("input.pcap", packets)
    print(f"wrote input.pcap with {len(packets)} packets, request body {len(BODY)} bytes")


if __name__ == "__main__":
    main()
