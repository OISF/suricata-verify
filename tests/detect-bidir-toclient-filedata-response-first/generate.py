#!/usr/bin/env python3
"""Generate input.pcap: a '=>' pair whose toclient half inspects file.data,
in the response-first ordering.

The response completes and is inspected (pcap_cnt 5) before the request
headers complete (pcap_cnt 6), so the toserver pass of the last request
packet runs the pair's toclient half itself.

Two properties make the case observable:

- the request is a PUT with a 40000 byte body, i.e. a file for file.data and
  above the default request-body-minimal-inspect-size (32768), so the getter
  advances content_inspected when it fetches even with http body-inline
- the response carries a small body, so the toclient half has a response file
  to look at

Layout (pcap_cnt):
  1-3  handshake
  4    client: PUT line + Host + Connection: REQMARK (header block not ended)
  5    server: 200 OK, Content-Length 8, body RESPBODY (response complete)
  6    client: last header, blank line, 40000 byte body (REQBODY + padding)
  7-9  teardown
"""
from scapy.all import Ether, IP, TCP, Raw, wrpcap

BODY = b"REQBODY-" + b"A" * (40000 - 8)
REQ1 = (b"PUT /upload HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Connection: REQMARK\r\n")
REQ2 = (b"X-Tail: 1\r\n"
        b"Content-Length: " + str(len(BODY)).encode() + b"\r\n"
        b"\r\n" + BODY)
RESP = (b"HTTP/1.1 200 OK\r\n"
        b"Server: test\r\n"
        b"Content-Length: 8\r\n"
        b"\r\n"
        b"RESPBODY")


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
    pkts = [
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
    for i, p in enumerate(pkts):
        p.time = 1700000000 + i * 0.01
    wrpcap("input.pcap", pkts)
    print(f"wrote input.pcap, {len(pkts)} packets, request body {len(BODY)} bytes")


if __name__ == "__main__":
    main()
