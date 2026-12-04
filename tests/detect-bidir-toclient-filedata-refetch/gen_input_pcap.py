#!/usr/bin/env python3
"""Generate input.pcap: a PUT with a 40000 byte body whose response is
complete and inspected before the request headers are complete, so the
toserver pass of the last request packet has to run the toclient half of a
transactional ('=>') rule itself (Redmine #9087).

The toclient half inspects `file.data`, like the ordinary `file.data` rule
under test, and `file.data` is a streaming buffer: its getter advances the
file's inspect progress when it fetches the contents. Marking the cached
contents of the list id stale for the other direction therefore makes the
refetch of an ordinary rule come back empty.

The request body is at least the default `request-body-minimal-inspect-size`
(32768), so with http body-inline (IPS) the getter advances the progress of
the request file when it fetches, which is what makes the refetch empty.

Layout (pcap_cnt):
  1-3  TCP handshake
  4    client: request line and the first headers, including
       `Connection: REQMARK`, but not the blank line that ends the header
       block
  5    server: HTTP/1.1 200 OK, headers complete, 8 byte body RESPBODY. The
       toclient side of the tx completes and is inspected here
  6    client: the last request header, the blank line and the 40000 byte
       body. The request headers complete, the toserver half matches
       REQMARK on the request `Connection` value and the toserver pass then
       runs the toclient half
  7-9  teardown
"""

from scapy.all import Ether, IP, TCP, Raw, wrpcap

BODY = b"REQBODY-" + b"A" * (40000 - 8)
REQ1 = (
    b"PUT /upload HTTP/1.1\r\n"
    b"Host: example.com\r\n"
    b"Connection: REQMARK\r\n"
)
REQ2 = (
    b"X-Tail: 1\r\n"
    b"Content-Length: " + str(len(BODY)).encode() + b"\r\n"
    b"\r\n" + BODY
)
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
