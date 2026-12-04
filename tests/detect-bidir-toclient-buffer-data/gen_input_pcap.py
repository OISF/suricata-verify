#!/usr/bin/env python3
"""Generate input.pcap: a POST whose response is complete and inspected
before the request headers are complete, so the toclient side of the
transaction finishes first and the toserver pass has to run the toclient
engines itself (Redmine #9087).

Both halves of the rules below are the same sticky buffer, i.e. the same
inspection buffer list id (`http.connection`), so a toclient engine that is
run in the toserver pass can be handed the request `Connection` header
value the toserver half cached.

The request headers are split so that they only complete on packet 6: the
request half of the rule cannot match before the response side is complete
and inspected, which is what leaves the toclient half for the toserver pass
at packet 6 to run.

Layout (pcap_cnt):
  1-3  TCP handshake
  4    client: request line and the first headers, including
       `Connection: REQMARK-RESPMARK`, but not the blank line that ends the
       header block
  5    server: HTTP/1.1 200 OK, headers complete, `Connection: close`.
       RESPMARK is not in the response. The toclient side of the tx
       completes and is inspected here
  6    client: the last request header, the blank line and the 6 byte body;
       the request headers complete here, the toserver half matches
       REQMARK on the request `Connection` value and the toserver pass then
       runs the toclient half
  7-9  teardown
"""

from scapy.all import Ether, IP, TCP, Raw, wrpcap

REQ1 = (
    b"POST /upload HTTP/1.1\r\n"
    b"Host: example.com\r\n"
    b"Connection: REQMARK-RESPMARK\r\n"
)
REQ2 = (
    b"X-Tail: 1\r\n"
    b"Content-Length: 6\r\n"
    b"\r\n"
    b"secret"
)
RESP = (
    b"HTTP/1.1 200 OK\r\n"
    b"Server: test\r\n"
    b"Connection: close\r\n"
    b"Content-Length: 0\r\n"
    b"\r\n"
)


def c(flags, seq, ack, load=None):
    pkt = Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb") / \
        IP(src="192.168.0.1", dst="192.168.0.2") / \
        TCP(sport=44444, dport=80, flags=flags, seq=seq, ack=ack)
    return pkt / Raw(load=load) if load else pkt


def s(flags, seq, ack, load=None):
    pkt = Ether(src="66:77:88:99:aa:bb", dst="00:11:22:33:44:55") / \
        IP(src="192.168.0.2", dst="192.168.0.1") / \
        TCP(sport=80, dport=44444, flags=flags, seq=seq, ack=ack)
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
        pkt.time = i * 0.01

    wrpcap("input.pcap", packets)
    print(f"wrote input.pcap with {len(packets)} packets")


if __name__ == "__main__":
    main()
