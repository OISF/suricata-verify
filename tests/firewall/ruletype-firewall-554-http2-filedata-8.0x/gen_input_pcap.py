#!/usr/bin/env python3
"""Generate input.pcap: an HTTP/2 session with one POST stream whose
request body completes before the response starts.

The backport excludes HTTP/2 from the no-match-at-eof definiteness check:
on 8.0.x the http2 tx state ignores direction, so an early response would
move it past the request data state while the request body is still
streaming. Excluded, the engine stays non-definitive and keeps matching
the request body as it arrives, like before the backport. 8.0.x cannot
express this as a firewall rule (no named http2 progress states), so a
plain rule is used.

Layout (pcap_cnt):
  1-3   TCP handshake
  4     C: connection preface + SETTINGS
  5     S: SETTINGS + WINDOW_UPDATE
  6     C: HEADERS[1] POST /upload
  7     C: DATA[1] body part 1 (plain text)
  8     C: DATA[1] body part 2 (END_STREAM, contains %PDF-1.4)
  9     S: HEADERS[1] 200 OK
  10    S: DATA[1] response body (END_STREAM)
"""

from scapy.all import Ether, IP, TCP, Raw, wrpcap
from h2.connection import H2Connection
from h2.config import H2Configuration

ETH_SRC = "00:11:22:33:44:55"
ETH_DST = "66:77:88:99:aa:bb"
SRC = "192.168.0.1"
DST = "192.168.0.2"
SPORT = 44444
DPORT = 80

BODY1 = b"hello world, this is a plain text "
BODY2 = b"request body %PDF-1.4\n"


def frame(pkt):
    return Ether(src=ETH_SRC, dst=ETH_DST) / pkt


def main():
    client = H2Connection(config=H2Configuration(client_side=True))
    server = H2Connection(config=H2Configuration(client_side=False))

    packets = []
    cseq = 1
    sseq = 1
    t = 0.0

    def c2s(data, dt=0.02):
        nonlocal cseq, t
        t += dt
        p = frame(IP(src=SRC, dst=DST) / TCP(sport=SPORT, dport=DPORT, flags="PA",
                                                   seq=cseq, ack=sseq))
        if data:
            p = p / Raw(load=data)
        packets.append((p, t))
        if data:
            cseq += len(data)

    def s2c(data, dt=0.02):
        nonlocal sseq, t
        t += dt
        p = frame(IP(src=DST, dst=SRC) / TCP(sport=DPORT, dport=SPORT, flags="PA",
                                                   seq=sseq, ack=cseq))
        if data:
            p = p / Raw(load=data)
        packets.append((p, t))
        if data:
            sseq += len(data)

    def feed(conn, data):
        conn.receive_data(data)
        return bytes(conn.data_to_send())

    # handshake
    packets.append((frame(IP(src=SRC, dst=DST) / TCP(sport=SPORT, dport=DPORT,
                                       flags="S", seq=0)), 0.0))
    packets.append((frame(IP(src=DST, dst=SRC) / TCP(sport=DPORT, dport=SPORT,
                                       flags="SA", seq=0, ack=1)), 0.01))
    packets.append((frame(IP(src=SRC, dst=DST) / TCP(sport=SPORT, dport=DPORT,
                                       flags="A", seq=cseq, ack=sseq)), 0.02))

    # preface + settings
    client.initiate_connection()
    preface = client.data_to_send()
    c2s(preface)
    s2c(feed(server, preface))

    # request headers
    client.send_headers(1, [
        (":method", "POST"), (":authority", "upload.example.com"),
        (":scheme", "http"), (":path", "/upload"),
        ("content-type", "text/plain"),
    ])
    hdrs = client.data_to_send()
    c2s(hdrs)
    feed(server, hdrs)

    # body part 1
    client.send_data(1, BODY1)
    d = client.data_to_send()
    c2s(d)
    feed(server, d)

    # body part 2 + END_STREAM (contains the %PDF magic)
    client.send_data(1, BODY2, end_stream=True)
    d = client.data_to_send()
    c2s(d)
    feed(server, d)

    # response: fully closed
    server.send_headers(1, [(":status", "200"), ("content-type", "text/plain")])
    r = server.data_to_send()
    s2c(r)
    feed(client, r)
    server.send_data(1, b"OK", end_stream=True)
    r = server.data_to_send()
    s2c(r)
    feed(client, r)

    for pkt, dt in packets:
        pkt.time = dt

    wrpcap("input.pcap", [pkt for pkt, _ in packets])
    print(f"wrote input.pcap with {len(packets)} packets")


if __name__ == "__main__":
    main()
