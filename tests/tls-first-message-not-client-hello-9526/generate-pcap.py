#!/usr/bin/env python3
"""Generate input.pcap for the tls-first-message-not-client-hello-9526 tests.

Each flow is a TCP connection from 10.10.1.10 to 10.10.3.10:443 whose client
sends the given segments, one TCP segment each. Source ports identify the flow:
6xxxx are valid ClientHellos, 61xxx are first messages that are not a
ClientHello.

Requires scapy. Run: python3 generate_pcap.py [output.pcap]
"""
import random
import struct
import sys

from scapy.all import IP, TCP, Raw, Ether, wrpcap

CLI, SRV, DPORT = "10.10.1.10", "10.10.3.10", 443


def make_flows():
    rnd = random.Random(9526)

    def ch_body(sni=b"allowed.test", pad=0):
        b = b"\x03\x03" + bytes(rnd.getrandbits(8) for _ in range(32)) + b"\x00"
        b += b"\x00\x04\x13\x01\xc0\x2f" + b"\x01\x00"
        ext = b"\x00\x00" + struct.pack(">H", len(sni) + 5) + struct.pack(">H", len(sni) + 3)
        ext += b"\x00" + struct.pack(">H", len(sni)) + sni
        ext += b"\x00\x2b\x00\x03\x02\x03\x04"  # supported_versions: TLS 1.3
        if pad:
            ext += b"\x00\x15" + struct.pack(">H", pad) + b"\x00" * pad
        b += struct.pack(">H", len(ext)) + ext
        return b"\x01" + struct.pack(">I", len(b))[1:] + b

    def rec(t, body, v=b"\x03\x01"):
        return bytes([t]) + v + struct.pack(">H", len(body)) + body

    def mss(b, n=1400):
        return [b[i:i + n] for i in range(0, len(b), n)]

    ch = rec(0x16, ch_body())
    body = ch_body()
    type0 = rec(0x16, b"\x00" + struct.pack(">I", 4092)[1:] + b"\x41" * 4092)
    sslv2 = b"\x01\x03\x01" + struct.pack(">HHH", 9, 0, 16)
    sslv2 += b"\x00\x00\x2f\x00\x00\x35\x00\x00\x0a" + bytes(16)

    # (port, description, segments)
    valid = [
        (60001, "ClientHello in one record", [ch]),
        (60002, "ClientHello split after byte 1", [ch[:1], ch[1:]]),
        (60003, "ClientHello split after the record header", [ch[:5], ch[5:]]),
        (60004, "ClientHello split after the handshake type byte", [ch[:6], ch[6:]]),
        (60005, "ClientHello, handshake header split across records (4 + rest)",
         [rec(0x16, body[:4]) + rec(0x16, body[4:])]),
        (60006, "ClientHello, record version 03 00", [rec(0x16, ch_body(), b"\x03\x00")]),
        (60007, "ClientHello, record version 03 03", [rec(0x16, ch_body(), b"\x03\x03")]),
        (60008, "SSLv2-compatible ClientHello",
         [struct.pack(">H", 0x8000 | len(sslv2)) + sslv2]),
        (60009, "Large ClientHello, 3 records over 6 segments",
         mss(b"".join(rec(0x16, x) for x in mss(ch_body(pad=7000), 3000)))),
        (60010, "ClientHello, handshake header split across records (1 + rest)",
         [rec(0x16, body[:1]) + rec(0x16, body[1:])]),
        (60011, "ClientHello, handshake header split across records (3 + rest)",
         [rec(0x16, body[:3]) + rec(0x16, body[3:])]),
    ]
    # (port, description, segments, index of the segment that carries the deciding byte,
    #  whether the connection is closed by the client)
    bad = [
        (61001, "handshake type 0, complete record", mss(type0), 0, True),
        (61002, "handshake type 0, record header in its own segment",
         [type0[:5]] + mss(type0[5:]), 1, True),
        (61003, "handshake type 0, record never completes",
         [b"\x16\x03\x01\x40\x00" + b"\x00" * 1395] + mss(b"\x00" * 2600), 0, False),
        (61004, "HelloRequest before the ClientHello",
         [rec(0x16, b"\x00\x00\x00\x00") + ch], 0, True),
        (61005, "ServerHello as the first message",
         [rec(0x16, b"\x02" + struct.pack(">I", 40)[1:] + b"\x00" * 40), ch], 0, True),
        (61006, "zero-length first record", [b"\x16\x03\x01\x00\x00" + ch], 0, True),
        (61007, "first record longer than 2^14",
         [b"\x16\x03\x01\x40\x01" + b"\x01" + b"\x00" * 300], 0, True),
        (61009, "handshake type 0, split after byte 1",
         [type0[:1], type0[1:1400]] + mss(type0[1400:]), 1, True),
        (61010, "ClientKeyExchange as the first message",
         [rec(0x16, b"\x10\x00\x00\x21\x20" + b"\x33" * 32, b"\x03\x03"), ch], 0, True),
    ]
    return valid, bad


def build():
    """Returns (packets, valid, bad, deciding) where deciding maps a bad flow's
    port to the 1-based pcap packet number that carries its deciding byte."""
    valid, bad = make_flows()
    pk = []
    deciding = {}

    def add(p):
        pk.append(Ether() / p)
        return len(pk)

    def flow(sport, segs, close=True):
        cs, ss = 1000, 5000
        cnts = []
        add(IP(src=CLI, dst=SRV) / TCP(sport=sport, dport=DPORT, flags="S", seq=cs))
        cs += 1
        add(IP(src=SRV, dst=CLI) / TCP(sport=DPORT, dport=sport, flags="SA", seq=ss, ack=cs))
        ss += 1
        add(IP(src=CLI, dst=SRV) / TCP(sport=sport, dport=DPORT, flags="A", seq=cs, ack=ss))
        for s in segs:
            cnts.append(add(IP(src=CLI, dst=SRV) /
                            TCP(sport=sport, dport=DPORT, flags="PA", seq=cs, ack=ss) / Raw(s)))
            cs += len(s)
            add(IP(src=SRV, dst=CLI) / TCP(sport=DPORT, dport=sport, flags="A", seq=ss, ack=cs))
        if close:
            add(IP(src=CLI, dst=SRV) / TCP(sport=sport, dport=DPORT, flags="FA", seq=cs, ack=ss))
            cs += 1
            add(IP(src=SRV, dst=CLI) / TCP(sport=DPORT, dport=sport, flags="FA", seq=ss, ack=cs))
            ss += 1
            add(IP(src=CLI, dst=SRV) / TCP(sport=sport, dport=DPORT, flags="A", seq=cs, ack=ss))
        return cnts

    for port, _, segs in valid:
        flow(port, segs)
    for port, _, segs, idx, close in bad:
        deciding[port] = flow(port, segs, close)[idx]
    for i, p in enumerate(pk):
        p.time = 1700000000 + 0.001 * i
    return pk, valid, bad, deciding


if __name__ == "__main__":
    packets, _, _, _ = build()
    wrpcap(sys.argv[1] if len(sys.argv) > 1 else "input.pcap", packets)
