#!/usr/bin/env python3
"""One h2c (HTTP/2 over plain TCP) session, for the frame tests. Writes
input.pcap next to this script.

Two requests, each fully answered, so each stream is one transaction; the second
one is sent after the first one's transaction has been freed, which puts it at
position 0 in the parser's transaction list while its id is higher - so the
frames show whether a tx-child frame is attached by id or by position.

The frame types here are: SETTINGS with a value (a transaction of its own, since
connection-level frames get a global tx), a SETTINGS with no payload (the parser
skips it before it resolves a transaction, so its frames stay in the flow
container), HEADERS and DATA per stream, and a WINDOW_UPDATE on stream 0.

The header blocks are HPACK literals that are never indexed, so no dynamic table
and no Huffman coding: every name and value appears in the stream as plain text,
which is what the frame content rules match on.
"""
import os
import struct
from scapy.all import IP, TCP, Ether, Raw, wrpcap

# client and server side of the crafted session
MAC = ("00:00:00:00:00:01", "00:00:00:00:00:02")

C, S, SP = "10.0.0.1", "10.0.0.2", 8080
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
pkts = []


def frame(ftype, flags, sid, payload=b""):
    return (
        struct.pack("!I", len(payload))[1:]
        + bytes([ftype, flags])
        + struct.pack("!I", sid & 0x7FFFFFFF)
    ) + payload


def headers(pairs, flags=0x05, sid=1):
    """HEADERS frame of never-indexed literal fields."""
    block = b""
    for name, value in pairs:
        n, v = name.encode(), value.encode()
        block += bytes([0x00, len(n)]) + n + bytes([len(v)]) + v
    return frame(0x01, flags, sid, block)


def settings(value=None):
    if value is None:
        return frame(0x04, 0x00, 0)
    return frame(0x04, 0x00, 0, struct.pack("!HI", 0x0003, value))


class Session:
    def __init__(self, base=1000):
        self.seq = {"c": base, "s": base + 4000}

    def tcp(self, who, flags, payload=b""):
        c2s = who == "c"
        ip = IP(src=C if c2s else S, dst=S if c2s else C)
        t = TCP(
            sport=40000 if c2s else SP,
            dport=SP if c2s else 40000,
            flags=flags,
            seq=self.seq[who],
            ack=self.seq["s" if c2s else "c"],
        )
        # fixed mac addresses, so that regenerating the pcap gives the same bytes
        mac = MAC if c2s else MAC[::-1]
        p = Ether(src=mac[0], dst=mac[1]) / ip / t / (Raw(payload) if payload else b"")
        self.seq[who] += len(payload) + (1 if "S" in flags or "F" in flags else 0)
        pkts.append(p)


s = Session()
s.tcp("c", "S")
s.tcp("s", "SA")
s.tcp("c", "A")
# client preface and its SETTINGS
s.tcp("c", "PA", PREFACE + settings(10))
s.tcp("s", "PA", settings(10))
# SETTINGS acknowledge: a frame with no payload
s.tcp("s", "PA", settings())

# stream 1: request, then a complete response
s.tcp("c", "PA", headers([(":method", "GET"), (":path", "/a.txt"), (":authority", "h2.example.org"), ("user-agent", "curl/8.0.1")]))
s.tcp("s", "PA", headers([(":status", "200"), ("server", "nghttpd")], flags=0x04, sid=1))
s.tcp("s", "PA", frame(0x00, 0x01, 1, b"FIRST-BODY-CHAPTER-ONE"))

# stream 3: sent after stream 1's transaction is done, so the parser's list has
# one entry while the id counter is further along
s.tcp("c", "PA", headers([(":method", "GET"), (":path", "/b.txt"), (":authority", "h2.example.org"), ("user-agent", "wget/1.21")], sid=3))
s.tcp("s", "PA", headers([(":status", "404")], flags=0x04, sid=3))
s.tcp("s", "PA", frame(0x00, 0x01, 3, b"SECOND-BODY-NOT-FOUND"))
# connection-level WINDOW_UPDATE
s.tcp("c", "PA", frame(0x08, 0x00, 0, struct.pack("!I", 65535)))
s.tcp("c", "FA")
s.tcp("s", "FA")
s.tcp("c", "A")

for i, p in enumerate(pkts):
    p.time = 1700000000 + i * 0.01

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "input.pcap")
wrpcap(out, pkts)
print("wrote %s (%d packets)" % (out, len(pkts)))
