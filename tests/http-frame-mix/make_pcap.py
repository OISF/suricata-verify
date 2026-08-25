#!/usr/bin/env python3
"""
Generate input.pcap for the http-frame-mix suricata-verify test
(POC: mixing regular http keywords with frame based http detection).

Three single-transaction HTTP/1.0 flows:
  10.0.0.1:32001 -> 10.0.0.2:80  GET /1  response body: MIDMARK1 ... POCEND1
  10.0.0.1:32002 -> 10.0.0.2:80  GET /2  response body: MIDMARK2 ... POCEND2
  10.0.0.1:32003 -> 10.0.0.2:80  GET /3  response body: MIDMARK3 ... POCEND3

Each flow: SYN, SYN-ACK, ACK, request, response in 3 segments, FIN/ACKs.
"""

import struct
import sys

MAGIC = 0xa1b2c3d4
BASE_TS = 1_700_000_000

SYN = 0x02
SYNACK = 0x12
ACK = 0x10
FIN = 0x01
FINACK = 0x11


def csum16(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff


class Flow:
    ident = 1000
    ts = BASE_TS
    tsm = 0
    packets = []

    @classmethod
    def emit(cls, raw: bytes):
        cls.tsm += 1000
        if cls.tsm >= 1_000_000:
            cls.tsm = 0
            cls.ts += 1
        cls.packets.append((cls.ts, cls.tsm, raw))

    def __init__(self, sport):
        self.sport = sport
        self.cseq = 1000 + sport
        self.sseq = 50000 + sport

    def tcp(self, c2s, seq, ack, flags, payload=b""):
        src, dst = (10, 0, 0, 1), (10, 0, 0, 2)
        if not c2s:
            src, dst = dst, src
        sport, dport = (self.sport, 80) if c2s else (80, self.sport)
        hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack,
                          5 << 4, flags, 65535, 0, 0)
        pseudo = bytes(src) + bytes(dst) + bytes([6, 0]) + struct.pack("!H", len(payload))
        seg = hdr[:-2] + struct.pack("!H", 0) + payload
        ck = csum16(pseudo + seg)
        hdr = hdr[:-2] + struct.pack("!H", ck)

        total = 20 + len(hdr) + len(payload)
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, self.ident,
                         0x4000, 64, 6, 0, bytes(src), bytes(dst))
        self.ident += 1
        ck = csum16(ip)
        ip = ip[:10] + struct.pack("!H", ck) + ip[12:]

        eth = bytes.fromhex("020202020202112233445566") + bytes.fromhex("0800")
        Flow.emit(eth + ip + hdr + payload)

    def run(self, x):
        # handshake
        self.tcp(True, self.cseq, 0, SYN)
        self.cseq += 1
        self.tcp(False, self.sseq, self.cseq, SYNACK)
        self.sseq += 1
        self.tcp(True, self.cseq, self.sseq, ACK)

        # request
        req = f"GET /{x} HTTP/1.0\r\nHost: poc.test\r\n\r\n".encode()
        self.tcp(True, self.cseq, self.sseq, ACK, req)
        self.cseq += len(req)

        # response (headers + ~3.3KB body with mid/end markers; > 2500 bytes
        # so frame inspection isn't held by the data threshold)
        mid, end = f"MIDMARK{x}".encode(), f"POCEND{x}".encode()
        body = b"B" * 1600 + mid + b"C" * 1600 + end
        headers = (f"HTTP/1.0 200 OK\r\nServer: POC\r\nContent-Type: text/html\r\n"
                   f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n")
        resp = headers.encode() + body
        segsize = (len(resp) + 2) // 3
        off = 0
        for _ in range(3):
            chunk = resp[off:off + segsize]
            off += len(chunk)
            self.tcp(False, self.sseq, self.cseq, ACK, chunk)
            self.sseq += len(chunk)

        # teardown
        self.tcp(False, self.sseq, self.cseq, FIN)
        self.sseq += 1
        self.tcp(True, self.cseq, self.sseq, ACK)
        self.tcp(True, self.cseq, self.sseq, FIN)
        self.cseq += 1
        self.tcp(False, self.sseq, self.cseq, ACK)


for x in (1, 2, 3):
    Flow(32000 + x).run(x)

out = open(sys.argv[1] if len(sys.argv) > 1 else "input.pcap", "wb")
out.write(struct.pack("<IHHiiII", MAGIC, 2, 4, 0, 0, 65535, 1))
for ts, tsm, raw in Flow.packets:
    out.write(struct.pack("<IIII", ts, tsm, len(raw), len(raw)))
    out.write(raw)
out.close()
print(f"{len(Flow.packets)} packets written")
