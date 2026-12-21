#!/usr/bin/env python3
"""
Generate input.pcap for the http-frame-slide suricata-verify test
(POC tx-child frame model: frame rules on a long response).

One HTTP/1.0 flow with a ~45 KiB response body (single transaction).
The body carries SLIDEMID at the mid-point and SLIDEND at the very
end.

The response is sized well above the small-frame tests (a few KiB) and
within the base stream engine's reassembly window: on this base the
stream only slides when the app parser reports partial consumption,
and the C htp driver reports full consumption, so long HTTP flows
beyond the window (~64 KiB with the default settings) are truncated
and never fully parsed (base limitation, unrelated to the frame
model). This test pins the frame model in the long-response
configuration: the frame left-edge bookkeeping, the frame id sequence
and the detection of frame content at mid-body and at the end of the
body. Only tx-child frame rules are loaded and the frame JSON output
is disabled (see suricata.yaml).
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

BODY_LEN = 45_000
MID_POS = 20_000
SEG_SIZE = 1400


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

    def run(self):
        # one flow, one long transaction
        self.tcp(True, self.cseq, 0, SYN)
        self.cseq += 1
        self.tcp(False, self.sseq, self.cseq, SYNACK)
        self.sseq += 1
        self.tcp(True, self.cseq, self.sseq, ACK)

        req = b"GET /s HTTP/1.0\r\nHost: slide.test\r\n\r\n"
        self.tcp(True, self.cseq, self.sseq, ACK, req)
        self.cseq += len(req)

        body = bytearray(b"D" * BODY_LEN)
        body[MID_POS:MID_POS + 8] = b"SLIDEMID"
        body[BODY_LEN - 8:BODY_LEN] = b"SLIDEND"
        headers = (f"HTTP/1.0 200 OK\r\nServer: POC\r\nContent-Type: text/html\r\n"
                   f"Content-Length: {BODY_LEN}\r\n\r\n")
        resp = headers.encode() + bytes(body)
        off = 0
        while off < len(resp):
            chunk = resp[off:off + SEG_SIZE]
            off += len(chunk)
            self.tcp(False, self.sseq, self.cseq, ACK, chunk)
            self.sseq += len(chunk)

        self.tcp(False, self.sseq, self.cseq, FIN)
        self.sseq += 1
        self.tcp(True, self.cseq, self.sseq, ACK)
        self.tcp(True, self.cseq, self.sseq, FIN)
        self.cseq += 1
        self.tcp(False, self.sseq, self.cseq, ACK)


Flow(32001).run()

out = open(sys.argv[1] if len(sys.argv) > 1 else "input.pcap", "wb")
out.write(struct.pack("<IHHiiII", MAGIC, 2, 4, 0, 0, 65535, 1))
for ts, tsm, raw in Flow.packets:
    out.write(struct.pack("<IIII", ts, tsm, len(raw), len(raw)))
    out.write(raw)
out.close()
print(f"{len(Flow.packets)} packets written")
