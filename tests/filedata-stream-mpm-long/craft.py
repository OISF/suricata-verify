#!/usr/bin/env python3
"""Craft the pcaps for the file_data streaming MPM tests.

filedata-smtp-big.pcap: one SMTP transfer (10.0.0.1:40051 -> 10.0.0.2:25) of a
600 KB 8bit attachment in 1400-byte segments. "Content-Disposition: attachment"
makes libmime store the part as a file, and 8bit encoding means the file bytes
are exactly these bytes, so rule contents map onto file offsets. NEEDLE-START
sits at the file start, NEEDLE-MID straddles a segment boundary in the middle
and NEEDLE-END is at the very end. Filler "QQQQ" appears every 1000 bytes.

filedata-smtp-gap.pcap: the same transfer with one segment in the middle never
sent, so the file data has a reassembly gap: the stream cannot be fed
contiguously from offset 0 and the file must fall back to the block MPM.

Usage: python3 -I craft.py <outdir>
"""
import os
import sys
from scapy.all import IP, TCP, Ether, Raw, PcapWriter

E = dict(src="00:00:00:00:00:01", dst="00:00:00:00:00:02")
CP, SP = "10.0.0.1", "10.0.0.2"
CPORT, SPORT = 40051, 25


class Sess:
    def __init__(self, path, sport=SPORT):
        self.w = PcapWriter(path, sync=False)
        self.seq = {"c": 1000, "s": 5000}
        self.t = [1700000800.0]
        self.sport = sport

    def tcp(self, c2s, flags, data=b"", skip=0):
        src = "c" if c2s else "s"
        p = Ether(**E) / IP(
            src=CP if c2s else SP, dst=SP if c2s else CP) / TCP(
            sport=CPORT if c2s else self.sport, dport=self.sport if c2s else CPORT,
            flags=flags, seq=self.seq[src], ack=self.seq["s" if c2s else "c"],
            window=65535) / (Raw(data) if data else b"")
        self.seq[src] += len(data) + skip + (1 if ("S" in flags or "F" in flags) else 0)
        self.t[0] += 0.0001
        p.time = self.t[0]
        self.w.write(p)

    def close(self):
        self.w.close()


def filler(n, seed=7):
    b = bytearray(n)
    x = seed
    for i in range(n):
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        b[i] = 0x41 + ((x >> 16) % 26)
    return bytes(b)


SIZE = 600 * 1024
NSTART = b"NEEDLE-START-0123456789"
NMID = b"NEEDLE-MID-0123456789"
NEND = b"NEEDLE-END-0123456789"


def build_body(total=SIZE):
    b = bytearray(filler(total))
    for i in range(500, total - 8, 1000):
        b[i:i + 4] = b"QQQQ"
    b[0:len(NSTART)] = NSTART
    mid = (total // 3) // 1400 * 1400 - 7  # straddle a segment boundary
    b[mid:mid + len(NMID)] = NMID
    b[total - 40 - len(NEND):total - 40] = NEND
    return bytes(b)


def smtp(body, path, gap=False):
    s = Sess(path)
    s.tcp(True, "S")
    s.tcp(False, "SA")
    s.tcp(True, "A")
    s.tcp(False, "PA", b"220 mail.test ESMTP\r\n")
    s.tcp(True, "PA", b"EHLO mail.client\r\n")
    s.tcp(False, "PA", b"250-mail.test\r\n250 PIPELINING\r\n")
    s.tcp(True, "PA", b"MAIL FROM:<a@test>\r\n")
    s.tcp(False, "PA", b"250 OK\r\n")
    s.tcp(True, "PA", b"RCPT TO:<b@test>\r\n")
    s.tcp(False, "PA", b"250 OK\r\n")
    s.tcp(True, "PA", b"DATA\r\n")
    s.tcp(False, "PA", b"354 End data with <CR><LF>.<CR><LF>\r\n")
    head = (b"From: a@test\r\nTo: b@test\r\nSubject: big file\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: application/octet-stream; name="big.bin"\r\n'
            b"Content-Transfer-Encoding: 8bit\r\n"
            b'Content-Disposition: attachment; filename="big.bin"\r\n\r\n')
    msg = head + body + b"\r\n.\r\n"
    seg = 1400
    # the data goes on the wire in its own segments; the file starts after the
    # message headers, so track that offset for the gap position
    hdr_end = head
    pkts = [msg[i:i + seg] for i in range(0, len(msg), seg)]
    gapidx = len(pkts) // 2 if gap else -1
    off = 0
    for i, p in enumerate(pkts):
        if i == gapidx:
            s.tcp(True, "PA", b"", skip=len(p))
        else:
            s.tcp(True, "PA", p)
            off += len(p)
        if i % 4 == 3:
            s.tcp(False, "PA", b"250 OK\r\n")
    s.tcp(False, "PA", b"250 Queued\r\n")
    s.tcp(True, "PA", b"QUIT\r\n")
    s.tcp(False, "PA", b"221 BYE\r\n")
    s.tcp(True, "FA")
    s.tcp(False, "FA")
    s.close()
    return len(msg), gapidx


def http_post(body, path, seg=1400):
    """One HTTP/1.1 POST to port 80 with the body as file data."""
    s = Sess(path, sport=80)
    s.tcp(True, "S")
    s.tcp(False, "SA")
    s.tcp(True, "A")
    head = (b"POST /upload/big.bin HTTP/1.1\r\nHost: a\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Content-Length: %d\r\n\r\n" % len(body))
    data = head + body
    for i in range(0, len(data), seg):
        s.tcp(True, "PA", data[i:i + seg])
        if (i // seg) % 4 == 3:
            s.tcp(False, "PA", b"")
    s.tcp(False, "PA", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    s.tcp(True, "PA", b"QUIT\r\n")
    s.tcp(True, "FA")
    s.tcp(False, "FA")
    s.close()
    return len(data)


if __name__ == "__main__":
    outdir = sys.argv[1]
    body = build_body()
    print("body %d bytes start=%d mid=%d end=%d" % (
        len(body), body.index(NSTART), body.index(NMID), body.index(NEND)))
    n, _ = smtp(body, os.path.join(outdir, "filedata-smtp-big.pcap"))
    print("big: %d bytes on the wire" % n)
    n, g = smtp(body, os.path.join(outdir, "filedata-smtp-gap.pcap"), gap=True)
    print("gap: dropped segment %d of %d" % (g, n // 1400))
    n = http_post(build_body(256 * 1024), os.path.join(outdir, "filedata-http-post.pcap"))
    print("http: %d bytes on the wire" % n)
