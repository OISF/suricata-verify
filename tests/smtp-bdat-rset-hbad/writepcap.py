#!/usr/bin/env python3
"""Generate accepted-RSET followed by refused-HELO IPS replay captures."""
import sys
from scapy.all import Ether, IP, TCP, Raw, wrpcap

EVIL = b"some text\r\nEVILMARK\r\nlast line\r\n"
HDR = (b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: att\r\n"
       b'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="ZZ"\r\n\r\n')

def part(body, name=b"att.bin", extra=b""):
    return (b'--ZZ\r\nContent-Type: application/octet-stream; name="' + name + b'"\r\n' + extra +
            b"Content-Transfer-Encoding: 8bit\r\n\r\n" + body)

END = b"\r\n--ZZ--\r\n"
MSG2 = HDR + part(EVIL, b"two.bin") + END
OPEN = b"Content-Type: text/plain\r\n\r\nhello\r\n"
M2, R2 = b"MAIL FROM:<carol@example.com>\r\n", b"RCPT TO:<dave@example.com>\r\n"
OK, E501 = b"250 2.0.0 Ok\r\n", b"501 5.5.4 Syntax: HELO hostname\r\n"
RS, HB = b"RSET\r\n", b"HELO\r\n"
EH = b"EHLO client.example.com\r\n"

class Flow:
    def __init__(self, sport):
        self.cseq, self.sseq, self.sport, self.pkts = 1000, 5000, sport, []
    def c(self, payload=None, flags="PA"):
        p = (Ether(src="00:01:02:03:04:05", dst="05:04:03:02:01:00")
             / IP(src="192.0.2.1", dst="192.0.2.2")
             / TCP(sport=self.sport, dport=25, flags=flags, seq=self.cseq, ack=self.sseq, window=65535))
        if payload is not None:
            p = p / Raw(load=payload)
            self.cseq += len(payload)
        if "S" in flags or "F" in flags:
            self.cseq += 1
        self.pkts.append(p)
    def s(self, payload=None, flags="PA"):
        p = (Ether(src="05:04:03:02:01:00", dst="00:01:02:03:04:05")
             / IP(src="192.0.2.2", dst="192.0.2.1")
             / TCP(sport=25, dport=self.sport, flags=flags, seq=self.sseq, ack=self.cseq, window=65535))
        if payload is not None:
            p = p / Raw(load=payload)
            self.sseq += len(payload)
        if "S" in flags or "F" in flags:
            self.sseq += 1
        self.pkts.append(p)
    def greeting(self):
        self.c(flags="S"); self.s(flags="SA"); self.c(flags="A")
        self.s(b"220 mail.example.com ESMTP\r\n"); self.c(flags="A")
        self.c(b"EHLO client.example.com\r\n")
        self.s(b"250-mail.example.com\r\n250-8BITMIME\r\n250 CHUNKING\r\n"); self.c(flags="A")
        self.c(b"MAIL FROM:<alice@example.com>\r\n"); self.s(b"250 2.1.0 Ok\r\n"); self.c(flags="A")
        self.c(b"RCPT TO:<bob@example.com>\r\n"); self.s(b"250 2.1.5 Ok\r\n"); self.c(flags="A")
    def close(self):
        self.c(flags="FA"); self.s(flags="FA"); self.c(flags="A")
    def segs(self, data, size):
        for i in range(0, len(data), size):
            self.c(data[i:i + size]); self.s(flags="A")

def bdat(data, last=False):
    return b"BDAT %d%s\r\n" % (len(data), b" LAST" if last else b"") + data

NEW = M2 + R2 + bdat(MSG2, True)

def rt(f, req, *rep):
    f.segs(req, 1400)
    for r in rep:
        f.s(r); f.c(flags="A")

def data(f, msg, size=1400):
    rt(f, b"DATA\r\n", b"354 go ahead\r\n"); f.segs(msg + b".\r\n", size); f.s(OK); f.c(flags="A")

K = MSG2.index(b"some text")
def late(f, mid, rep):
    q = M2 + R2 + b"BDAT %d LAST\r\n" % len(MSG2) + MSG2[:K]
    rt(f, bdat(OPEN) + mid + q, OK, *rep, OK, OK)
    rt(f, MSG2[K:], OK)

def rset_late(f):
    late(f, RS, [OK])

def rset_hbad_late(f):
    late(f, RS + HB, [OK, E501])

def rset_hbad_data(f):
    rt(f, bdat(OPEN) + RS + HB + M2 + R2 + b"DATA\r\n", OK, OK, E501, OK, OK, b"354 go\r\n")
    rt(f, MSG2 + b".\r\n", OK)

def ehlo_hbad_late(f):
    late(f, EH + HB, [OK, E501])

def ehlo_hbad_new(f):
    rt(f, bdat(OPEN) + EH + HB + NEW, OK, OK, E501, OK, OK, OK)

CASES = [(47001, rset_late), (47004, rset_hbad_late), (47006, ehlo_hbad_late),
         (47008, rset_hbad_data), (47015, ehlo_hbad_new)]
packets = []
for sport, fn in CASES:
    f = Flow(sport); f.greeting(); fn(f)
    f.c(b"QUIT\r\n"); f.s(b"221 2.0.0 Bye\r\n"); f.close()
    packets += f.pkts
for i, p in enumerate(packets):
    p.time = 1_700_000_000 + i / 10000
wrpcap(sys.argv[1], packets)
