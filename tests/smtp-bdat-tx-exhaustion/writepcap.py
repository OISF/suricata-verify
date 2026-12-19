#!/usr/bin/env python3
# One SMTP flow, 10.0.0.1 -> 10.0.0.2:25, see README.md. 260 chunk cycles sit
# just over the default max-tx of 256: before the fix each rejected chunk left
# a transaction with only its request side complete, and after 256 of them SMTP
# parsing stopped for the flow.
from scapy.all import IP, TCP, Raw, wrpcap

class Flow:
    def __init__(self, sport):
        self.sport, self.c, self.s, self.t, self.pkts = sport, 1000, 5000, 1.0, []
    def _p(self, src, flags, data=b""):
        if src == "c":
            p = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=self.sport, dport=25, seq=self.c, ack=self.s, flags=flags, window=65535)
        else:
            p = IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=25, dport=self.sport, seq=self.s, ack=self.c, flags=flags, window=65535)
        if data:
            p = p / Raw(data)
        p.time = self.t; self.t += 0.001
        self.pkts.append(p)
        n = len(data) + (1 if ("S" in flags or "F" in flags) else 0)
        if src == "c": self.c += n
        else: self.s += n
    def hs(self):
        p = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=self.sport, dport=25, seq=self.c - 1, flags="S", window=65535); p.time = self.t; self.pkts.append(p)
        p = IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=25, dport=self.sport, seq=self.s - 1, ack=self.c, flags="SA", window=65535); p.time = self.t; self.pkts.append(p)
        self._p("c", "A")
    def cs(self, d): self._p("c", "PA", d); self._p("s", "A")
    def sc(self, d): self._p("s", "PA", d); self._p("c", "A")
    def fin(self): self._p("c", "FA"); self._p("s", "FA"); self._p("c", "A")

MSG = (b"From: a@example.com\r\nTo: b@example.com\r\nSubject: final\r\n"
       b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"XX\"\r\n\r\n"
       b"--XX\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
       b"--XX\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"probe235.bin\"\r\n\r\n"
       b"PROBE235MARKER payload\r\n--XX--\r\n")

N = 260  # just over the default max-tx of 256

f = Flow(41260); f.hs()
f.sc(b"220 mx ESMTP\r\n"); f.cs(b"EHLO c.example\r\n"); f.sc(b"250-mx\r\n250 CHUNKING\r\n")
for i in range(N):
    f.cs(b"MAIL FROM:<a@example.com>\r\n"); f.sc(b"250 ok\r\n")
    f.cs(b"RCPT TO:<b@example.com>\r\n"); f.sc(b"250 ok\r\n")
    chunk = b"Subject: c%04d\r\n\r\nxxxx" % i
    f.cs(b"BDAT %d\r\n" % len(chunk) + chunk)
    f.sc(b"554 rejected\r\n")
f.cs(b"MAIL FROM:<a@example.com>\r\n"); f.sc(b"250 ok\r\n")
f.cs(b"RCPT TO:<b@example.com>\r\n"); f.sc(b"250 ok\r\n")
f.cs(b"BDAT %d LAST\r\n" % len(MSG) + MSG); f.sc(b"250 message ok\r\n")
f.cs(b"QUIT\r\n"); f.sc(b"221 bye\r\n"); f.fin()

wrpcap("input.pcap", f.pkts)
