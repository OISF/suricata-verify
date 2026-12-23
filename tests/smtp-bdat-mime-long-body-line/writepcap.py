#!/usr/bin/env python3
# One SMTP flow pair, client 192.0.2.1 -> server 192.0.2.2:25, see README.md.
# Body lines must not be capped: the same message goes out over BDAT LAST (port
# 40014) and over DATA (port 40015), and one 5000-byte header line makes sure the
# header cap still applies on both framings.
import base64
from scapy.all import Ether, IP, TCP, Raw, wrpcap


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
             / IP(src="192.0.2.2", dst="192.0.2.1") / TCP(sport=25, dport=self.sport, flags=flags,
                                                          seq=self.sseq, ack=self.cseq, window=65535))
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
        # client data in fixed-size segments, each acked by the server
        for i in range(0, len(data), size):
            self.c(data[i:i + size])
            self.s(flags="A")


# base64 on a single 8192-char line, and an 8bit attachment that is one 12288-byte line
ATT = bytes(range(256)) * 24            # 6144 bytes
B64_1LINE = base64.b64encode(ATT)       # no line breaks
TXT = b"x" * 12288
MSG = (b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: long lines\r\n"
       b'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="ZZ"\r\n\r\n'
       b'--ZZ\r\nContent-Type: application/octet-stream; name="b64line.bin"\r\n'
       b"Content-Transfer-Encoding: base64\r\n\r\n" + B64_1LINE + b"\r\n"
       b'--ZZ\r\nContent-Type: text/plain; name="longline.txt"\r\n'
       b"Content-Transfer-Encoding: 8bit\r\n\r\n" + TXT + b"\r\n--ZZ--\r\n")
# plus one header line over the line buffer limit
MSG = MSG.replace(b"Subject: long lines\r\n", b"Subject: long lines\r\nX-Long: " + b"h" * 5000 + b"\r\n")

f = Flow(40014); f.greeting()
f.c(b"BDAT %d LAST\r\n" % len(MSG)); f.segs(MSG, 1400)
f.s(b"250 2.0.0 Ok: queued\r\n"); f.c(flags="A")
f.c(b"QUIT\r\n"); f.s(b"221 2.0.0 Bye\r\n"); f.close()

g = Flow(40015); g.greeting()
g.c(b"DATA\r\n"); g.s(b"354 go ahead\r\n"); g.c(flags="A")
g.segs(MSG + b".\r\n", 1400)
g.s(b"250 2.0.0 Ok: queued\r\n"); g.c(flags="A")
g.c(b"QUIT\r\n"); g.s(b"221 2.0.0 Bye\r\n"); g.close()

def probe_message(body):
    return (b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: probe\r\n"
            b'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="ZZ"\r\n\r\n'
            b'--ZZ\r\nContent-Type: application/octet-stream; name="att.bin"\r\n'
            b"Content-Transfer-Encoding: 8bit\r\n\r\n" + body + b"--ZZ--\r\n")


def run_pair(port, msg, data_size=1400):
    b = Flow(port); b.greeting()
    b.c(b"BDAT %d LAST\r\n" % len(msg)); b.segs(msg, 1400)
    b.s(b"250 2.0.0 Ok: queued\r\n"); b.c(flags="A")
    b.c(b"QUIT\r\n"); b.s(b"221 2.0.0 Bye\r\n"); b.close()
    d = Flow(port + 1); d.greeting()
    d.c(b"DATA\r\n"); d.s(b"354 go ahead\r\n"); d.c(flags="A")
    d.segs(msg + b".\r\n", data_size)
    d.s(b"250 2.0.0 Ok: queued\r\n"); d.c(flags="A")
    d.c(b"QUIT\r\n"); d.s(b"221 2.0.0 Bye\r\n"); d.close()
    return b.pkts + d.pkts


# A boundary-like string at offset 4096 is mid-line content, not a MIME boundary.
boundary_msg = probe_message(b"A" * 4096 + b"--ZZ--\r\n" + b"tail\r\n")
# Bare LF and CRLF must both be preserved without a stale extra byte.
lf_msg = probe_message(b"a\r\nb\nc\r\n")

# Split a logical body line at exactly 4096 body octets. The next BDAT chunk
# starts with the boundary string, which is still mid-line content.
mid_head = (b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: midline\r\n"
            b'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="ZZ"\r\n\r\n'
            b'--ZZ\r\nContent-Type: application/octet-stream; name="att.bin"\r\n'
            b"Content-Transfer-Encoding: 8bit\r\n\r\n")
mid_msg = (mid_head + b"A" * 4096 + b"--ZZ--\r\n" + b"EVILMARK\r\n" +
           b"\r\n--ZZ--\r\n")
mid_cut = len(mid_head) + 4096
l = Flow(40020); l.greeting()
l.c(b"BDAT %d\r\n" % mid_cut); l.segs(mid_msg[:mid_cut], 1400)
l.s(b"250 2.0.0 Ok: queued\r\n"); l.c(flags="A")
l.c(b"BDAT %d LAST\r\n" % (len(mid_msg) - mid_cut)); l.segs(mid_msg[mid_cut:], 1400)
l.s(b"250 2.0.0 Ok: queued\r\n"); l.c(flags="A")
l.c(b"QUIT\r\n"); l.s(b"221 2.0.0 Bye\r\n"); l.close()
mid_packets = l.pkts

pkts = (f.pkts + g.pkts + run_pair(40016, boundary_msg, 4322) +
        run_pair(40018, lf_msg) + mid_packets)

# The same over-cap header in one complete slice and in assembled segments.
# Both framings must produce the same truncation event and header metadata.
HEADER_MSG = (b"From: alice@example.com\r\nTo: bob@example.com\r\n"
              b"Subject: header cap\r\nX-Long: " + b"h" * 5000 + b"\r\n"
              b"MIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nbody\r\n")
whole = Flow(40021); whole.greeting()
whole.c(b"BDAT %d LAST\r\n" % len(HEADER_MSG) + HEADER_MSG)
whole.s(b"250 2.0.0 Ok: queued\r\n"); whole.c(flags="A")
whole.c(b"QUIT\r\n"); whole.s(b"221 2.0.0 Bye\r\n"); whole.close()
assembled = Flow(40022); assembled.greeting()
assembled.c(b"BDAT %d LAST\r\n" % len(HEADER_MSG)); assembled.segs(HEADER_MSG, 1400)
assembled.s(b"250 2.0.0 Ok: queued\r\n"); assembled.c(flags="A")
assembled.c(b"QUIT\r\n"); assembled.s(b"221 2.0.0 Bye\r\n"); assembled.close()
pkts += whole.pkts + assembled.pkts

# A quoted-printable escape at the cap must retain the original body delivery
# contract. The whole and segmented forms have different long-line event counts,
# but both must produce the same decoded file and metadata.
QP_BODY = b"A" * 4094 + b"=41" + b"EVILMARK" + b"B" * 100
QP_MSG = (b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: qp\r\n"
          b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"ZZ\"\r\n\r\n"
          b"--ZZ\r\nContent-Type: application/octet-stream; name=\"qp.bin\"\r\n"
          b"Content-Transfer-Encoding: quoted-printable\r\n\r\n" + QP_BODY + b"\r\n--ZZ--\r\n")
qp_whole = Flow(40023); qp_whole.greeting()
qp_whole.c(b"BDAT %d LAST\r\n" % len(QP_MSG) + QP_MSG)
qp_whole.s(b"250 2.0.0 Ok: queued\r\n"); qp_whole.c(flags="A")
qp_whole.c(b"QUIT\r\n"); qp_whole.s(b"221 2.0.0 Bye\r\n"); qp_whole.close()
qp_segments = Flow(40024); qp_segments.greeting()
qp_segments.c(b"BDAT %d LAST\r\n" % len(QP_MSG)); qp_segments.segs(QP_MSG, 1400)
qp_segments.s(b"250 2.0.0 Ok: queued\r\n"); qp_segments.c(flags="A")
qp_segments.c(b"QUIT\r\n"); qp_segments.s(b"221 2.0.0 Bye\r\n"); qp_segments.close()
pkts += qp_whole.pkts + qp_segments.pkts

# pin the timestamps: regenerating the capture must reproduce the committed bytes
for i, p in enumerate(pkts):
    p.time = 1_700_000_000 + i / 1000

wrpcap("input.pcap", pkts)
