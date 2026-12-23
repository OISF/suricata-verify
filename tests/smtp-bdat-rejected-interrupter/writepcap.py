#!/usr/bin/env python3
# One SMTP flow, client 192.0.2.1 -> server 192.0.2.2:25, see README.md.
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
        # client data in fixed-size segments, each acked by the server
        for i in range(0, len(data), size):
            self.c(data[i:i + size])
            self.s(flags="A")


ATT = bytes(range(256)) * 16  # 4096 byte attachment
B64 = base64.encodebytes(ATT).replace(b"\n", b"\r\n")  # 76-char lines
MSG = (b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: att\r\n"
       b'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="ZZ"\r\n\r\n'
       b'--ZZ\r\nContent-Type: application/octet-stream; name="att.bin"\r\n'
       b"Content-Transfer-Encoding: base64\r\n\r\n" + B64 + b"--ZZ--\r\n")

half = MSG[: len(MSG) // 2]
rest = MSG[len(MSG) // 2:]

# B3: a chunk in full, then an RSET the server rejects, then
# BDAT <n> LAST: the rejection must not truncate the message the LAST still
# completes, so the attachment comes out whole.
f = Flow(40006); f.greeting()
f.c(b"BDAT %d\r\n" % len(half)); f.segs(half, 1400)
f.s(b"250 2.0.0 chunk ok\r\n"); f.c(flags="A")
f.c(b"RSET x\r\n"); f.s(b"501 5.5.4 Syntax error in RSET\r\n"); f.c(flags="A")
f.c(b"BDAT %d LAST\r\n" % len(rest)); f.segs(rest, 1400)
f.s(b"250 2.0.0 chunk ok\r\n"); f.c(flags="A")
f.c(b"QUIT\r\n"); f.s(b"221 2.0.0 Bye\r\n"); f.close()

def do_bdat(flow, data, last=False):
    flow.c(b"BDAT %d%s\r\n" % (len(data), b" LAST" if last else b""))
    flow.segs(data, 1400)


def close_flow(flow):
    flow.c(b"QUIT\r\n")
    flow.s(b"221 2.0.0 Bye\r\n")
    flow.close()


NEXT = (b"From: carol@example.com\r\nTo: dave@example.com\r\nSubject: next\r\n\r\n"
        b"next message\r\n")
packets = list(f.pkts)

# The BDAT reply must not consume the later RSET verdict.
g = Flow(40007); g.greeting(); do_bdat(g, half)
g.c(b"RSET x\r\n"); g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
g.s(b"501 5.5.4 Syntax error in RSET\r\n"); g.c(flags="A")
do_bdat(g, rest, True); g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
close_flow(g); packets += g.pkts

# A rejected unknown verb leaves the old message open for LAST.
g = Flow(40008); g.greeting(); do_bdat(g, half)
g.c(b"FOO\r\n"); g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
g.s(b"500 5.5.2 Error: command unrecognized\r\n"); g.c(flags="A")
do_bdat(g, rest, True); g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
close_flow(g); packets += g.pkts

# A rejected nested MAIL FROM likewise leaves the old message open.
g = Flow(40009); g.greeting(); do_bdat(g, half)
g.c(b"MAIL FROM:<carol@example.com>\r\n"); g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
g.s(b"500 5.5.2 Error: command unrecognized\r\n"); g.c(flags="A")
do_bdat(g, rest, True); g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
close_flow(g); packets += g.pkts

# Accepted RSET followed by a pipelined new envelope and DATA message.
g = Flow(40010); g.greeting(); do_bdat(g, half)
g.c(b"RSET\r\n"); g.c(b"MAIL FROM:<carol@example.com>\r\n"); g.c(b"RCPT TO:<dave@example.com>\r\n")
g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
g.s(b"250 2.0.0 reset ok\r\n"); g.c(flags="A")
g.s(b"250 2.1.0 Ok\r\n"); g.c(flags="A")
g.s(b"250 2.1.5 Ok\r\n"); g.c(flags="A")
g.c(b"DATA\r\n"); g.s(b"354 go ahead\r\n"); g.c(flags="A")
g.segs(NEXT + b".\r\n", 1400); g.s(b"250 2.0.0 queued\r\n"); g.c(flags="A")
close_flow(g); packets += g.pkts

# Rejected RSET followed by pipelined MAIL FROM, then the old LAST.
g = Flow(40011); g.greeting(); do_bdat(g, half)
g.c(b"RSET\r\n"); g.c(b"MAIL FROM:<carol@example.com>\r\n")
g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
g.s(b"501 5.5.4 Syntax error in RSET\r\n"); g.c(flags="A")
g.s(b"250 2.1.0 Ok\r\n"); g.c(flags="A")
do_bdat(g, rest, True); g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
close_flow(g); packets += g.pkts

# Accepted unknown command: the old message is abandoned and a new envelope follows.
g = Flow(40012); g.greeting(); do_bdat(g, half)
g.c(b"FOO\r\n"); g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
g.s(b"250 2.0.0 foo ok\r\n"); g.c(flags="A")
g.c(b"MAIL FROM:<carol@example.com>\r\n"); g.s(b"250 2.1.0 Ok\r\n"); g.c(flags="A")
g.c(b"RCPT TO:<dave@example.com>\r\n"); g.s(b"250 2.1.5 Ok\r\n"); g.c(flags="A")
g.c(b"DATA\r\n"); g.s(b"354 go ahead\r\n"); g.c(flags="A")
g.segs(NEXT + b".\r\n", 1400); g.s(b"250 2.0.0 queued\r\n"); g.c(flags="A")
close_flow(g); packets += g.pkts

# A refused MAIL FROM followed by LAST in one flight, with the marker in the
# last chunk. The old message must still be inspected through file.data.
PIPE_MSG = (b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: pipe\r\n"
            b'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="ZZ"\r\n\r\n'
            b'--ZZ\r\nContent-Type: application/octet-stream; name="att.bin"\r\n'
            b"Content-Transfer-Encoding: 8bit\r\n\r\n"
            b"first line\r\nEVILMARK\r\nlast line\r\n\r\n--ZZ--\r\n")
PIPE_CUT = PIPE_MSG.index(b"EVILMARK")
g = Flow(40013); g.greeting()
g.c(b"BDAT %d\r\n" % len(PIPE_MSG[:PIPE_CUT])); g.segs(PIPE_MSG[:PIPE_CUT], 1400)
g.c(b"MAIL FROM:<carol@example.com>\r\n")
g.c(b"BDAT %d LAST\r\n" % len(PIPE_MSG[PIPE_CUT:])); g.segs(PIPE_MSG[PIPE_CUT:], 1400)
g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
g.s(b"503 5.5.1 Error: nested MAIL command\r\n"); g.c(flags="A")
g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
close_flow(g); packets += g.pkts

# Another refused command before a refused MAIL FROM, all in one flight.
g = Flow(40014); g.greeting()
g.c(b"BDAT %d\r\n" % len(PIPE_MSG[:PIPE_CUT])); g.segs(PIPE_MSG[:PIPE_CUT], 1400)
g.c(b"FOO\r\n")
g.c(b"MAIL FROM:<carol@example.com>\r\n")
g.c(b"BDAT %d LAST\r\n" % len(PIPE_MSG[PIPE_CUT:])); g.segs(PIPE_MSG[PIPE_CUT:], 1400)
g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
g.s(b"500 5.5.2 Error: unknown\r\n"); g.c(flags="A")
g.s(b"503 5.5.1 Error: nested MAIL command\r\n"); g.c(flags="A")
g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
close_flow(g); packets += g.pkts

def review_msg(body):
    return (b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: split\r\n"
            b'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="ZZ"\r\n\r\n'
            b'--ZZ\r\nContent-Type: application/octet-stream; name="att.bin"\r\n'
            b"Content-Transfer-Encoding: 8bit\r\n\r\n" + body + b"\r\n--ZZ--\r\n")


def split_msg(cut, body):
    msg = review_msg(body)
    i = msg.index(cut)
    return msg[:i], msg[i:]


def bdat_bytes(data, last=False):
    return b"BDAT %d%s\r\n" % (len(data), b" LAST" if last else b"") + data


FILL = b"".join(b"filler line %05d ............................................\r\n" % i
                for i in range(80))
L1, L2 = split_msg(b"filler line 00002", FILL + b"some text\r\nEVILMARK\r\nlast line\r\n")
S1, S2 = split_msg(b"filler line 00002", FILL[:1100] + b"EVILMARK\r\n" + FILL)

g = Flow(40016); g.greeting()
g.segs(bdat_bytes(L1) + b"MAIL FROM:<carol@example.com>\r\n" + bdat_bytes(L2, True), 1400)
g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
g.s(b"503 5.5.1 Error: nested MAIL command\r\n"); g.c(flags="A")
g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
close_flow(g); packets += g.pkts

g = Flow(40017); g.greeting()
g.segs(bdat_bytes(S1) + b"FOO\r\n" + bdat_bytes(S2, True), 1400)
g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
g.s(b"500 5.5.2 Error: unknown\r\n"); g.c(flags="A")
g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
close_flow(g); packets += g.pkts

g = Flow(40018); g.greeting()
g.segs(bdat_bytes(PIPE_MSG[:PIPE_CUT]) + b"FOO\r\n" +
       bdat_bytes(PIPE_MSG[PIPE_CUT:], True), 40)
g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
g.s(b"500 5.5.2 Error: unknown\r\n"); g.c(flags="A")
g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
close_flow(g); packets += g.pkts

OPEN = b"Content-Type: text/plain\r\n\r\nhello\r\n"
NEW_MSG = (b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: new\r\n"
           b'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="ZZ"\r\n\r\n'
           b'--ZZ\r\nContent-Type: application/octet-stream; name="two.bin"\r\n'
           b"Content-Transfer-Encoding: 8bit\r\n\r\n"
           b"some text\r\nEVILMARK\r\nlast line\r\n\r\n--ZZ--\r\n")
g = Flow(40019); g.greeting()
g.segs(bdat_bytes(OPEN) + b"FOO\r\n" + b"RSET\r\n" +
       b"MAIL FROM:<carol@example.com>\r\n" + b"RCPT TO:<dave@example.com>\r\n" +
       bdat_bytes(NEW_MSG, True), 1400)
g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
g.s(b"500 5.5.2 Error: unknown\r\n"); g.c(flags="A")
g.s(b"250 2.0.0 reset ok\r\n"); g.c(flags="A")
g.s(b"250 2.1.0 Ok\r\n"); g.c(flags="A")
g.s(b"250 2.1.5 Ok\r\n"); g.c(flags="A")
g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
close_flow(g); packets += g.pkts

# Refused MAIL followed by accepted RSET and a new message after replies.
g = Flow(40020); g.greeting()
carol_mail = b"MAIL FROM:<carol@example.com>\r\n"
dave_rcpt = b"RCPT TO:<dave@example.com>\r\n"
K = NEW_MSG.index(b"some text")
g.segs(bdat_bytes(OPEN) + carol_mail + b"RSET\r\n" + carol_mail + dave_rcpt +
       b"BDAT %d LAST\r\n" % len(NEW_MSG) + NEW_MSG[:K], 1400)
g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
g.s(b"503 5.5.1 Error: nested MAIL command\r\n"); g.c(flags="A")
g.s(b"250 2.0.0 reset ok\r\n"); g.c(flags="A")
g.s(b"250 2.1.0 Ok\r\n"); g.c(flags="A")
g.s(b"250 2.1.5 Ok\r\n"); g.c(flags="A")
g.segs(NEW_MSG[K:], 1400); g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
close_flow(g); packets += g.pkts

# Refused MAIL and HELO: the last chunk still belongs to the old message.
g = Flow(40021); g.greeting()
g.segs(bdat_bytes(PIPE_MSG[:PIPE_CUT]) + carol_mail + b"HELO\r\n" +
       bdat_bytes(PIPE_MSG[PIPE_CUT:], True), 1400)
g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
g.s(b"503 5.5.1 Error: nested MAIL command\r\n"); g.c(flags="A")
g.s(b"501 5.5.4 Syntax: HELO hostname\r\n"); g.c(flags="A")
g.s(b"250 2.0.0 chunk ok\r\n"); g.c(flags="A")
close_flow(g); packets += g.pkts

# Regression sessions from the rollback/EHLO review. All replies are deliberately
# pipelined so transaction ownership is tested before the server answers.
ok = b"250 2.0.0 Ok\r\n"
nested = b"503 5.5.1 Error: nested MAIL command\r\n"
FIRST = bdat_bytes(PIPE_MSG, True)
NEW = carol_mail + dave_rcpt + bdat_bytes(NEW_MSG, True)

def send_replies(flow, values):
    for value in values:
        flow.s(value); flow.c(flags="A")

def flight(flow, request, values):
    flow.segs(request, 1400)
    send_replies(flow, values)

def late_reset(flow, middle, values):
    q = carol_mail + dave_rcpt + b"BDAT %d LAST\r\n" % len(NEW_MSG) + NEW_MSG[:K]
    flight(flow, bdat_bytes(OPEN) + middle + q, [ok] + values + [ok, ok])
    flow.segs(NEW_MSG[K:], 1400); flow.s(ok); flow.c(flags="A")

# A completed message before an open chunked message must survive rollback.
g = Flow(40022); g.greeting()
g.c(FIRST + carol_mail + dave_rcpt + bdat_bytes(OPEN) + carol_mail)
g.s(ok + ok + ok + ok + nested); g.c(flags="A")
close_flow(g); packets += g.pkts

g = Flow(40023); g.greeting()
g.c(FIRST + carol_mail + dave_rcpt + bdat_bytes(OPEN) + carol_mail)
send_replies(g, [ok, ok, ok, ok, nested])
close_flow(g); packets += g.pkts

g = Flow(40024); g.greeting()
g.c(b"DATA\r\n"); g.s(b"354 go ahead\r\n"); g.c(flags="A")
g.c(PIPE_MSG + b".\r\n" + carol_mail + dave_rcpt + bdat_bytes(OPEN) + carol_mail)
g.s(ok + ok + ok + ok + nested); g.c(flags="A")
close_flow(g); packets += g.pkts

# Argument-bearing EHLO/HELO starts the new message; no-argument HELO is the
# likely-refused case covered by the other reset tests.
EH = b"EHLO client.example.com\r\n"
g = Flow(40025); g.greeting(); flight(g, bdat_bytes(OPEN) + EH + NEW, [ok] * 5)
close_flow(g); packets += g.pkts

g = Flow(40026); g.greeting(); late_reset(g, EH, [ok])
close_flow(g); packets += g.pkts

g = Flow(40027); g.greeting()
flight(g, bdat_bytes(OPEN) + carol_mail + EH + NEW, [ok, nested, ok, ok, ok, ok])
close_flow(g); packets += g.pkts

g = Flow(40028); g.greeting(); late_reset(g, carol_mail + EH, [nested, ok])
close_flow(g); packets += g.pkts

g = Flow(40029); g.greeting()
flight(g, bdat_bytes(OPEN) + EH + carol_mail + NEW, [ok, ok, ok, nested, ok, ok])
close_flow(g); packets += g.pkts

g = Flow(40030); g.greeting(); flight(g, bdat_bytes(OPEN) + b"HELO x\r\n" + NEW, [ok] * 5)
close_flow(g); packets += g.pkts

# pin the timestamps: regenerating the capture must reproduce the committed bytes
for i, p in enumerate(packets):
    p.time = 1_700_000_000 + i / 1000

wrpcap("input.pcap", packets)
