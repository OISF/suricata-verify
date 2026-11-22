#!/usr/bin/env python3
"""Two SMTP sessions, for the frame tests. Writes input.pcap next to this
script.

Session 1 (client port 40000) sends EHLO, then MAIL, RCPT and DATA each in their
own segment, a body, and repeats the envelope for a second message, ending with
a QUIT of its own. So a command line is only known to belong to a transaction
after it has been read, and one transaction carries several command lines. By the
time QUIT arrives the last transaction is finished, so that line gets no
transaction at all.

Session 2 (client port 40001) is one message whose end-of-data dot shares a
segment with QUIT, which is what a PIPELINING server is told to allow. Here the
transaction of the message has not been freed yet, so QUIT lands on it.

Together they show both shapes a QUIT command line can have.
"""
import os
from scapy.all import IP, TCP, Ether, Raw, wrpcap

# client and server side of the crafted session
MAC = ("00:00:00:00:00:01", "00:00:00:00:00:02")

C, S, SP = "10.0.0.1", "10.0.0.2", 25
pkts = []
DATA = b"DATA\r\n"
BODY1 = b"Subject: first\r\n\r\nfirst body line\r\n.\r\n"
BODY2 = b"Subject: second\r\n\r\nsecond body line\r\n.\r\n"
QUIT = b"QUIT\r\n"


class Session:
    def __init__(self, cport, base):
        self.cport = cport
        self.seq = {"c": base, "s": base + 4000}

    def tcp(self, who, flags, payload=b""):
        c2s = who == "c"
        ip = IP(src=C if c2s else S, dst=S if c2s else C)
        t = TCP(
            sport=self.cport if c2s else SP,
            dport=SP if c2s else self.cport,
            flags=flags,
            seq=self.seq[who],
            ack=self.seq["s" if c2s else "c"],
        )
        # fixed mac addresses, so that regenerating the pcap gives the same bytes
        mac = MAC if c2s else MAC[::-1]
        p = Ether(src=mac[0], dst=mac[1]) / ip / t / (Raw(payload) if payload else b"")
        self.seq[who] += len(payload) + (1 if "S" in flags or "F" in flags else 0)
        pkts.append(p)


def handshake(s, banner):
    s.tcp("c", "S")
    s.tcp("s", "SA")
    s.tcp("c", "A")
    s.tcp("s", "PA", banner)


s1 = Session(40000, 1000)
handshake(s1, b"220 client.example.org ESMTP\r\n")
s1.tcp("c", "PA", b"EHLO client.example.org\r\n")
s1.tcp("s", "PA", b"250-client.example.org\r\n250 PIPELINING\r\n")
s1.tcp("c", "PA", b"MAIL FROM:<alice@example.org>\r\n")
s1.tcp("s", "PA", b"250 OK\r\n")
s1.tcp("c", "PA", b"RCPT TO:<bob@example.org>\r\n")
s1.tcp("s", "PA", b"250 OK\r\n")
s1.tcp("c", "PA", DATA)
s1.tcp("s", "PA", b"354 End data with <CR><LF>.<CR><LF>\r\n")
s1.tcp("c", "PA", BODY1)
s1.tcp("s", "PA", b"250 OK: queued as 12345\r\n")
s1.tcp("c", "PA", b"MAIL FROM:<carol@example.org>\r\n")
s1.tcp("s", "PA", b"250 OK\r\n")
s1.tcp("c", "PA", b"RCPT TO:<dave@example.org>\r\n")
s1.tcp("s", "PA", b"250 OK\r\n")
s1.tcp("c", "PA", DATA)
s1.tcp("s", "PA", b"354 End data with <CR><LF>.<CR><LF>\r\n")
s1.tcp("c", "PA", BODY2)
s1.tcp("s", "PA", b"250 OK: queued as 12346\r\n")
s1.tcp("c", "PA", QUIT)
s1.tcp("s", "PA", b"221 Bye\r\n")
s1.tcp("c", "FA")
s1.tcp("s", "FA")
s1.tcp("c", "A")

s2 = Session(40001, 9000)
handshake(s2, b"220 pipelining.example.org ESMTP\r\n")
s2.tcp("c", "PA", b"EHLO pipelining.example.org\r\n")
s2.tcp("s", "PA", b"250-pipelining.example.org\r\n250 PIPELINING\r\n")
s2.tcp("c", "PA", b"MAIL FROM:<erin@example.org>\r\n")
s2.tcp("s", "PA", b"250 OK\r\n")
s2.tcp("c", "PA", b"RCPT TO:<fred@example.org>\r\n")
s2.tcp("s", "PA", b"250 OK\r\n")
s2.tcp("c", "PA", DATA)
s2.tcp("s", "PA", b"354 End data with <CR><LF>.<CR><LF>\r\n")
# the dot that ends the data and the QUIT in one segment
s2.tcp("c", "PA", b"Subject: third\r\n\r\nthird body line\r\n.\r\n" + QUIT)
s2.tcp("s", "PA", b"250 OK: queued as 12347\r\n221 Bye\r\n")
s2.tcp("c", "FA")
s2.tcp("s", "FA")
s2.tcp("c", "A")

for i, p in enumerate(pkts):
    p.time = 1700000000 + i * 0.01

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "input.pcap")
wrpcap(out, pkts)
print("wrote %s (%d packets)" % (out, len(pkts)))
