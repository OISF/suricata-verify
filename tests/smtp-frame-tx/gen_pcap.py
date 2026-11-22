#!/usr/bin/env python3
"""A two-message SMTP session with the envelope commands pipelined, for the
frame tests: EHLO, then MAIL/RCPT/DATA in one segment, a body, and the same
envelope again. Writes input.pcap next to this script.

The point of the shape is that the transaction a command line belongs to is not
known when the line is first seen (the parser creates the frame as soon as it
starts reading a line, and only the parsed command says whether a new
transaction is needed), and that one transaction carries several command lines.
"""
import os
from scapy.all import IP, TCP, Ether, Raw, wrpcap

C, S, CP, SP = "10.0.0.1", "10.0.0.2", 40000, 25
pkts, seq = [], {"c": 1000, "s": 5000}


def tcp(who, flags, payload=b""):
    c2s = who == "c"
    ip = IP(src=C if c2s else S, dst=S if c2s else C)
    t = TCP(
        sport=CP if c2s else SP,
        dport=SP if c2s else CP,
        flags=flags,
        seq=seq[who],
        ack=seq["s" if c2s else "c"],
    )
    p = Ether() / ip / t / (Raw(payload) if payload else b"")
    seq[who] += len(payload) + (1 if "S" in flags or "F" in flags else 0)
    pkts.append(p)


hello = b"EHLO client.example.org\r\n"
mail1 = b"MAIL FROM:<alice@example.org>\r\n"
rcpt1 = b"RCPT TO:<bob@example.org>\r\n"
data = b"DATA\r\n"
body1 = b"Subject: first\r\n\r\nfirst body line\r\n.\r\n"
mail2 = b"MAIL FROM:<carol@example.org>\r\n"
rcpt2 = b"RCPT TO:<dave@example.org>\r\n"
body2 = b"Subject: second\r\n\r\nsecond body line\r\n.\r\n"
quit_ = b"QUIT\r\n"

tcp("c", "S")
tcp("s", "SA")
tcp("c", "A")
tcp("c", "PA", hello)
tcp("s", "PA", b"250-client.example.org\r\n250 PIPELINING\r\n")
tcp("c", "PA", mail1)
tcp("s", "PA", b"250 OK\r\n")
tcp("c", "PA", rcpt1)
tcp("s", "PA", b"250 OK\r\n")
tcp("c", "PA", data)
tcp("s", "PA", b"354 End data with <CR><LF>.<CR><LF>\r\n")
tcp("c", "PA", body1)
tcp("s", "PA", b"250 OK: queued as 12345\r\n")
tcp("c", "PA", mail2)
tcp("s", "PA", b"250 OK\r\n")
tcp("c", "PA", rcpt2)
tcp("s", "PA", b"250 OK\r\n")
tcp("c", "PA", data)
tcp("s", "PA", b"354 End data with <CR><LF>.<CR><LF>\r\n")
tcp("c", "PA", body2)
tcp("s", "PA", b"250 OK: queued as 12346\r\n")
tcp("c", "PA", quit_)
tcp("s", "PA", b"221 Bye\r\n")
tcp("c", "FA")
tcp("s", "FA")
tcp("c", "A")
for i, p in enumerate(pkts):
    p.time = 1700000000 + i * 0.01

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "input.pcap")
wrpcap(out, pkts)
print("wrote %s (%d packets)" % (out, len(pkts)))
