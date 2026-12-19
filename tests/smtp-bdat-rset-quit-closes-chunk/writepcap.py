#!/usr/bin/env python
# A chunked message whose chunk is delivered in full but that is never closed
# by "BDAT <n> LAST": the sender drops it with a command that ends the message
# anyway. RSET and QUIT are listed in RFC 3030 4.3 that way, so neither is the
# missing-LAST anomaly. After the RSET the sender starts a new message, which
# must get its own transaction and be inspected.
from scapy.all import Ether, IP, TCP, Raw, wrpcap

CHUNK = 20  # octets, delivered in full, without a closing LAST

pkts = []


class Flow:
    def __init__(self, sport):
        self.cseq = 1000
        self.sseq = 5000
        self.sport = sport

    def client(self, payload=None, flags="PA"):
        p = (
            Ether(src="00:01:02:03:04:05", dst="05:04:03:02:01:00")
            / IP(src="192.0.2.1", dst="192.0.2.2")
            / TCP(
                sport=self.sport, dport=25, flags=flags,
                seq=self.cseq, ack=self.sseq, window=65535,
            )
        )
        if payload is not None:
            p = p / Raw(load=payload.encode())
            self.cseq += len(payload)
        if "S" in flags or "F" in flags:
            self.cseq += 1
        pkts.append(p)

    def server(self, payload=None, flags="PA"):
        p = (
            Ether(src="05:04:03:02:01:00", dst="00:01:02:03:04:05")
            / IP(src="192.0.2.2", dst="192.0.2.1")
            / TCP(
                sport=25, dport=self.sport, flags=flags,
                seq=self.sseq, ack=self.cseq, window=65535,
            )
        )
        if payload is not None:
            p = p / Raw(load=payload.encode())
            self.sseq += len(payload)
        if "S" in flags or "F" in flags:
            self.sseq += 1
        pkts.append(p)


def envelope(f, mail_from, rcpt_to):
    f.client("MAIL FROM:<%s>\r\n" % mail_from)
    f.server("250 2.1.0 Ok\r\n")
    f.client(flags="A")
    f.client("RCPT TO:<%s>\r\n" % rcpt_to)
    f.server("250 2.1.5 Ok\r\n")
    f.client(flags="A")


def chunked_message(f, mail_from, rcpt_to):
    f.client(flags="S")
    f.server(flags="SA")
    f.client(flags="A")
    f.server("220 mail.example.com ESMTP\r\n")
    f.client(flags="A")
    f.client("EHLO client.example.com\r\n")
    f.server("250-mail.example.com\r\n250-8BITMIME\r\n250 CHUNKING\r\n")
    f.client(flags="A")
    envelope(f, mail_from, rcpt_to)
    f.client("BDAT %d\r\n" % CHUNK + "x" * CHUNK)
    f.server("250 2.0.0 Ok\r\n")
    f.client(flags="A")


# session 1: RSET drops the chunked message, then a new message is started
f = Flow(41414)
chunked_message(f, "alice@example.com", "bob@example.com")
f.client("RSET\r\n")
f.server("250 2.0.0 Ok\r\n")
f.client(flags="A")
envelope(f, "carol@example.com", "dave@example.com")
f.client("DATA\r\n")
f.server("354 End data with <CR><LF>.<CR><LF>\r\n")
f.client(flags="A")
f.client(
    "From: carol@example.com\r\n"
    "To: dave@example.com\r\n"
    "Subject: after the RSET\r\n"
    "\r\n"
    "The chunked message was dropped, this one must still be inspected.\r\n"
    ".\r\n"
)
f.server("250 2.0.0 Ok: queued as ABCDEF\r\n")
f.client(flags="A")
f.client("QUIT\r\n")
f.server("221 2.0.0 Bye\r\n")
f.client(flags="A")
f.client(flags="FA")
f.server(flags="FA")
f.client(flags="A")

# session 2: QUIT ends the session with a delivered, unclosed chunk behind it
f = Flow(41415)
chunked_message(f, "erin@example.com", "frank@example.com")
f.client("QUIT\r\n")
f.server("221 2.0.0 Bye\r\n")
f.client(flags="A")
f.client(flags="FA")
f.server(flags="FA")
f.client(flags="A")

# pin the timestamps: regenerating the capture must reproduce the committed bytes
for i, p in enumerate(pkts):
    p.time = 1_700_000_000 + i / 1000

wrpcap("input.pcap", pkts)
