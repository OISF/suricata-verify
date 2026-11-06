#!/usr/bin/env python
# Two chunks with a NOOP between them: RFC 5321 4.1.1.1 puts the command
# outside any mail transaction, so the LAST chunk closes the first message.
from scapy.all import *

client_mac = "00:01:02:03:04:05"
server_mac = "05:04:03:02:01:00"
client_ip = "192.0.2.1"
server_ip = "192.0.2.2"
sport = 41414
dport = 25

client_seq = 1000
server_seq = 5000

pkts = []


def client(payload=None, flags="PA"):
    global client_seq
    p = (
        Ether(src=client_mac, dst=server_mac)
        / IP(src=client_ip, dst=server_ip)
        / TCP(
            sport=sport,
            dport=dport,
            flags=flags,
            seq=client_seq,
            ack=server_seq,
            window=65535,
        )
    )
    if payload is not None:
        p = p / payload
        client_seq += len(payload)
    if "S" in flags or "F" in flags:
        client_seq += 1
    pkts.append(p)


def server(payload=None, flags="PA"):
    global server_seq
    p = (
        Ether(src=server_mac, dst=client_mac)
        / IP(src=server_ip, dst=client_ip)
        / TCP(
            sport=dport,
            dport=sport,
            flags=flags,
            seq=server_seq,
            ack=client_seq,
            window=65535,
        )
    )
    if payload is not None:
        p = p / payload
        server_seq += len(payload)
    if "S" in flags or "F" in flags:
        server_seq += 1
    pkts.append(p)


client(flags="S")
server(flags="SA")
client(flags="A")

server("220 mail.example.com ESMTP\r\n")
client(flags="A")
client("EHLO client.example.com\r\n")
server("250-mail.example.com\r\n" "250-8BITMIME\r\n" "250 CHUNKING\r\n")
client(flags="A")

# first message: two chunks with a state-neutral command in between. RFC 5321
# 4.1.1.1 allows NOOP at any time and leaves the mail transaction untouched, so
# it must not end the chunked message: the LAST chunk still belongs to message 1.
client("MAIL FROM:<alice@example.com>\r\n")
server("250 2.1.0 Ok\r\n")
client(flags="A")
client("RCPT TO:<bob@example.com>\r\n")
server("250 2.1.5 Ok\r\n")
client(flags="A")
client("BDAT 20\r\n" + "x" * 20)
server("250 2.0.0 Ok: 20 bytes\r\n")
client(flags="A")
client("NOOP\r\n")
server("250 2.0.0 Ok\r\n")
client(flags="A")
client("BDAT 20 LAST\r\n" + "y" * 20)
server("250 2.0.0 Ok: queued as ABCDEF\r\n")
client(flags="A")

# a second message, which must land in its own transaction
client("MAIL FROM:<carol@example.com>\r\n")
server("250 2.1.0 Ok\r\n")
client(flags="A")
client("RCPT TO:<dave@example.com>\r\n")
server("250 2.1.5 Ok\r\n")
client(flags="A")
client("DATA\r\n")
server("354 End data with <CR><LF>.<CR><LF>\r\n")
client(flags="A")
client(
    "From: carol@example.com\r\n"
    "To: dave@example.com\r\n"
    "Subject: after the neutral command\r\n"
    "\r\n"
    "The chunked message ended with its LAST chunk.\r\n"
    ".\r\n"
)
server("250 2.0.0 Ok: queued as 123456\r\n")
client(flags="A")

client("QUIT\r\n")
server("221 2.0.0 Bye\r\n")
client(flags="A")

client(flags="FA")
server(flags="FA")
client(flags="A")

# pin the timestamps: regenerating the capture must reproduce the committed bytes
for i, p in enumerate(pkts):
    p.time = 1_700_000_000 + i / 1000

wrpcap("input.pcap", pkts)
