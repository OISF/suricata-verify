#!/usr/bin/env python
# A chunk declares 200 octets and 40 arrive; the sender then closes, so the
# message ends cut short at end of stream with the chunk never answered.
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


# the session up to a chunked transfer
client("MAIL FROM:<alice@example.com>\r\n")
server("250 2.1.0 Ok\r\n")
client(flags="A")
client("RCPT TO:<bob@example.com>\r\n")
server("250 2.1.5 Ok\r\n")
client(flags="A")

# 200 octets declared, 40 delivered, then the sender closes. The server never
# answers, so its reply cannot pull the parser out of data mode.
client("BDAT 200\r\n" + "z" * 40)
server(flags="A")

client(flags="FA")
server(flags="FA")
client(flags="A")

# pin the timestamps: regenerating the capture must reproduce the committed bytes
for i, p in enumerate(pkts):
    p.time = 1_700_000_000 + i / 1000

wrpcap("input.pcap", pkts)
