#!/usr/bin/env python3

# SIP over TCP: header values with UTF-8 characters and control characters
# escaped in a quoted-pair, each followed by a plain message on the same flow.

from scapy.all import *
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

CLIENT = "192.168.1.10"
SERVER = "192.168.1.20"
MAC = {CLIENT: "00:00:00:00:00:01", SERVER: "00:00:00:00:00:02"}
SPORT = 40001

packets = []
seq = {CLIENT: 1000, SERVER: 5000}


def pkt(src, flags, payload=b""):
    dst = SERVER if src == CLIENT else CLIENT
    sport, dport = (SPORT, 5060) if src == CLIENT else (5060, SPORT)
    packets.append(
        Ether(src=MAC[src], dst=MAC[dst])
        / IP(src=src, dst=dst)
        / TCP(sport=sport, dport=dport, flags=flags, seq=seq[src], ack=seq[dst] if "A" in flags else 0)
        / payload
    )
    seq[src] += len(payload) + (1 if "S" in flags else 0)


def send(src, payload):
    pkt(src, "PA", payload)
    pkt(SERVER if src == CLIENT else CLIENT, "A")


requests = [
    b"INVITE sip:bob@example.com SIP/2.0\r\n"
    b"Via: SIP/2.0/TCP 192.168.1.10:5060;branch=z9hG4bK1\r\n"
    b"From: \"J\xc3\xa9r\xc3\xb4me\\\x00\\\x01\\\x7f\" <sip:alice@example.com>;tag=1234\r\n"
    b"To: <sip:bob@example.com>\r\n"
    b"Call-ID: 1234567890@192.168.1.10\r\n"
    b"CSeq: 1 INVITE\r\n"
    b"User-Agent: Softphone/1.0 (note \\\x00 \\\x1f)\r\n"
    b"Subject: Caf\xc3\xa9 \xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e \xf0\x9f\x93\x9e\r\n"
    b"Content-Length: 0\r\n"
    b"\r\n",
    b"INVITE sip:bob@example.com SIP/2.0\r\n"
    b"Via: SIP/2.0/TCP 192.168.1.10:5060;branch=z9hG4bK2\r\n"
    b"From: <sip:alice@example.com>;tag=1234\r\n"
    b"To: <sip:bob@example.com>\r\n"
    b"Call-ID: 1234567890@192.168.1.10\r\n"
    b"CSeq: 2 INVITE\r\n"
    b"Content-Length: 0\r\n"
    b"\r\n",
]

responses = [
    b"SIP/2.0 200 OK\r\n"
    b"Via: SIP/2.0/TCP 192.168.1.10:5060;branch=z9hG4bK1\r\n"
    b"From: \"J\xc3\xa9r\xc3\xb4me\\\x00\\\x01\\\x7f\" <sip:alice@example.com>;tag=1234\r\n"
    b"To: \"B\xc3\xb6b\\\x07\" <sip:bob@example.com>;tag=5678\r\n"
    b"Call-ID: 1234567890@192.168.1.10\r\n"
    b"CSeq: 1 INVITE\r\n"
    b"Content-Length: 0\r\n"
    b"\r\n",
    b"SIP/2.0 200 OK\r\n"
    b"Via: SIP/2.0/TCP 192.168.1.10:5060;branch=z9hG4bK2\r\n"
    b"From: <sip:alice@example.com>;tag=1234\r\n"
    b"To: <sip:bob@example.com>;tag=5678\r\n"
    b"Call-ID: 1234567890@192.168.1.10\r\n"
    b"CSeq: 2 INVITE\r\n"
    b"Content-Length: 0\r\n"
    b"\r\n",
]

pkt(CLIENT, "S")
pkt(SERVER, "SA")
pkt(CLIENT, "A")
for request, response in zip(requests, responses):
    send(CLIENT, request)
    send(SERVER, response)

wrpcap("input.pcap", packets)
