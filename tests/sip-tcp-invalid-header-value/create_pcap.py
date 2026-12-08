#!/usr/bin/env python3

# A SIP request with invalid bytes in header values, followed by a valid
# request on the same TCP flow, and a response with a valid UTF-8 value.

from scapy.all import *
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

CLIENT = "192.168.1.10"
SERVER = "192.168.1.20"
MAC = {CLIENT: "00:00:00:00:00:01", SERVER: "00:00:00:00:00:02"}

packets = []


def session(sport, request_segments, response):
    cseq, sseq = 1000, 5000
    packets.append(Ether(src=MAC[CLIENT], dst=MAC[SERVER]) / IP(src=CLIENT, dst=SERVER) / TCP(sport=sport, dport=5060, flags="S", seq=cseq))
    packets.append(Ether(src=MAC[SERVER], dst=MAC[CLIENT]) / IP(src=SERVER, dst=CLIENT) / TCP(sport=5060, dport=sport, flags="SA", seq=sseq, ack=cseq + 1))
    cseq += 1
    sseq += 1
    packets.append(Ether(src=MAC[CLIENT], dst=MAC[SERVER]) / IP(src=CLIENT, dst=SERVER) / TCP(sport=sport, dport=5060, flags="A", seq=cseq, ack=sseq))
    for seg in request_segments:
        packets.append(Ether(src=MAC[CLIENT], dst=MAC[SERVER]) / IP(src=CLIENT, dst=SERVER) / TCP(sport=sport, dport=5060, flags="PA", seq=cseq, ack=sseq) / seg)
        cseq += len(seg)
        packets.append(Ether(src=MAC[SERVER], dst=MAC[CLIENT]) / IP(src=SERVER, dst=CLIENT) / TCP(sport=5060, dport=sport, flags="A", seq=sseq, ack=cseq))
    packets.append(Ether(src=MAC[SERVER], dst=MAC[CLIENT]) / IP(src=SERVER, dst=CLIENT) / TCP(sport=5060, dport=sport, flags="PA", seq=sseq, ack=cseq) / response)
    sseq += len(response)
    packets.append(Ether(src=MAC[CLIENT], dst=MAC[SERVER]) / IP(src=CLIENT, dst=SERVER) / TCP(sport=sport, dport=5060, flags="A", seq=cseq, ack=sseq))


# NUL byte in From, invalid UTF-8 in User-Agent
invalid_request = (
    b"REGISTER sip:example.com SIP/2.0\r\n"
    b"Via: SIP/2.0/TCP 192.168.1.10:5060;branch=z9hG4bK1\r\n"
    b"From: <sip:alice@example.com>\x00;tag=1234\r\n"
    b"To: <sip:alice@example.com>\r\n"
    b"Call-ID: 1234567890@192.168.1.10\r\n"
    b"CSeq: 1 REGISTER\r\n"
    b"User-Agent: \xff\xfeagent\r\n"
    b"Content-Length: 0\r\n"
    b"\r\n"
)

valid_request = (
    b"INVITE sip:bob@example.com SIP/2.0\r\n"
    b"Via: SIP/2.0/TCP 192.168.1.10:5060;branch=z9hG4bK2\r\n"
    b"From: <sip:alice@example.com>;tag=5678\r\n"
    b"To: <sip:bob@example.com>\r\n"
    b"Call-ID: 0987654321@192.168.1.10\r\n"
    b"CSeq: 2 INVITE\r\n"
    b"Content-Length: 0\r\n"
    b"\r\n"
)

# valid UTF-8 in a quoted display name: not an invalid header value
response = (
    "SIP/2.0 200 OK\r\n"
    "From: \"Müller\" <sip:alice@example.com>;tag=1234\r\n"
    "Call-ID: 1234567890@192.168.1.10\r\n"
    "Content-Length: 0\r\n"
    "\r\n"
).encode()

session(40001, [invalid_request + valid_request], response)

wrpcap("input.pcap", packets)
