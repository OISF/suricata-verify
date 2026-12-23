#!/usr/bin/env python3

# SIP call over TCP (or UDP with --udp) where the callee ends the call
# with BYE, then calls back with SDP.

import sys

from scapy.all import *
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether

CLIENT = "192.168.1.10"
SERVER = "192.168.1.20"
MAC = {CLIENT: "00:00:00:00:00:01", SERVER: "00:00:00:00:00:02"}

UDP_MODE = "--udp" in sys.argv
TRANSPORT = "UDP" if UDP_MODE else "TCP"

packets = []

cseq, sseq = 1000, 5000


def send(src, dst, sport, dport, data, client):
    global cseq, sseq
    if UDP_MODE:
        packets.append(Ether(src=MAC[src], dst=MAC[dst]) / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / data)
        return
    seq, ack = (cseq, sseq) if client else (sseq, cseq)
    packets.append(Ether(src=MAC[src], dst=MAC[dst]) / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="PA", seq=seq, ack=ack) / data)
    if client:
        cseq += len(data)
    else:
        sseq += len(data)
    packets.append(
        Ether(src=MAC[dst], dst=MAC[src]) / IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="A", seq=ack, ack=seq + len(data))
    )


def client(data):
    send(CLIENT, SERVER, 40001, 5060, data, True)


def server(data):
    send(SERVER, CLIENT, 5060, 40001, data, False)


def message(first_line, cseq):
    return (
        "%s\r\n"
        "Via: SIP/2.0/%s 192.168.1.10:5060;branch=z9hG4bK%d\r\n"
        "From: <sip:alice@example.com>;tag=1234\r\n"
        "To: <sip:bob@example.com>;tag=5678\r\n"
        "Call-ID: 1234567890@192.168.1.10\r\n"
        "CSeq: %s\r\n"
        "User-Agent: direction-test\r\n"
        "Content-Type: application/octet-stream\r\n"
        "Content-Length: 0\r\n"
        "\r\n" % (first_line, TRANSPORT, int(cseq.split()[0]), cseq)
    ).encode()



def callback_message(first_line, cseq, sdp_name):
    # second call on the same connection, from the callee, with SDP
    body = (
        "v=0\r\n"
        "o=bob 1 1 IN IP4 192.168.1.20\r\n"
        "s=%s\r\n"
        "c=IN IP4 192.168.1.20\r\n"
        "t=0 0\r\n"
        "m=audio 49170 RTP/AVP 0\r\n" % sdp_name
    )
    return (
        "%s\r\n"
        "Via: SIP/2.0/%s 192.168.1.20:5060;branch=z9hG4bK%d\r\n"
        "From: <sip:bob@example.com>;tag=8765\r\n"
        "To: <sip:alice@example.com>;tag=4321\r\n"
        "Call-ID: 0987654321@192.168.1.20\r\n"
        "CSeq: %s\r\n"
        "Content-Type: application/sdp\r\n"
        "Content-Length: %d\r\n"
        "\r\n"
        "%s" % (first_line, TRANSPORT, int(cseq.split()[0]), cseq, len(body), body)
    ).encode()

if not UDP_MODE:
    packets.append(Ether(src=MAC[CLIENT], dst=MAC[SERVER]) / IP(src=CLIENT, dst=SERVER) / TCP(sport=40001, dport=5060, flags="S", seq=cseq))
    packets.append(Ether(src=MAC[SERVER], dst=MAC[CLIENT]) / IP(src=SERVER, dst=CLIENT) / TCP(sport=5060, dport=40001, flags="SA", seq=sseq, ack=cseq + 1))
    cseq += 1
    sseq += 1
    packets.append(Ether(src=MAC[CLIENT], dst=MAC[SERVER]) / IP(src=CLIENT, dst=SERVER) / TCP(sport=40001, dport=5060, flags="A", seq=cseq, ack=sseq))


client(message("INVITE sip:bob@example.com SIP/2.0", "1 INVITE"))
server(message("SIP/2.0 200 OK", "1 INVITE"))
client(message("ACK sip:bob@example.com SIP/2.0", "1 ACK"))
# the callee hangs up
server(message(f"BYE sip:alice@192.168.1.10:40001;transport={TRANSPORT.lower()} SIP/2.0", "2 BYE"))
client(message("SIP/2.0 200 OK", "2 BYE"))
# the callee calls back, with SDP in its request and in the answer
server(callback_message(f"INVITE sip:192.168.1.10:40001;transport={TRANSPORT.lower()} SIP/2.0", "1 INVITE", "offer"))
client(callback_message("SIP/2.0 200 OK", "1 INVITE", "answer"))

wrpcap("input.pcap", packets)
