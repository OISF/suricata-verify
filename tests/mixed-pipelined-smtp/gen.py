#!/usr/bin/env python3
"""Generate an SMTP session with MAIL and RCPT pipelined in one TCP segment."""
from scapy.all import Ether, IP, TCP, Raw, wrpcap

packets = []
seq = [1000, 50000]

def send(side, flags, payload=b""):
    other = 1 - side
    ips = ("192.0.2.1", "192.0.2.2")
    macs = ("02:00:00:00:00:01", "02:00:00:00:00:02")
    ports = (40000, 25)
    p = Ether(src=macs[side], dst=macs[other]) / IP(src=ips[side], dst=ips[other]) / TCP(
        sport=ports[side], dport=ports[other], flags=flags, seq=seq[side],
        ack=0 if flags == "S" else seq[other], window=65535)
    if payload:
        p /= Raw(payload)
    packets.append(p)
    seq[side] += len(payload) + int("S" in flags or "F" in flags)

send(0, "S")
send(1, "SA")
send(0, "A")
send(1, "PA", b"220 example.org ESMTP\r\n")
send(0, "PA", b"EHLO client.example.org\r\n")
send(1, "PA", b"250-example.org\r\n250 PIPELINING\r\n")
send(0, "PA", b"MAIL FROM:<alice@example.org>\r\nRCPT TO:<bob@example.org>\r\n")
send(1, "PA", b"250 OK\r\n250 OK\r\n")
send(0, "PA", b"DATA\r\n")
send(1, "PA", b"354 send data\r\n")
send(0, "PA", b"Subject: test\r\n\r\nbody\r\n.\r\n")
send(1, "PA", b"250 queued\r\n")
send(0, "FA")
send(1, "FA")
send(0, "A")
for i, p in enumerate(packets):
    p.time = 1700000000 + i * 0.01
wrpcap("input.pcap", packets)
