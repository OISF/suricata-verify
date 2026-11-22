#!/usr/bin/env python3
"""MQTT session whose first PUBLISH has a remaining length of 128 or more, so
its fixed header is 3 bytes (control byte plus a 2-byte variable length
integer), followed by a short PUBLISH with a 2-byte header in the same packet.

The two header lengths are what the header and data frames are cut with, so one
capture pins both: the long message proves the varint is understood, the short
one in the same packet proves each message keeps its own bytes.

Writes input.pcap next to this script.
"""
import os
from scapy.all import IP, TCP, Ether, Raw, wrpcap

# client and server side of the crafted session
MAC = ("00:00:00:00:00:01", "00:00:00:00:00:02")

C, S, CP, SP = "10.0.0.1", "10.0.0.2", 40000, 1883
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
    # fixed mac addresses, so that regenerating the pcap gives the same bytes
    mac = MAC if c2s else MAC[::-1]
    p = Ether(src=mac[0], dst=mac[1]) / ip / t / (Raw(payload) if payload else b"")
    seq[who] += len(payload) + (1 if "S" in flags or "F" in flags else 0)
    pkts.append(p)


def varint(n):
    out = b""
    while True:
        b, n = n % 128, n // 128
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def publish(topic, payload):
    # QoS 0: topic string then payload, no packet id
    body = len(topic).to_bytes(2, "big") + topic + payload
    return bytes([0x30]) + varint(len(body)) + body


connect = bytes([0x10, 0x10]) + b"\x00\x04MQTT\x04\x02\x00\x3c\x00\x04abcd"
connack = bytes([0x20, 0x02, 0x00, 0x00])
long_pub = publish(b"t", b"A" * 199 + b"Z")  # remaining length 203 -> 30 cb 01
short_pub = publish(b"u", b"BC")  # remaining length 5 -> 30 05

tcp("c", "S")
tcp("s", "SA")
tcp("c", "A")
tcp("c", "PA", connect)
tcp("s", "PA", connack)
tcp("c", "PA", long_pub + short_pub)
tcp("s", "A")
tcp("c", "FA")
tcp("s", "FA")
tcp("c", "A")
for i, p in enumerate(pkts):
    p.time = 1700000000 + i * 0.01

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "input.pcap")
wrpcap(out, pkts)
print("long PUBLISH: %d bytes, header %s" % (len(long_pub), long_pub[:3].hex(" ")))
print("short PUBLISH: %d bytes, header %s" % (len(short_pub), short_pub[:2].hex(" ")))
