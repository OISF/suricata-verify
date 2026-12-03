#!/usr/bin/env python3
"""Craft the one-byte-per-segment login for this test.

  python3 craft.py <pcap>

The exchange of tests/telnet/telnet-14 sent one byte per segment, in both
directions. The login prompt is then split at its colon, and the blank
that decides it lands in the next segment: how the segments fall cannot
change what the parser recognises, so the record must carry the password
prompt line just as it does in line mode.
"""
import sys
from scapy.all import IP, TCP, Ether, wrpcap

CLI, SRV = "10.0.0.1", "10.0.0.2"

pkts = []
seq = {"c": 1000, "s": 5000}


def add(src, sport, dst, dport, flags, s, a, payload=b""):
    pkts.append(Ether() / IP(src=src, dst=dst) /
                TCP(sport=sport, dport=dport, flags=flags, seq=s, ack=a) / payload)


def send(direction, data):
    """One segment per byte, each acknowledged by the peer."""
    for i in range(len(data)):
        b = data[i:i + 1]
        if direction == "s":
            add(SRV, 23, CLI, 40013, "PA", seq["s"], seq["c"], b)
            seq["s"] += 1
            add(CLI, 40013, SRV, 23, "A", seq["c"], seq["s"])
        else:
            add(CLI, 40013, SRV, 23, "PA", seq["c"], seq["s"], b)
            seq["c"] += 1
            add(SRV, 23, CLI, 40013, "A", seq["s"], seq["c"])


add(CLI, 40013, SRV, 23, "S", seq["c"], 0)
seq["c"] += 1
add(SRV, 23, CLI, 40013, "SA", seq["s"], seq["c"])
seq["s"] += 1
add(CLI, 40013, SRV, 23, "A", seq["c"], seq["s"])

send("s", b"login: ")
send("c", b"root\r\n")
send("s", b"Password: ")
send("c", b"secret\r\n")
send("s", b"Last login: Mon Nov 17 10:00:00 2026\r\n$ ")

add(CLI, 40013, SRV, 23, "FA", seq["c"], seq["s"])
seq["c"] += 1
add(SRV, 23, CLI, 40013, "FA", seq["s"], seq["c"])
seq["s"] += 1
add(CLI, 40013, SRV, 23, "A", seq["c"], seq["s"])

wrpcap(sys.argv[1], pkts)
