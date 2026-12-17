#!/usr/bin/env python3
"""A post-auth command line of exactly max-line-length bytes, with its CR LF

  python3 craft.py <pcap>
"""
import sys
from scapy.all import IP, TCP, Ether, wrpcap

CLI, SRV = "10.0.0.1", "10.0.0.2"

pkts = []
seq = {"c": 1000, "s": 5000}


def add(src, sport, dst, dport, flags, s, a, payload=b""):
    pkts.append(Ether() / IP(src=src, dst=dst) /
                TCP(sport=sport, dport=dport, flags=flags, seq=s, ack=a) / payload)


def s2c(data):
    add(SRV, 23, CLI, 40014, "PA", seq["s"], seq["c"], data)
    seq["s"] += len(data)
    add(CLI, 40014, SRV, 23, "A", seq["c"], seq["s"])


def c2s(data):
    add(CLI, 40014, SRV, 23, "PA", seq["c"], seq["s"], data)
    seq["c"] += len(data)
    add(SRV, 23, CLI, 40014, "A", seq["s"], seq["c"])


add(CLI, 40014, SRV, 23, "S", seq["c"] - 1, 0)
add(SRV, 23, CLI, 40014, "SA", seq["s"] - 1, seq["c"])
add(CLI, 40014, SRV, 23, "A", seq["c"], seq["s"])

s2c(b"login: ")
c2s(b"alice\r\n")
s2c(b"Password: ")
c2s(b"secret\r\n")
s2c(b"Last login: Fri Dec 11 09:00:00 on pts/0\r\n$ ")
c2s(b"id\r\n")
s2c(b"uid=0(root)\r\n$ ")
c2s(b"echo " + b"A" * 4091)
c2s(b"\r\n")
s2c(b"AAA\r\n$ ")

add(CLI, 40014, SRV, 23, "FA", seq["c"], seq["s"])
seq["c"] += 1
add(SRV, 23, CLI, 40014, "A", seq["s"], seq["c"])
add(SRV, 23, CLI, 40014, "FA", seq["s"], seq["c"])
wrpcap(sys.argv[1], pkts)
