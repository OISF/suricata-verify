#!/usr/bin/env python3
"""Craft the telnet transaction-limit capture. A successful login
followed by a pasted block of 4100 command lines, all in a handful
of client segments. max-tx counts open transactions: a burst of
completed lines allocates them without alerting (with max-tx set to
1 even). Only the retained-transaction ceiling (4096) drops the
exchanges, and that surfaces the too-many-transactions event on the
last retained transaction, once.

  python3 craft.py telnet.pcap
"""
import sys
from scapy.all import IP, TCP, Ether, wrpcap

CLI, SRV = "10.0.0.1", "10.0.0.2"
CP = 40001

pkts = []
seq = {"c": 1000, "s": 5000}


def add(src, sport, dst, dport, flags, s, a, payload=b""):
    pkts.append(Ether() / IP(src=src, dst=dst) /
                TCP(sport=sport, dport=dport, flags=flags, seq=s, ack=a) / payload)


def s2c(data):
    add(SRV, 23, CLI, CP, "PA", seq["s"], seq["c"], data)
    seq["s"] += len(data)
    add(CLI, CP, SRV, 23, "A", seq["c"], seq["s"])


def c2s(data):
    add(CLI, CP, SRV, 23, "PA", seq["c"], seq["s"], data)
    seq["c"] += len(data)
    add(SRV, 23, CLI, CP, "A", seq["s"], seq["c"])


add(CLI, CP, SRV, 23, "S", seq["c"], 0)
seq["c"] += 1
add(SRV, 23, CLI, CP, "SA", seq["s"], seq["c"])
seq["s"] += 1
add(CLI, CP, SRV, 23, "A", seq["c"], seq["s"])

s2c(b"login: ")
c2s(b"root\r\n")
s2c(b"Password: ")
c2s(b"secret\r\n")
s2c(b"Last login: Mon Nov 17 10:00:00 2026\r\n$ ")

# the pasted block: 4100 command lines in 40 segments, 4 KB at a
# time; the lines stream through a few parse rounds
burst = b"ls\r\n" * 4100
while burst:
    c2s(burst[:4096])
    burst = burst[4096:]

add(CLI, CP, SRV, 23, "FA", seq["c"], seq["s"])
seq["c"] += 1
add(SRV, 23, CLI, CP, "A", seq["s"], seq["c"])
add(SRV, 23, CLI, CP, "FA", seq["s"], seq["c"])
seq["s"] += 1
add(CLI, CP, SRV, 23, "A", seq["c"], seq["s"])

wrpcap(sys.argv[1], pkts)
