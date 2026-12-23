#!/usr/bin/env python3
"""A server that never prints a result line: no `Last login:`, no
rejection. The failure markers are only consulted in the bounded
window after the password; when the window elapses without one, the
parser does not invent an outcome: the login stays pending and the
typed lines are frames, not commands.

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


def s2c(d):
    add(SRV, 23, CLI, CP, "PA", seq["s"], seq["c"], d)
    seq["s"] += len(d)
    add(CLI, CP, SRV, 23, "A", seq["c"], seq["s"])


def c2s(d):
    add(CLI, CP, SRV, 23, "PA", seq["c"], seq["s"], d)
    seq["c"] += len(d)
    add(SRV, 23, CLI, CP, "A", seq["s"], seq["c"])


def handshake():
    add(CLI, CP, SRV, 23, "S", seq["c"], 0)
    seq["c"] += 1
    add(SRV, 23, CLI, CP, "SA", seq["s"], seq["c"])
    seq["s"] += 1
    add(CLI, CP, SRV, 23, "A", seq["c"], seq["s"])


def finish():
    add(CLI, CP, SRV, 23, "FA", seq["c"], seq["s"])
    seq["c"] += 1
    add(SRV, 23, CLI, CP, "A", seq["s"], seq["c"])
    add(SRV, 23, CLI, CP, "FA", seq["s"], seq["c"])
    seq["s"] += 1
    add(CLI, CP, SRV, 23, "A", seq["c"], seq["s"])


handshake()

s2c(b"host.example login: ")
c2s(b"ops\r\n")
s2c(b"Password: ")
c2s(b"letmein\r\n")
for i in range(13):
    s2c(("banner line %d\r\n" % i).encode())
c2s(b"df -h\r\n")
s2c(b"Filesystem  Size  Used Avail Use%\r\n/dev/sda1   30G  12G   17G  41%\r\n$ ")
finish()
wrpcap(sys.argv[1], pkts)
