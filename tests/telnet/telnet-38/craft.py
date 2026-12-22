"""A retry as another user is a record of its own

alice fails (the Cisco wording prints `% Login invalid`) and bob
succeeds: two names, two attempts. alice is logged as a failure and
bob as the success, never one record under the first name.

  python3 craft.py telnet.pcap   # regenerates the capture
"""

import sys
from scapy.all import IP, TCP, Ether, wrpcap

CLI, SRV = "10.0.0.1", "10.0.0.2"
CP = 40006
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
s2c(b"login: ")
c2s(b"alice\r\n")
s2c(b"Password: ")
c2s(b"bad\r\n")
s2c(b"\r\n% Login invalid\r\n\r\n\r\nlogin: ")
c2s(b"bob\r\n")
s2c(b"Password: ")
c2s(b"good\r\n")
s2c(b"Last login: Mon Nov 17 10:00:00 2026\r\n")
s2c(b"$ ")
c2s(b"id\r\n")
s2c(b"uid=0(root)\r\n$ ")
c2s(b"exit\r\n")
finish()
wrpcap(sys.argv[1], pkts)
