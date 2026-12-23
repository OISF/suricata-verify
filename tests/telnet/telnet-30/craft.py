#!/usr/bin/env python3
"""A never-closed suboption runs past the option cap: the discard
ends at a stream position and the commands from the next line end
on parse as data. telnet-31 delivers the identical bytes in small segments and
carries the identical checks: where a discard ends is a function of
the stream, not of the segmentation.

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
s2c(b"host login: ")
c2s(b"alice\r\n")
s2c(b"Password: ")
c2s(b"wonderland\r\n")
s2c(b"Last login: Thu Dec 18 09:00:00 UTC 2026\r\n")
s2c(b"alice@host:~$ ")
c2s(b"echo before\r\n")
s2c(b"before\r\nalice@host:~$ ")
# a suboption that never gets its IAC SE: the server stays inside
# the suboption and runs none of the bytes behind it, and so does
# the log. telnet-31 delivers the identical bytes in small segments
# and carries the identical checks
sb = b"\xff\xfa\x18\x00" + b"Z" * 5000
c2s(sb)
for n in range(6):
    c2s(b"echo bulk%04d\r\n" % n)
c2s(b"echo after\r\n")
s2c(b"after\r\n$ ")
finish()
wrpcap(sys.argv[1], pkts)
