#!/usr/bin/env python3
"""The discard of a capped suboption finds its terminator even when
the IAC and the SE split across segments, and stops at its byte
option cap, released by its first line end: the commands after both are logged, in every delivery.
Run in IPS mode as telnet-29b.

  python3 craft.py telnet.pcap   # regenerates the capture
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

s2c(b"web01 login: ")
c2s(b"alice\r\n")
s2c(b"Password: ")
c2s(b"wonderland\r\n")
s2c(b"Last login: Wed Dec 17 09:00:00 2026\r\n")

c2s(b"ls\r\n")
s2c(b"file1\r\n$ ")

# the capped suboption ends on the lone IAC of its terminator: the
# SE arrives in the next segment, with the command after it
sb = b"\xff\xfa\x18\x00" + b"A" * 1100 + b"\xff"
c2s(sb)
c2s(b"\xf0uname -a\r\n")
s2c(b"Linux web01 6.6\r\n$ ")

# a big suboption past the cap: the discard consumes the payload
# as it arrives, up to the IAC SE wherever that lies; the command
# behind the terminator parses. The close is a byte-stream
# position, so any segment cut gives the same result
sb = b"\xff\xfa\x18\x00" + b"Z" * 4300 + b"\xff\xf0"
c2s(sb)
c2s(b"ping -c1 host\r\n")
s2c(b"PONG\r\n$ ")
finish()
wrpcap(sys.argv[1], pkts)
