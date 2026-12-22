"""A cut caret echo is still the echo

The comparison looks at 64 characters; the `^A` rendering makes
the echo one longer than the raw name. Both sides cut the same
way, so a long name echoing in caret notation stays an echo and
the failed login stays a failure.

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
c2s(b"Last login: x" + b"y" * 50 + b"\x01" + b"\r\n")
s2c(b"Last login: x" + b"y" * 50 + b"^A" + b"\r\n")
s2c(b"Password: ")
c2s(b"hunter2\r\n")
s2c(b"Login incorrect\r\n")
c2s(b"exit\r\n")
finish()
wrpcap(sys.argv[1], pkts)
