#!/usr/bin/env python3
"""Craft the no-Last-login telnet exchange for tests/telnet/telnet-08.

  python3 craft.py <out-dir>

Writes telnet.pcap: a "login: " exchange that succeeds on a device
that prints no "Last login:" line (BusyBox-style "# " prompt); the
parser never sees a success line, so the exchange stays pending.
The client then runs shell commands and answers an in-session
"Password: " prompt; none of that session content is part of the
login exchange.
"""
import os
import sys
from scapy.all import IP, TCP, Ether, wrpcap


def flow(steps, cport):
    cli, srv = "10.0.0.1", "10.0.0.2"
    pkts = []
    seq = {"c": 1000, "s": 5000}

    def add(src, sport, dst, dport, flags, s, a, payload=b""):
        pkts.append(Ether() / IP(src=src, dst=dst) /
                    TCP(sport=sport, dport=dport, flags=flags, seq=s, ack=a) / payload)

    add(cli, cport, srv, 23, "S", seq["c"], 0); seq["c"] += 1
    add(srv, 23, cli, cport, "SA", seq["s"], seq["c"]); seq["s"] += 1
    add(cli, cport, srv, 23, "A", seq["c"], seq["s"])
    for d, data in steps:
        if d == "s":
            add(srv, 23, cli, cport, "PA", seq["s"], seq["c"], data); seq["s"] += len(data)
            add(cli, cport, srv, 23, "A", seq["c"], seq["s"])
        else:
            add(cli, cport, srv, 23, "PA", seq["c"], seq["s"], data); seq["c"] += len(data)
            add(srv, 23, cli, cport, "A", seq["s"], seq["c"])
    add(cli, cport, srv, 23, "FA", seq["c"], seq["s"]); seq["c"] += 1
    add(srv, 23, cli, cport, "FA", seq["s"], seq["c"]); seq["s"] += 1
    add(cli, cport, srv, 23, "A", seq["c"], seq["s"])
    return pkts


no_lastlogin = [
    ("s", b"login: "),
    ("c", b"admin\r\n"),
    ("s", b"admin\r\nPassword: "),
    ("c", b"LOGIN-PASSWORD-1\r\n"),
    ("s", b"\r\n\r\nBusyBox v1.36.1 built-in shell (ash)\r\n\r\n# "),
    ("c", b"id\r\n"),
    ("s", b"id\r\nuid=0(root) gid=0(root)\r\n# "),
    ("c", b"su backup\r\n"),
    ("s", b"su backup\r\nPassword: "),
    ("c", b"SESSION-PASSWORD-2\r\n"),
    ("s", b"\r\n$ "),
]

wrpcap(os.path.join(sys.argv[1], "telnet.pcap"), flow(no_lastlogin, 40016))
