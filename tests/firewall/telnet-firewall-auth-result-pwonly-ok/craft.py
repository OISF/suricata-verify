#!/usr/bin/env python3
"""Craft the successful password-only capture for this test.

  python3 craft.py <out-dir>

Writes telnet-ok.pcap: a password-only device whose login succeeds, so
the keyword reads "success" at the result phase of an exchange that never
had a login name.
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


OK = [
    ("s", b"\r\nUser Access Verification\r\n\r\nPassword: "),
    ("c", b"RIGHT-PASSWORD\r\n"),
    ("s", b"\r\nLast login: Mon Nov 17 10:00:00 2026\r\n"),
    ("c", b"show version\r\n"),
    ("s", b"Cisco IOS Software\r\nrouter>"),
]

wrpcap(os.path.join(sys.argv[1], "telnet-ok.pcap"), flow(OK, 40022))
