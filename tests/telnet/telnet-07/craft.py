#!/usr/bin/env python3
"""Craft the telnet unlisted-password-prompt exchange for
tests/telnet/telnet-07.

  python3 craft.py <out-dir>

Writes telnet.pcap: the server asks only for a password with a
prompt the parser does not list ("Enter password: "), as a device
with a line password does: a wrong password, a re-prompt, a right
password, then the device prompt.

The password lines must never be stored as the login name of the
exchange.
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


other_prompt = [
    ("s", b"\r\nUser Access Verification\r\n\r\nEnter password: "),
    ("c", b"WRONG-PASSWORD-4\r\n"),
    ("s", b"\r\n% Bad passwords\r\n\r\nEnter password: "),
    ("c", b"RIGHT-PASSWORD-5\r\n"),
    ("s", b"\r\nrouter>"),
]

wrpcap(os.path.join(sys.argv[1], "telnet.pcap"), flow(other_prompt, 40014))
