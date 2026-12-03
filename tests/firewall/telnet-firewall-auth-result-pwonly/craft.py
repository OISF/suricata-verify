#!/usr/bin/env python3
"""Craft the password-only captures for this test.

  python3 craft.py <out-dir>

Writes telnet-fail.pcap: a device that asks only for a password, and
whose failure line ends its own packet. The result phase is evaluated for
the last transaction of the packet, so a failure line that shares its
packet with the next prompt leaves no alert for the failed exchange (the
drop is still applied): keeping them apart is what makes this a failed
login test.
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


FAIL = [
    ("s", b"\r\nUser Access Verification\r\n\r\nPassword: "),
    ("c", b"WRONG-PASSWORD-1\r\n"),
    ("s", b"\r\n% Bad passwords\r\n"),
    ("s", b"\r\nPassword: "),
    ("c", b"RIGHT-PASSWORD-2\r\n"),
    ("s", b"\r\nrouter>"),
]

wrpcap(os.path.join(sys.argv[1], "telnet-fail.pcap"), flow(FAIL, 40021))
