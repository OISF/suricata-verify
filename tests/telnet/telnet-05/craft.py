#!/usr/bin/env python3
"""Craft the telnet max-tx overflow capture: with the telnet max-tx
limit set to 1, a completed login whose last server segment also
carries a re-login prompt. The prompt starts a new exchange that
overflows the limit; the dropped exchange is reported by the
too-many-transactions event on the retained transaction.

  python3 craft.py telnet.pcap
"""
import sys
from scapy.all import IP, TCP, Ether, wrpcap


def flow(server_chunks_after_pw, cport):
    cli, srv = "10.0.0.1", "10.0.0.2"
    pkts = []
    seq = {"c": 1000, "s": 5000}

    def add(src, sport, dst, dport, flags, s, a, payload=b""):
        pkts.append(Ether() / IP(src=src, dst=dst) /
                    TCP(sport=sport, dport=dport, flags=flags, seq=s, ack=a) / payload)

    add(cli, cport, srv, 23, "S", seq["c"], 0); seq["c"] += 1
    add(srv, 23, cli, cport, "SA", seq["s"], seq["c"]); seq["s"] += 1
    add(cli, cport, srv, 23, "A", seq["c"], seq["s"])
    steps = [("s", b"login: "), ("c", b"root\r\n"), ("s", b"root\r\nPassword: "), ("c", b"secret\r\n")]
    steps += [("s", x) for x in server_chunks_after_pw]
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


last = b"\r\nLast login: Mon Nov 17 10:00:00 2026\r\n"
wrpcap(sys.argv[1], flow([last + b"login: "], 40001))
