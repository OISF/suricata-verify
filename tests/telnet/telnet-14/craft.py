#!/usr/bin/env python3
"""Craft the telnet login-then-disconnect capture: a successful login
whose last server line is the "Last login:" banner and the post-login
prompt, with no client line after it, then FIN. The exchange is still
open for the banner when the flow ends, so the record must keep the
success result instead of turning pending.

  python3 craft.py telnet.pcap
"""
import sys
from scapy.all import IP, TCP, Ether, wrpcap

CLI, SRV = "10.0.0.1", "10.0.0.2"
MAC = dict(src="00:00:00:00:00:01", dst="00:00:00:00:00:02")


def flow(cport):
    pkts = []
    seq = {"c": 1000, "s": 5000}

    def add(src, sport, dst, dport, flags, s, a, payload=b""):
        pkts.append(Ether(**MAC) / IP(src=src, dst=dst) /
                    TCP(sport=sport, dport=dport, flags=flags, seq=s, ack=a) / payload)

    add(CLI, cport, SRV, 23, "S", seq["c"], 0)
    seq["c"] += 1
    add(SRV, 23, CLI, cport, "SA", seq["s"], seq["c"])
    seq["s"] += 1
    add(CLI, cport, SRV, 23, "A", seq["c"], seq["s"])

    def send(d, data):
        if d == "s":
            add(SRV, 23, CLI, cport, "PA", seq["s"], seq["c"], data)
            seq["s"] += len(data)
            add(CLI, cport, SRV, 23, "A", seq["c"], seq["s"])
        else:
            add(CLI, cport, SRV, 23, "PA", seq["c"], seq["s"], data)
            seq["c"] += len(data)
            add(SRV, 23, CLI, cport, "A", seq["s"], seq["c"])

    send("s", b"login: ")
    send("c", b"root\r\n")
    send("s", b"Password: ")
    send("c", b"secret\r\n")
    # the banner and the prompt, then the client disconnects: no
    # command line ever arrives
    send("s", b"Last login: Mon Nov 17 10:00:00 2026\r\n$ ")

    add(CLI, cport, SRV, 23, "FA", seq["c"], seq["s"])
    seq["c"] += 1
    add(SRV, 23, CLI, cport, "FA", seq["s"], seq["c"])
    seq["s"] += 1
    add(CLI, cport, SRV, 23, "A", seq["c"], seq["s"])
    return pkts


wrpcap(sys.argv[1], flow(40003))
