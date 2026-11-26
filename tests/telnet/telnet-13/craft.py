#!/usr/bin/env python3
"""Craft the telnet excerpt cap capture: a login exchange, then one
command whose output fills the 8 KiB per-direction record buffer. The
excerpt stops inside a line, so the record carries "truncated" while
response_len keeps the whole span length.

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
    send("s", b"Last login: Mon Nov 17 10:00:00 2026\r\n")
    send("c", b"cat big\r\n")
    # 391 lines of 20 bytes, CR LF each: 8602 bytes, more than the
    # 8192-byte buffer
    lines = [b"line-%03d-%s\r\n" % (i, b"x" * 11) for i in range(391)]
    for off in range(0, len(lines), 40):
        send("s", b"".join(lines[off:off + 40]))
    send("c", b"exit\r\n")
    send("s", b"logout\r\n")

    add(CLI, cport, SRV, 23, "FA", seq["c"], seq["s"])
    seq["c"] += 1
    add(SRV, 23, CLI, cport, "FA", seq["s"], seq["c"])
    seq["s"] += 1
    add(CLI, cport, SRV, 23, "A", seq["c"], seq["s"])
    return pkts


wrpcap(sys.argv[1], flow(40002))
