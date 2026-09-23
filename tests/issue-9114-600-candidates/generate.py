#!/usr/bin/env python3
"""Generate test.pcap and test.rules for the second issue-9114 reproducer.

Variant point: ~capacity-many candidates (600) are sufficient - the rule
count relative to buffer_type_id capacity is the multiplier, not 10k-rule
volume and not the flow: keyword shape. Request header block split over
two TCP segments; sid 1 matches the completed header block so a fixed
build produces a deterministic alert.

Usage: python3 generate.py
"""

import os
import subprocess

from scapy.all import IP, TCP, Ether, Raw, wrpcap

OUTDIR = os.path.dirname(os.path.abspath(__file__))
N_FILL = 599  # +1 matching rule = 600 candidates

CLIENT_IP, SERVER_IP = "10.1.1.10", "10.1.1.20"
CLIENT_PORT, SERVER_PORT = 40000, 80
CISN, SISN = 1000, 5000
CMAC, SMAC = "02:00:00:00:00:01", "02:00:00:00:00:02"


def build_pcap(path):
    pkt = []

    def c2s(seq, ack, flags, payload=b""):
        return (Ether(src=CMAC, dst=SMAC) / IP(src=CLIENT_IP, dst=SERVER_IP) /
                TCP(sport=CLIENT_PORT, dport=SERVER_PORT, flags=flags, seq=seq, ack=ack) /
                Raw(payload))

    def s2c(seq, ack, flags, payload=b""):
        return (Ether(src=SMAC, dst=CMAC) / IP(src=SERVER_IP, dst=CLIENT_IP) /
                TCP(sport=SERVER_PORT, dport=CLIENT_PORT, flags=flags, seq=seq, ack=ack) /
                Raw(payload))

    pkt.append(c2s(CISN, 0, "S"))
    pkt.append(s2c(SISN, CISN + 1, "SA"))
    pkt.append(c2s(CISN + 1, SISN + 1, "A"))
    seg1 = b"GET / HTTP/1.1\r\nHost: a\r\n"
    pkt.append(c2s(CISN + 1, SISN + 1, "PA", seg1))
    pkt.append(s2c(SISN + 1, CISN + 1 + len(seg1), "A"))
    seg2 = b"X-Pad: " + b"x" * 64 + b"\r\n\r\n"
    pkt.append(c2s(CISN + 1 + len(seg1), SISN + 1, "PA", seg2))
    resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    pkt.append(s2c(SISN + 1, CISN + 1 + len(seg1) + len(seg2), "PA", resp))
    pkt.append(c2s(CISN + 1 + len(seg1) + len(seg2), SISN + 1 + len(resp), "A"))
    pkt.append(c2s(CISN + 1 + len(seg1) + len(seg2), SISN + 1 + len(resp), "FA"))
    pkt.append(s2c(SISN + 1 + len(resp), CISN + 2 + len(seg1) + len(seg2), "FA"))
    pkt.append(c2s(CISN + 2 + len(seg1) + len(seg2), SISN + 2 + len(resp), "A"))

    wrpcap(path, pkt)


def build_rules(path, n_fill):
    sid = 1000000
    with open(path, "w") as f:
        f.write('alert http1 any any -> any any (msg:"issue-9114 http.header X-Pad present"; '
                'flow:to_server; http.header; pcre:"/X-Pad/"; sid:1; rev:1;)\n')
        for i in range(n_fill):
            f.write('alert http1 any any -> any any (msg:"candidates http.header %d"; '
                    'http.header; pcre:"/QQQ%d/"; sid:%d; rev:1;)\n' % (i, i, sid))
            sid += 1


def verify(path):
    try:
        out = subprocess.check_output(
            ["tshark", "-r", path, "-Y", "http", "-T", "fields", "-e",
             "http.request.method", "-e", "http.request.uri"],
            stderr=subprocess.STDOUT, timeout=60).decode(errors="replace")
        return "tshark http fields: %s" % out.split()
    except subprocess.CalledProcessError as e:
        return "tshark failed: %s" % e.output.decode(errors="replace")[:120]


if __name__ == "__main__":
    p = os.path.join(OUTDIR, "test.pcap")
    build_pcap(p)
    build_rules(os.path.join(OUTDIR, "test.rules"), N_FILL)
    print("pcap :", p)
    print("tshark:", verify(p))
