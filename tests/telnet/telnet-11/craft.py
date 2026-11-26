#!/usr/bin/env python3
"""Telnet login with a client line far over max-line-length.

After "login: " the client sends 5000 'A' bytes with no line end (in
1400-byte segments), then the server's "Password: " and the client's
"secret" line: the clipped line's tail (up to the line end of the next
line) is discarded.
Usage: craft.py <outdir>
"""
import os, sys
from scapy.all import IP, TCP, Ether, Raw, PcapWriter

C, S, CP, SP = "10.0.0.1", "10.0.0.2", 40020, 23

def session(path):
    seq = {"c": 1000, "s": 5000}
    w = PcapWriter(path, sync=False)
    t = [1700000000.0]
    def tcp(src, flags, payload=b""):
        c2s = src == "c"
        p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=C if c2s else S, dst=S if c2s else C) / \
            TCP(sport=CP if c2s else SP, dport=SP if c2s else CP, flags=flags, seq=seq[src], ack=seq["s" if c2s else "c"]) / \
            (Raw(payload) if payload else b"")
        seq[src] += len(payload) + (1 if ("S" in flags or "F" in flags) else 0)
        t[0] += 0.001
        p.time = t[0]
        w.write(p)
    def srv(b):
        tcp("s", "PA", b); tcp("c", "A")
    blob = b"A" * 5000
    tcp("c", "S"); tcp("s", "SA"); tcp("c", "A")
    srv(b"login: ")
    for i in range(0, len(blob), 1400):
        tcp("c", "PA", blob[i:i + 1400])
        tcp("s", "A")
    srv(b"Password: ")
    tcp("c", "PA", b"secret\r\n"); tcp("s", "A")
    tcp("c", "FA"); tcp("s", "FA"); tcp("c", "A")
    w.close()

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
session(os.path.join(out, "telnet.pcap"))
