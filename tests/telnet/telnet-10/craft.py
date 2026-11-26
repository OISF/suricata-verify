#!/usr/bin/env python3
"""Telnet login in character mode (server WILL ECHO) where the client ends lines with CR NUL
(RFC 854's bare CR; BSD telnet's character-mode Enter): keystrokes one per segment, echoed
by the server, Enter sent as CR NUL.

Server: banner, "login: ", "Password: ", "Last login: ..." then "$ ", id, exit.
Usage: craft.py <outdir>
"""
import os, sys
from scapy.all import IP, TCP, Ether, Raw, PcapWriter

C, S, CP, SP = "10.0.0.1", "10.0.0.2", 40019, 23
IAC, WILL, DO, ECHO, SGA = 0xff, 0xfb, 0xfd, 0x01, 0x03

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
    def cli_line(text, echo=True):
        for ch in text:
            tcp("c", "PA", bytes([ch]))
            if echo:
                srv(bytes([ch]))
            else:
                tcp("s", "A")
        tcp("c", "PA", b"\r\x00")
        srv(b"\r\n")
    tcp("c", "S"); tcp("s", "SA"); tcp("c", "A")
    srv(bytes([IAC, WILL, ECHO, IAC, WILL, SGA]))
    tcp("c", "PA", bytes([IAC, DO, ECHO, IAC, DO, SGA])); tcp("s", "A")
    srv(b"\r\nUbuntu 24.04 LTS\r\n")
    srv(b"login: ")
    cli_line(b"root")
    srv(b"Password: ")
    cli_line(b"secret", echo=False)
    srv(b"Last login: Mon Nov 17 10:00:00 2026 from 10.0.0.9\r\n")
    srv(b"$ ")
    cli_line(b"id")
    srv(b"uid=0(root) gid=0(root) groups=0(root)\r\n$ ")
    cli_line(b"exit")
    srv(b"logout\r\n")
    tcp("c", "FA"); tcp("s", "FA"); tcp("c", "A")
    w.close()

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
session(os.path.join(out, "telnet.pcap"))
