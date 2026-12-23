#!/usr/bin/env python3
"""gen.py: the same telnet session twice: whole lines (port 40001), and with CR and LF of some lines in different segments (40002)"""
from scapy.all import IP, TCP, Ether, Raw, wrpcap
pk = []; t = 1700000000.0
A = [(0, b"host login: "), (1, b"root\r\n"), (0, b"Password: "), (1, b"pw\r\n"), (0, b"\r\nLast login: Fri\r\n$ "), (1, b"id\r\n"), (0, b"uid=0(root)\r\n$ "),
     (1, b"cat x\r\n"), (0, b"line one\r\n"), (0, b"line two\r\nline three\r\n$ "), (1, b"w\r\n"), (0, b"none\r\n$ ")]
B = [(0, b"host login: "), (1, b"root\r\n"), (0, b"Password: "), (1, b"pw\r\n"), (0, b"\r\nLast login: Fri\r\n$ "), (1, b"id\r"), (0, b"uid=0(root)\r\n$ "),
     (1, b"\ncat x\r\n"), (0, b"line one\r"), (0, b"\nline two\r\nline three\r\n$ "), (1, b"w\r\n"), (0, b"none\r\n$ ")]
for port, seq in ((40001, A), (40002, B)):
    q = {1: 1001, 0: 5001}
    def put(c, fl, d=b"", s=None):
        global t
        p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / (IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=port, dport=23) if c else IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=23, dport=port))
        p[TCP].flags = fl; p[TCP].seq = q[c] if s is None else s; p[TCP].ack = 0 if fl == "S" else q[1 - c]; p[TCP].window = 65535
        t += .01; p = p / Raw(d) if d else p; p.time = t; pk.append(p); q[c] += len(d)
    put(1, "S", s=1000); put(0, "SA", s=5000); put(1, "A")
    for c, d in seq: put(c, "PA", d); put(1 - c, "A")
    put(1, "FA"); q[1] += 1; put(0, "FA"); q[0] += 1; put(1, "A")
wrpcap(__import__("sys").argv[1] if __import__("sys").argv[1:] else "split-crlf.pcap", pk)
