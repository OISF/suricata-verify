#!/usr/bin/env python3
"""In-session password prompts in the CJK and Slavic sudo
translations, including the full-width colon shape of zh_CN: every
answer must come out redacted, whatever the prompt language.

  python3 craft.py telnet.pcap

"""
import sys
from scapy.all import IP, TCP, Ether, wrpcap

CLI, SRV = "10.0.0.1", "10.0.0.2"
CP = 40001
pkts = []
seq = {"c": 1000, "s": 5000}


def add(src, sport, dst, dport, flags, s, a, payload=b""):
    pkts.append(Ether() / IP(src=src, dst=dst) /
                TCP(sport=sport, dport=dport, flags=flags, seq=s, ack=a) / payload)


def s2c(d):
    add(SRV, 23, CLI, CP, "PA", seq["s"], seq["c"], d)
    seq["s"] += len(d)
    add(CLI, CP, SRV, 23, "A", seq["c"], seq["s"])


def c2s(d):
    add(CLI, CP, SRV, 23, "PA", seq["c"], seq["s"], d)
    seq["c"] += len(d)
    add(SRV, 23, CLI, CP, "A", seq["s"], seq["c"])


def handshake():
    add(CLI, CP, SRV, 23, "S", seq["c"], 0)
    seq["c"] += 1
    add(SRV, 23, CLI, CP, "SA", seq["s"], seq["c"])
    seq["s"] += 1
    add(CLI, CP, SRV, 23, "A", seq["c"], seq["s"])


def finish():
    add(CLI, CP, SRV, 23, "FA", seq["c"], seq["s"])
    seq["c"] += 1
    add(SRV, 23, CLI, CP, "A", seq["s"], seq["c"])
    add(SRV, 23, CLI, CP, "FA", seq["s"], seq["c"])
    seq["s"] += 1
    add(CLI, CP, SRV, 23, "A", seq["c"], seq["s"])


handshake()

s2c(b"login: ")
c2s(b"dave\r\n")
s2c(b"Password: ")
c2s(b"davepw\r\n")
s2c(b"Last login: Thu Dec 17 09:00:00 2026\r\n$ ")

# the sudo prompt strings as the translations ship them, one locale
# per command; zh_CN ends in the full-width colon U+FF1A
c2s(b"cat /a\r\n")
s2c(b"$ ")
c2s(b"sudo -k\r\n")
s2c(b"$ ")
c2s(b"sudo cat /a\r\n")
s2c("[sudo] dave 的密码：".encode())
c2s(b"zhpass\r\n")
s2c(b"a\r\n$ ")
c2s(b"sudo cat /b\r\n")
s2c("[sudo] dave のパスワード:".encode())
c2s(b"japass\r\n")
s2c(b"b\r\n$ ")
c2s(b"sudo cat /c\r\n")
s2c("[sudo] dave 암호: ".encode())
c2s(b"kopass\r\n")
s2c(b"c\r\n$ ")
c2s(b"sudo cat /d\r\n")
s2c("[sudo] hasło użytkownika dave: ".encode())
c2s(b"plpass\r\n")
s2c(b"d\r\n$ ")
finish()
wrpcap(sys.argv[1], pkts)
