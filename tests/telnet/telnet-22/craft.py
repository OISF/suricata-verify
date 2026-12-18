#!/usr/bin/env python3
"""A command that asks for a password with its own wording: sudo
prints `[sudo] password for user: `, not the exact `Password: `
shape. The answer must still be redacted from the eve log.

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
c2s(b"alice\r\n")
s2c(b"Password: ")
c2s(b"wonderland\r\n")
s2c(b"Last login: Thu Dec 17 09:00:00 2026\r\n$ ")
c2s(b"ls /root\r\n")
s2c(b"alice.txt\r\n$ ")
c2s(b"sudo cat /root/secret.txt\r\n")
s2c(b"[sudo] password for alice: ")
c2s(b"sudopass\r\n")
s2c(b"top secret\r\n$ ")
c2s(b"sudo -u bob cat /root/other.txt\r\n")
# the localized sudo prompt: no line end, a held flush decides it;
# a missed match would log the answer in clear
s2c("[sudo] Passwort f\xc3\xbcr bob: ".encode("latin-1") if False else "[sudo] Passwort für bob: ".encode("utf-8"))
c2s("geheimnisvoll\r\n".encode())
s2c(b"other secret\r\n$ ")
finish()
wrpcap(sys.argv[1], pkts)
