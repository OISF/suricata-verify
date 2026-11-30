#!/usr/bin/env python3
"""Craft input.pcap for Redmine #2257.

Timeline (capture seconds, tracked src 192.168.1.10 -> 10.0.0.5:22):

  0.0, 0.1, 0.2   3 SYNs. The 3rd crosses "count 2, seconds 1", so the
                  new_action is armed at t=0.2 and must hold for
                  "timeout" 20s, counted in whole seconds, ie to t=21.
  1.5, 2.0, 4, 8,    1 SYN each: past
  12, 16, 20 the "seconds" window but inside the
                  "timeout", so each must carry the new_action. Spacing
                  is > "seconds" so a lost timeout state cannot re-trip
                  the filter by itself.
  22.0            SYN after the timeout: plain match again.

Filler (non matching UDP) is interleaved at ~1000 packets per capture
second. The threshold store is pruned by flow-manager housekeeping only,
so capture time must not race ahead of it, or the entry simply survives
the whole file and the bug stays hidden.
"""
import sys
from scapy.all import Ether, IP, TCP, UDP, wrpcap

BASE = 1700000000
SRC, DST = "192.168.1.10", "10.0.0.5"
DENSITY = 1000  # filler packets per capture second
PROBES = (1.5, 2.0, 4.0, 8.0, 12.0, 16.0, 20.0)
SPAN = 23.0

pkts = []


def add(pkt, t):
    pkt.time = BASE + t
    pkts.append(pkt)


def syn(t, port):
    add(Ether() / IP(src=SRC, dst=DST, ttl=64) /
        TCP(sport=port, dport=22, seq=1000, flags="S"), t)


def filler(lo, hi):
    n = 0
    t = lo
    while t < hi:
        k = n % 8
        add(Ether() / IP(src="172.16.0.%d" % (1 + k), dst="10.0.0.9", ttl=64) /
            UDP(sport=5000 + k, dport=9999), t)
        t += 1.0 / DENSITY
        n += 1


for i, t in enumerate((0.0, 0.1, 0.2)):
    syn(t, 1000 + i)
for i, t in enumerate(PROBES):
    filler(0.4 if i == 0 else PROBES[i - 1] + 0.2, t)
    syn(t, 2000 + i)
filler(PROBES[-1] + 0.2, 22.0)
syn(22.0, 2100)  # past the timeout: new_action must be gone again
filler(22.2, SPAN)

pkts.sort(key=lambda p: p.time)
wrpcap(sys.argv[1] if len(sys.argv) > 1 else "input.pcap", pkts)
print("wrote %d packets" % len(pkts))
