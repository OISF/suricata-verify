#!/usr/bin/env python3
"""One Modbus/TCP flow with codes that have no name, to check that they are
logged with their value.

  tid 1  Read Coils                           (named, for protocol detection)
  tid 2  function 100, error with exception code 12
  tid 3  function 44, error with exception code 1
  tid 4  Diagnostics, subfunction 5, echoed
  tid 5  Diagnostics, subfunction 22, echoed
  tid 6  MEI, type 15, error with exception code 1

44, 12 and 22 are the values that the sawp crate gives to its own catch-all
names.
"""

from scapy.all import IP, TCP, Ether, Raw, wrpcap

CLIENT, SERVER = "10.0.0.1", "10.0.0.2"

# (transaction id, request, response), without the MBAP header
MESSAGES = (
    (1, bytes([1, 0, 0, 0, 8]), bytes([1, 1, 0xFF])),
    (2, bytes([100]), bytes([228, 12])),
    (3, bytes([44]), bytes([172, 1])),
    (4, bytes([8, 0, 5, 0, 0]), bytes([8, 0, 5, 0, 0])),
    (5, bytes([8, 0, 22, 0, 0]), bytes([8, 0, 22, 0, 0])),
    (6, bytes([43, 15]), bytes([171, 1])),
)


def mbap(tid, pdu):
    return bytes([tid >> 8, tid & 0xFF, 0, 0, (len(pdu) + 1) >> 8, (len(pdu) + 1) & 0xFF, 1]) + pdu


pkts = []
cs, ss = 1000, 5000


def c2s(flags, payload=b""):
    global cs
    p = Ether() / IP(src=CLIENT, dst=SERVER) / TCP(sport=40000, dport=502, flags=flags, seq=cs, ack=ss)
    pkts.append(p / Raw(payload) if payload else p)
    cs += len(payload) + (1 if flags in ("S", "FA") else 0)


def s2c(flags, payload=b""):
    global ss
    p = Ether() / IP(src=SERVER, dst=CLIENT) / TCP(sport=502, dport=40000, flags=flags, seq=ss, ack=cs)
    pkts.append(p / Raw(payload) if payload else p)
    ss += len(payload) + (1 if flags in ("SA", "FA") else 0)


c2s("S")
s2c("SA")
c2s("A")
for tid, request, response in MESSAGES:
    c2s("PA", mbap(tid, request))
    s2c("PA", mbap(tid, response))
    c2s("A")
c2s("FA")
s2c("FA")
c2s("A")
for i, p in enumerate(pkts):
    p.time = 1 + i * 0.01
wrpcap("input.pcap", pkts)
