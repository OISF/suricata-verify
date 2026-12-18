#!/usr/bin/env python3
"""Write input.pcap: an RFB 3.8 VNC-auth handshake that fails with a long
reason.

The FailureReason claims 10000 bytes, more than the default rfb
max-string-len of 4096, and arrives in 1400 byte segments: HEADMARK at its
start, TAILMARK 8008 bytes in, past the cut. Every data segment is ACKed by
the peer.
"""
import struct

from scapy.all import IP, TCP, Ether, wrpcap

CLI, SRV, CPORT, SPORT = "10.0.0.1", "10.0.0.2", 40000, 5900
CMAC, SMAC = "02:00:00:00:00:01", "02:00:00:00:00:02"


def u32(v):
    return struct.pack(">I", v)


def reason(text):
    return u32(len(text)) + text


LONG = b"HEADMARK" + b"A" * 8000 + b"TAILMARK" + b"B" * 1984
FAIL = u32(1) + reason(LONG)
STEPS = [
    ("s", b"RFB 003.008\n"), ("c", b"RFB 003.008\n"),
    ("s", b"\x01\x02"), ("c", b"\x02"),
    ("s", bytes(range(0x40, 0x50))), ("c", bytes(range(0x60, 0x70))),
] + [("s", FAIL[i:i + 1400]) for i in range(0, len(FAIL), 1400)]


def main():
    pkts, t = [], [1700000000.0]
    seq = {"c": 1000, "s": 5000}

    def mk(d, flags, data=b""):
        t[0] += 0.001
        o = "s" if d == "c" else "c"
        src, dst, sp, dp = (CLI, SRV, CPORT, SPORT) if d == "c" else (SRV, CLI, SPORT, CPORT)
        ms, md = (CMAC, SMAC) if d == "c" else (SMAC, CMAC)
        p = Ether(src=ms, dst=md) / IP(src=src, dst=dst) / TCP(
            sport=sp, dport=dp, seq=seq[d], ack=seq[o] if "A" in flags else 0,
            flags=flags, window=65535) / data
        p.time = t[0]
        return p

    pkts.append(mk("c", "S"))
    seq["c"] += 1
    pkts.append(mk("s", "SA"))
    seq["s"] += 1
    pkts.append(mk("c", "A"))
    for d, data in STEPS:
        o = "s" if d == "c" else "c"
        pkts.append(mk(d, "PA", data))
        seq[d] += len(data)
        pkts.append(mk(o, "A"))
    pkts.append(mk("s", "FA"))
    seq["s"] += 1
    pkts.append(mk("c", "FA"))
    seq["c"] += 1
    pkts.append(mk("s", "A"))
    wrpcap("input.pcap", pkts)


if __name__ == "__main__":
    main()
