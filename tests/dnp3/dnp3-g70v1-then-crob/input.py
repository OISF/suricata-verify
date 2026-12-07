#!/usr/bin/env python3
"""Generate input.pcap: a DNP3 DIRECT_OPERATE with a 70:1 file object
followed by a 12:1 CROB in the same application fragment.

The file object carries one 4 byte, length prefixed, data block. A g70v1
decoder that keeps reading blocks until the end of the fragment eats the
CROB object as data.
"""
import os
import struct
import sys

from scapy.all import Ether, IP, TCP, Raw, wrpcap

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "input.pcap")

CLIENT, SERVER = "10.0.0.1", "10.0.0.2"
SPORT, DPORT = 40000, 20000
C_MAC, S_MAC = "00:00:00:00:00:01", "00:00:00:00:00:02"


def crc_dnp(data):
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 1 else crc >> 1
    return struct.pack("<H", (~crc) & 0xFFFF)


def link_frame(user, master=True, dst=1, src=2):
    ctrl = 0xC4 if master else 0x44
    hdr = b"\x05\x64" + bytes([5 + len(user), ctrl]) + struct.pack("<HH", dst, src)
    out = hdr + crc_dnp(hdr)
    for i in range(0, len(user), 16):
        blk = user[i:i + 16]
        out += blk + crc_dnp(blk)
    return out


def app(fc, objects, seq=1, response=False):
    a = bytes([0xC0 | (seq & 0x0F), fc])
    if response:
        a += b"\x00\x00"  # IIN
    return bytes([0xC0 | (seq & 0x3F)]) + a + objects


def g70v1(fname=b"x.txt", data=b"ABCD"):
    # Qualifier 0x1b: 1 octet index prefix, 1 octet object count.
    o = bytes([0])  # index
    o += struct.pack("<HBBHHI", len(fname), 1, 0, 0, 0, len(data))
    o += b"\x00" * 6  # created
    o += struct.pack("<HIIIBB", 1, 0, 0, 0, 3, 0)  # permissions, ids, function, status
    o += fname
    o += struct.pack("<H", len(data)) + data
    return o


def crob():
    # Qualifier 0x28: 2 octet index prefix, 2 octet object count.
    return bytes([12, 1, 0x28]) + struct.pack("<H", 1) + struct.pack("<H", 0) + \
        bytes([0x01, 1]) + struct.pack("<II", 100, 100) + b"\x00"


def session(payload):
    cseq, sseq = 1000, 5000
    c2s = Ether(src=C_MAC, dst=S_MAC) / IP(src=CLIENT, dst=SERVER)
    s2c = Ether(src=S_MAC, dst=C_MAC) / IP(src=SERVER, dst=CLIENT)
    pkts = [
        c2s / TCP(sport=SPORT, dport=DPORT, flags="S", seq=cseq),
        s2c / TCP(sport=DPORT, dport=SPORT, flags="SA", seq=sseq, ack=cseq + 1),
        c2s / TCP(sport=SPORT, dport=DPORT, flags="A", seq=cseq + 1, ack=sseq + 1),
        c2s / TCP(sport=SPORT, dport=DPORT, flags="PA", seq=cseq + 1, ack=sseq + 1) / Raw(payload),
        s2c / TCP(sport=DPORT, dport=SPORT, flags="A", seq=sseq + 1, ack=cseq + 1 + len(payload)),
    ]
    return pkts


def main():
    objects = bytes([70, 1, 0x1B, 1]) + g70v1() + crob()
    pkt = link_frame(app(5, objects))  # DIRECT_OPERATE
    wrpcap(OUT, session(pkt))
    print("wrote", OUT)


if __name__ == "__main__":
    sys.exit(main())
