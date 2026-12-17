#!/usr/bin/env python3
"""Generate input.pcap: a 66560-byte PE32 read over NFSv3 on TCP. A LOOKUP
names the file nfspe.exe, then READ replies of 32768 bytes carry it, the last
with eof set. The import table (KERNEL32.dll, WS2_32.dll) follows a 64 KB
.text section."""

import io
import struct

from scapy.all import IP, TCP, Raw, Ether


def build_pe(dll_names, text_size=0x10000, subsystem=3):
    """Return a PE32 (x86) with a .text section of text_size bytes followed by
    an .idata section whose import table lists dll_names."""
    PE_OFFSET = 64
    COFF_OFFSET = PE_OFFSET + 4
    OPT_OFFSET = COFF_OFFSET + 20
    OPT_SIZE = 224
    NUM_SECTIONS = 2
    SECT_HDR_OFFSET = OPT_OFFSET + OPT_SIZE
    FILE_ALIGN = 0x200
    SECTION_ALIGN = 0x1000
    headers = (SECT_HDR_OFFSET + NUM_SECTIONS * 40 + FILE_ALIGN - 1) & ~(FILE_ALIGN - 1)
    text_off, text_va = headers, SECTION_ALIGN
    idata_off = text_off + text_size
    idata_va = text_va + ((text_size + SECTION_ALIGN - 1) & ~(SECTION_ALIGN - 1))

    idt_size = (len(dll_names) + 1) * 20
    names = io.BytesIO()
    name_offs = []
    for n in dll_names:
        name_offs.append(idt_size + names.tell())
        names.write(n.encode() + b"\x00")
    idata = bytearray(idt_size) + names.getvalue()
    for i in range(len(dll_names)):
        struct.pack_into("<I", idata, i * 20 + 12, idata_va + name_offs[i])
    idata_raw = (len(idata) + FILE_ALIGN - 1) & ~(FILE_ALIGN - 1)

    buf = bytearray(idata_off + idata_raw)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 60, PE_OFFSET)
    buf[PE_OFFSET:PE_OFFSET + 4] = b"PE\x00\x00"
    struct.pack_into("<HH", buf, COFF_OFFSET, 0x014C, NUM_SECTIONS)
    struct.pack_into("<HH", buf, COFF_OFFSET + 16, OPT_SIZE, 0x0102)
    o = OPT_OFFSET
    struct.pack_into("<H", buf, o, 0x010B)
    struct.pack_into("<I", buf, o + 16, text_va)
    struct.pack_into("<III", buf, o + 28, 0x00400000, SECTION_ALIGN, FILE_ALIGN)
    struct.pack_into("<II", buf, o + 56, idata_va + SECTION_ALIGN, headers)
    struct.pack_into("<HH", buf, o + 68, subsystem, 0x8160)
    struct.pack_into("<I", buf, o + 92, 16)
    struct.pack_into("<II", buf, o + 96 + 8, idata_va, idt_size)

    def section(i, name, va, vsize, raw_off, raw_size, chars):
        b = SECT_HDR_OFFSET + i * 40
        buf[b:b + 8] = name.encode().ljust(8, b"\x00")
        struct.pack_into("<IIII", buf, b + 8, vsize, va, raw_size, raw_off)
        struct.pack_into("<I", buf, b + 36, chars)

    section(0, ".text", text_va, text_size, text_off, text_size, 0x60000020)
    section(1, ".idata", idata_va, len(idata), idata_off, idata_raw, 0xC0000040)
    buf[text_off:text_off + text_size] = b"\xCC" * text_size
    buf[idata_off:idata_off + len(idata)] = idata
    return bytes(buf)


def tcp_session(client, server, sport, dport, exchanges, seg=1400):
    """Build a TCP session. exchanges is a list of (from_client, payload)."""
    mc, ms = "00:11:22:33:44:01", "00:11:22:33:44:02"
    seq = {True: 1000, False: 5000}
    pkts = []

    def pkt(from_client, flags, payload=b""):
        src, dst = (client, server) if from_client else (server, client)
        sp, dp = (sport, dport) if from_client else (dport, sport)
        p = Ether(src=mc if from_client else ms, dst=ms if from_client else mc) / IP(
            src=src, dst=dst) / TCP(sport=sp, dport=dp, flags=flags,
                                    seq=seq[from_client], ack=seq[not from_client])
        if payload:
            p = p / Raw(load=payload)
        return p

    pkts.append(pkt(True, "S"))
    seq[True] += 1
    pkts.append(pkt(False, "SA"))
    seq[False] += 1
    pkts.append(pkt(True, "A"))
    for from_client, data in exchanges:
        for off in range(0, len(data), seg):
            chunk = data[off:off + seg]
            pkts.append(pkt(from_client, "PA", chunk))
            seq[from_client] += len(chunk)
            pkts.append(pkt(not from_client, "A"))
    for side in (False, True):
        pkts.append(pkt(side, "FA"))
        seq[side] += 1
        pkts.append(pkt(not side, "A"))
    return pkts


import struct
import sys

from scapy.all import wrpcap



def opaque(b):
    return struct.pack(">I", len(b)) + b + b"\x00" * ((4 - len(b) % 4) % 4)


def record(body):
    return struct.pack(">I", 0x80000000 | len(body)) + body


def call(xid, proc, args):
    cred = struct.pack(">I", 1) + opaque(struct.pack(">I", 0) + opaque(b"client") +
                                         struct.pack(">III", 0, 0, 0))
    return record(struct.pack(">IIIIII", xid, 0, 2, 100003, 3, proc) + cred +
                  struct.pack(">II", 0, 0) + args)


def reply(xid, res):
    return record(struct.pack(">IIIIII", xid, 1, 0, 0, 0, 0) + res)


pe = build_pe(["KERNEL32.dll", "WS2_32.dll"])
dir_fh = b"\x01" * 32
file_fh = b"\x02" * 32
ex = [(True, call(1, 3, opaque(dir_fh) + opaque(b"nfspe.exe"))),
      (False, reply(1, struct.pack(">I", 0) + opaque(file_fh) + struct.pack(">II", 0, 0)))]
xid = 2
chunk = 32768
for off in range(0, len(pe), chunk):
    data = pe[off:off + chunk]
    eof = 1 if off + chunk >= len(pe) else 0
    ex.append((True, call(xid, 6, opaque(file_fh) + struct.pack(">QI", off, chunk))))
    ex.append((False, reply(xid, struct.pack(">IIII", 0, 0, len(data), eof) + opaque(data))))
    xid += 1
pkts = tcp_session("192.168.1.50", "192.168.1.100", 50020, 2049, ex)
wrpcap(sys.argv[1] if len(sys.argv) > 1 else "input.pcap", pkts)
print(len(pkts), "packets, PE", len(pe), "bytes")
