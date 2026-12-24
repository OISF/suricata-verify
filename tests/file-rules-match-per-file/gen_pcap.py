#!/usr/bin/env python3
"""Generate input.pcap: SMTP messages (client ports 51000 and up) and HTTP
multipart uploads (52000 and up), each carrying two files in one transaction.
On ports 51000-51009 and 52000-52009 the second file follows the first one
directly on even ports, and a text part comes between them on odd ports. Ports
52010 to 52012 are HTTP uploads without that part. They end with a form field,
so that a rule can match in the body after the files."""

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


import base64, sys
from scapy.all import wrpcap

small = b"MZ" + b"\0" * 58
pe = build_pe(["KERNEL32.dll"])
short_text = b"plain text file " * 3
long_text = b"plain text file " * 4000

LAYOUTS = [
    [("a.bin", pe), ("b.txt", short_text)],
    [("a.bin", small), ("b.txt", long_text)],
    [("a.bin", pe), ("b.bin", small)],
    [("a.txt", short_text), ("b.bin", pe)],
    [("a.txt", long_text), ("b.bin", small)],
]
FILLER = b"filler line\r\n" * 400


def smtp(files, gap, port):
    msg = (b"From: a@example.com\r\nTo: b@example.com\r\nSubject: two files\r\n"
           b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"XX\"\r\n\r\n")
    for name, data in files:
        enc = base64.b64encode(data)
        msg += (b"--XX\r\nContent-Type: application/octet-stream\r\n"
                b"Content-Disposition: attachment; filename=\"" + name.encode() + b"\"\r\n"
                b"Content-Transfer-Encoding: base64\r\n\r\n" +
                b"\r\n".join(enc[i:i + 76] for i in range(0, len(enc), 76)) + b"\r\n")
        if gap:
            msg += b"--XX\r\nContent-Type: text/plain\r\n\r\n" + FILLER
    msg += b"--XX--\r\n.\r\n"
    return tcp_session("192.168.1.50", "192.168.1.25", port, 25, [
        (False, b"220 mail.example.com ESMTP\r\n"), (True, b"EHLO client.example.com\r\n"),
        (False, b"250 mail.example.com\r\n"), (True, b"MAIL FROM:<a@example.com>\r\n"),
        (False, b"250 OK\r\n"), (True, b"RCPT TO:<b@example.com>\r\n"), (False, b"250 OK\r\n"),
        (True, b"DATA\r\n"), (False, b"354 go ahead\r\n"), (True, msg), (False, b"250 OK\r\n"),
        (True, b"QUIT\r\n"), (False, b"221 bye\r\n")])


def http(files, gap, port, last=b""):
    body = b""
    for name, data in files:
        body += (b"--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"" +
                 name.encode() + b"\"\r\nContent-Type: application/octet-stream\r\n\r\n" +
                 data + b"\r\n")
        if gap:
            body += b"--XX\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\n" + FILLER
    if last:
        body += b"--XX\r\nContent-Disposition: form-data; name=\"l\"\r\n\r\n" + last + b"\r\n"
    body += b"--XX--\r\n"
    req = (b"POST /upload HTTP/1.1\r\nHost: example.com\r\n"
           b"Content-Type: multipart/form-data; boundary=XX\r\n"
           b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
    return tcp_session("192.168.1.50", "192.168.1.100", port, 80,
                       [(True, req), (False, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")])


pkts = []
for i, files in enumerate(LAYOUTS):
    for gap in (0, 1):
        pkts += smtp(files, gap, 51000 + 2 * i + gap) + http(files, gap, 52000 + 2 * i + gap)
exe = b"MZ" + b"\0" * 2998
text = b"plain text file " * 250
last = FILLER + b"LASTMARK"
pkts += http([("a.bin", exe), ("b.txt", short_text)], 0, 52010, last)
pkts += http([("a.bin", exe), ("b.txt", text)], 0, 52011, last)
pkts += http([("a.bin", pe), ("b.txt", short_text)], 0, 52012, last)
wrpcap(sys.argv[1] if len(sys.argv) > 1 else "input.pcap", pkts)
