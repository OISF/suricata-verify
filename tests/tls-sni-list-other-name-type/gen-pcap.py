#!/usr/bin/env python3
"""SNI lists the TLS parser rejected, followed by an ALPN extension.

Flow 1 (port 40001): server_name list with a name of type 1, then the
host_name evil.example. Go skips other name types and uses the
host_name.
Flow 2 (port 40002): server_name list with a 300 byte host_name. Go
accepts it, OpenSSL rejects it.
Flow 3 (port 40003): the list holds the name of type 1 only, the
host_name evil.example follows it inside the extension.
Flow 4 (port 40004): the list length is 10 bytes past the end of the
extension, the list holds the host_name evil.example.
Servers reject flows 3 and 4: the list must fill the extension.

Both hellos offer ALPN evil/1 after the server_name extension. The
server answers with a TLS 1.2 ServerHello and ServerHelloDone.

Run from this directory: python3 gen-pcap.py
Needs scapy. Addresses and timestamps are fixed, so the output is reproducible.
"""

import struct

from scapy.all import Ether, IP, TCP, Raw, wrpcap

C, S = "10.0.0.1", "10.0.0.2"
CMAC, SMAC = "00:00:00:00:00:01", "00:00:00:00:00:02"
pkts = []
t = [1700000000.0]


def u16(v):
    return struct.pack(">H", v)


def vec8(b):
    return bytes([len(b)]) + b


def vec16(b):
    return u16(len(b)) + b


def ext(etype, data):
    return u16(etype) + vec16(data)


def client_hello(names, trailing=b"", extra_len=0):
    """names: list of (name_type, name); trailing: bytes after the list
    in the extension; extra_len: added to the list length"""
    sni_list = b"".join(bytes([nt]) + vec16(n) for nt, n in names)
    exts = [
        ext(0, u16(len(sni_list) + extra_len) + sni_list + trailing),
        ext(10, vec16(u16(0x001D) + u16(0x0017))),
        ext(11, vec8(b"\x00")),
        ext(13, vec16(u16(0x0403) + u16(0x0804))),
        ext(16, vec16(vec8(b"h2") + vec8(b"evil/1"))),
    ]
    body = (u16(0x0303) + b"\x11" * 32 + vec8(b"") + vec16(u16(0xC02B) + u16(0xC02F))
            + vec8(b"\x00") + vec16(b"".join(exts)))
    return b"\x01" + len(body).to_bytes(3, "big") + body


def server_flight():
    body = u16(0x0303) + b"\x33" * 32 + vec8(b"") + u16(0xC02F) + b"\x00"
    sh = b"\x02" + len(body).to_bytes(3, "big") + body
    return rec(22, sh + b"\x0e\x00\x00\x00")


def rec(rtype, payload, ver=0x0303):
    return bytes([rtype]) + u16(ver) + vec16(payload)


class Flow:
    def __init__(self, sport, dport=443):
        self.sport, self.dport = sport, dport
        self.cseq, self.sseq = 1000, 5000

    def pkt(self, client, flags, data=b""):
        if client:
            p = Ether(src=CMAC, dst=SMAC) / IP(src=C, dst=S) / TCP(
                sport=self.sport, dport=self.dport, flags=flags, seq=self.cseq,
                ack=self.sseq if "A" in flags else 0, window=65535)
        else:
            p = Ether(src=SMAC, dst=CMAC) / IP(src=S, dst=C) / TCP(
                sport=self.dport, dport=self.sport, flags=flags, seq=self.sseq,
                ack=self.cseq, window=65535)
        if data:
            p = p / Raw(load=data)
        t[0] += 0.001
        p.time = t[0]
        pkts.append(p)
        if client:
            self.cseq += len(data) + (1 if ("S" in flags or "F" in flags) else 0)
        else:
            self.sseq += len(data) + (1 if ("S" in flags or "F" in flags) else 0)

    def handshake(self):
        self.pkt(True, "S")
        self.pkt(False, "SA")
        self.pkt(True, "A")

    def client(self, data):
        self.pkt(True, "PA", data)
        self.pkt(False, "A")

    def server(self, data):
        self.pkt(False, "PA", data)
        self.pkt(True, "A")

    def close(self):
        self.pkt(True, "FA")
        self.pkt(False, "FA")
        self.pkt(True, "A")


f = Flow(40001)
f.handshake()
f.client(rec(22, client_hello([(1, b"other"), (0, b"evil.example")])))
f.server(server_flight())
f.close()

f = Flow(40002)
f.handshake()
f.client(rec(22, client_hello([(0, b"evil." + b"a" * 291 + b".com")])))
f.server(server_flight())
f.close()

f = Flow(40003)
f.handshake()
f.client(rec(22, client_hello([(1, b"other")], trailing=b"\x00" + vec16(b"evil.example"))))
f.server(server_flight())
f.close()

f = Flow(40004)
f.handshake()
f.client(rec(22, client_hello([(0, b"evil.example")], extra_len=10)))
f.server(server_flight())
f.close()

wrpcap("input.pcap", pkts)
