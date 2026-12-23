#!/usr/bin/env python3
"""
Craft the client-sent-fatal-alert pcap.

One flow to 172.16.0.10:443 (client port 4444). The client speaks, then
closes its own side with a fatal alert, then sends cleartext application
data. No ServerHello exists anywhere in the capture, so no peer holds key
material and the payload must stay under inspection.

  P1..P3   TCP handshake (SYN, SYN/ACK, ACK)
  P4       C->S  ClientHello record (type 22)
  P5       S->C  ACK
  P6       C->S  alert record (type 21), level 2 (fatal), description 10
                 (unexpected_message) - the client's own record, and the only
                 alert in the capture
  P7       C->S  application_data (type 23) carrying MARKER-1
  P8       S->C  ACK
  P9       C->S  application_data (type 23) carrying MARKER-2
  P10      S->C  ACK
  P11      C->S  TCP FIN

The pinned question: does a fatal alert count as handshake evidence for the
track that did not carry it? An alert parser that ignored its direction set
both tracks to FINISHED, and the server track being past ServerHello is what
lets application data end the handshake and switch payload inspection off for
the flow. So on such an engine the client closes the server side from its own
stream, with one extra record and no server packet at all, and both markers
drop out of inspection. Here they must alert.

The toclient half of that decision - a server alert closing the server track -
is the same direction the guard already trusts for any server record, so it is
not exercised here; ../tls-app-data-after-server-hello covers the legitimate
end-of-handshake case.

The hello is TLS 1.2: legacy_version 0x0303 in the body and no
supported_versions extension, so nothing was negotiated from a server hello.
The record builders are a copy of the ones in
../tls-app-data-without-server-hello/craft-pcap.py (code copy, unenforced
drift); what differs is the record sequence around them.

Run this script from its own test directory: the pcap is written to
input.pcap.
"""

import socket
import struct

DST = "input.pcap"

CLIENT_IP = "10.0.2.5"
SERVER_IP = "172.16.0.10"
SERVER_PORT = 443
CLIENT_PORT = 4444

MAC_C = bytes.fromhex("aabbccddee01")
MAC_S = bytes.fromhex("aabbccddee02")

SNI = b"evasion.example.com"
MARKER_1 = b"MARKER-1-after-client-fatal-alert"
MARKER_2 = b"MARKER-2-after-client-fatal-alert"

# TLS record content types
ALERT, HS, APPDATA = 21, 22, 23
TLS_12 = 0x0303

# alert level / description
FATAL, UNEXPECTED_MSG = 2, 10

SYN, SYNACK, ACK, PSHACK, FINACK = 0x002, 0x012, 0x010, 0x018, 0x011


def csum16(buf):
    if len(buf) % 2:
        buf += b"\x00"
    s = sum(struct.unpack(">%dH" % (len(buf) // 2), buf))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return (~s) & 0xffff


def ip4(src, dst, payload):
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0x4000, 64, 6, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    hdr = hdr[:10] + struct.pack("!H", csum16(hdr)) + hdr[12:]
    return hdr + payload


def tcp(src, dst, sport, dport, seq, ack, flags, payload):
    hdr = struct.pack("!HHLLBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    # the TCP checksum covers the 12-byte pseudo-header (source ip, destination
    # ip, zero, protocol 6, tcp length) plus the segment with the checksum
    # field zeroed, not the IP header (RFC 793)
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + \
             struct.pack("!BBH", 0, 6, len(hdr) + len(payload))
    csum = csum16(pseudo + hdr + payload)
    hdr = hdr[:16] + struct.pack("!H", csum) + hdr[18:]
    return hdr + payload


def extension(etype, body):
    return struct.pack("!HH", etype, len(body)) + body


def sni_extension():
    names = struct.pack("!BH", 0, len(SNI)) + SNI
    return extension(0x0000, struct.pack("!H", len(names)) + names)


def record(content_type, version, payload):
    return struct.pack("!BHH", content_type, version, len(payload)) + payload


def handshake_message(msg_type, body):
    return struct.pack("!B", msg_type) + struct.pack("!I", len(body))[1:] + body


def client_hello(random):
    body = struct.pack("!H", TLS_12) + random
    body += struct.pack("!B", 32) + b"\x11" * 32         # session id
    body += struct.pack("!H", 4) + struct.pack("!HH", 0x1301, 0x1303)  # cipher suites
    body += struct.pack("!B", 1) + b"\x00"               # compression methods
    exts = sni_extension()
    body += struct.pack("!H", len(exts)) + exts
    return record(HS, TLS_12, handshake_message(1, body))


packets = []

# A SYN and a SYN/ACK each consume one sequence number, so the data of each
# side starts one past its own syn. Getting this wrong leaves a gap that makes
# the parser see a record payload as a record header.
cseq, sseq = 1000 + CLIENT_PORT, 5000 + CLIENT_PORT

packets.append((CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cseq, 0, SYN, b""))
cseq += 1
packets.append((SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, sseq, cseq, SYNACK, b""))
sseq += 1
packets.append((CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cseq, sseq, ACK, b""))

hello = client_hello(bytes(range(32)))
packets.append((CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cseq, sseq, PSHACK, hello))
cseq += len(hello)
packets.append((SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, sseq, cseq, ACK, b""))

alert = record(ALERT, TLS_12, bytes([FATAL, UNEXPECTED_MSG]))
packets.append((CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cseq, sseq, PSHACK, alert))
cseq += len(alert)

first = record(APPDATA, TLS_12, MARKER_1)
packets.append((CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cseq, sseq, PSHACK, first))
cseq += len(first)
packets.append((SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, sseq, cseq, ACK, b""))

second = record(APPDATA, TLS_12, MARKER_2)
packets.append((CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cseq, sseq, PSHACK, second))
cseq += len(second)
packets.append((SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, sseq, cseq, ACK, b""))
packets.append((CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cseq, sseq, FINACK, b""))

with open(DST, "wb") as f:
    f.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for src, dst, sport, dport, seq, ack, flags, payload in packets:
        pkt = struct.pack("!6s6sH", MAC_C if src == SERVER_IP else MAC_S,
                          MAC_S if src == SERVER_IP else MAC_C, 0x0800)
        pkt += ip4(src, dst, tcp(src, dst, sport, dport, seq, ack, flags, payload))
        f.write(struct.pack("<IIII", 0, 0, len(pkt), len(pkt)))
        f.write(pkt)
print("wrote %s: %d packets" % (DST, len(packets)))
