#!/usr/bin/env python3
"""
Craft the TLS-application-data-without-ServerHello evasion pcap.

Two flows to 172.16.0.10:443. Neither has a ServerHello anywhere: one of the
peers sends a record of type 23 (application_data) and the other only ever
acknowledges. Acting on that record takes the whole flow out of payload
inspection, in both directions; the client's record must not do that, the
server's own record still does.

  flow A (client port 4444), the client sends the record
    P1..P3   TCP handshake (SYN, SYN/ACK, ACK)
    P4       C->S  ClientHello record (type 22) immediately followed by an
                  application_data record (type 23) carrying MARKER-1, in one
                  segment: application data before any ServerHello exists
    P5       S->C  ACK
    P6       C->S  application_data (type 23) carrying MARKER-2
    P7       S->C  ACK
    P8       C->S  TCP FIN

  flow B (client port 4445), the server sends the record
    P9..P11  TCP handshake (SYN, SYN/ACK, ACK)
    P12      C->S  ClientHello record (type 22)
    P13      S->C  application_data (type 23) carrying MARKER-3, and nothing
                  else from the server: no ServerHello, so no key material on
                  either side
    P14      C->S  ACK
    P15      C->S  TCP FIN

A record of type 23 was enough for the parser to end the handshake, which
turns payload inspection off for the whole flow in both directions, so no
marker was ever looked at. MARKER-1 and MARKER-2 must be inspected and alert
once the engine asks for server evidence before it believes a client record;
MARKER-3 is the server speaking for itself and stays uninspected.

Both hellos are TLS 1.2: legacy_version 0x0303 in the hello body and no
supported_versions extension, so nothing in either flow was negotiated from a
server hello. The record builders here are a copy of the ones in
../tls-app-data-after-server-hello/craft-pcap.py; the client flights are not
the same (there, the client sends a change cipher spec record before its
application data, here its first application record is glued to the hello), so
what the two captures share is the record shape of the type 23 payloads, not
the sequence around them.

Run this script from its own test directory: the pcap is written to
input.pcap.
"""

import socket
import struct

DST = "input.pcap"

CLIENT_IP = "10.0.2.5"
SERVER_IP = "172.16.0.10"
SERVER_PORT = 443
CLIENT_PORT_1 = 4444
CLIENT_PORT_2 = 4445

MAC_C = bytes.fromhex("aabbccddee01")
MAC_S = bytes.fromhex("aabbccddee02")

SNI = b"evasion.example.com"
MARKER_1 = b"MARKER-1-not-yet-encrypted"
MARKER_2 = b"MARKER-2-not-yet-encrypted"
MARKER_3 = b"MARKER-3-server-side-not-yet-encrypted"

# TLS record content types
CCS, HS, APPDATA = 20, 22, 23
TLS_12, TLS_13 = 0x0303, 0x0304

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

# flow A: the client sends application data with no ServerHello behind it. A
# SYN and a SYN/ACK each consume one sequence number, so the data of each side
# starts one past its own syn. Getting this wrong leaves a gap that makes the
# parser see a record payload as a record header, a framing artefact and not
# what this test asserts.
cseq, sseq = 1000 + CLIENT_PORT_1, 5000 + CLIENT_PORT_1

packets.append((CLIENT_IP, SERVER_IP, CLIENT_PORT_1, SERVER_PORT, cseq, 0, SYN, b""))
cseq += 1
packets.append((SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT_1, sseq, cseq, SYNACK, b""))
sseq += 1
packets.append((CLIENT_IP, SERVER_IP, CLIENT_PORT_1, SERVER_PORT, cseq, sseq, ACK, b""))

hello = client_hello(bytes(range(32)))
first = record(APPDATA, TLS_12, MARKER_1)
packets.append((CLIENT_IP, SERVER_IP, CLIENT_PORT_1, SERVER_PORT, cseq, sseq, PSHACK, hello + first))
cseq += len(hello) + len(first)
packets.append((SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT_1, sseq, cseq, ACK, b""))

second = record(APPDATA, TLS_12, MARKER_2)
packets.append((CLIENT_IP, SERVER_IP, CLIENT_PORT_1, SERVER_PORT, cseq, sseq, PSHACK, second))
cseq += len(second)
packets.append((SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT_1, sseq, cseq, ACK, b""))
packets.append((CLIENT_IP, SERVER_IP, CLIENT_PORT_1, SERVER_PORT, cseq, sseq, FINACK, b""))

# flow B: the mirror image, the server sends the application data and never a
# ServerHello. Its own record still ends the handshake.
cseq, sseq = 1000 + CLIENT_PORT_2, 5000 + CLIENT_PORT_2

packets.append((CLIENT_IP, SERVER_IP, CLIENT_PORT_2, SERVER_PORT, cseq, 0, SYN, b""))
cseq += 1
packets.append((SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT_2, sseq, cseq, SYNACK, b""))
sseq += 1
packets.append((CLIENT_IP, SERVER_IP, CLIENT_PORT_2, SERVER_PORT, cseq, sseq, ACK, b""))

hello = client_hello(bytes(range(32)))
packets.append((CLIENT_IP, SERVER_IP, CLIENT_PORT_2, SERVER_PORT, cseq, sseq, PSHACK, hello))
cseq += len(hello)
flight = record(APPDATA, TLS_12, MARKER_3)
packets.append((SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT_2, sseq, cseq, PSHACK, flight))
sseq += len(flight)
packets.append((CLIENT_IP, SERVER_IP, CLIENT_PORT_2, SERVER_PORT, cseq, sseq, ACK, b""))
packets.append((CLIENT_IP, SERVER_IP, CLIENT_PORT_2, SERVER_PORT, cseq, sseq, FINACK, b""))

with open(DST, "wb") as f:
    f.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for src, dst, sport, dport, seq, ack, flags, payload in packets:
        pkt = struct.pack("!6s6sH", MAC_C if src == SERVER_IP else MAC_S,
                          MAC_S if src == SERVER_IP else MAC_C, 0x0800)
        pkt += ip4(src, dst, tcp(src, dst, sport, dport, seq, ack, flags, payload))
        f.write(struct.pack("<IIII", 0, 0, len(pkt), len(pkt)))
        f.write(pkt)
print("wrote %s: %d packets" % (DST, len(packets)))
