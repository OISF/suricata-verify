#!/usr/bin/env python3
"""
Craft the TLS application-data-after-ServerHello control pcap.

Two flows, both to 172.16.0.10:443, each a complete handshake as far as the
parser is concerned, then application_data records from the client:

  flow A (client port 4444), TLS 1.2
    TCP handshake
    C->S  ClientHello        (record type 22, SNI, no supported_versions)
    S->C  ServerHello        (record type 22)      <- the handshake evidence
    S->C  ChangeCipherSpec   (record type 20)
    S->C  application_data   (record type 23) carrying MARKER-S1
          <- the server's encrypted half of the flight
    C->S  ACK
    C->S  ChangeCipherSpec   (record type 20)
    C->S  application_data   (record type 23) carrying MARKER-A1  <- the
          record whose handling the fix gates: it must still be read as
          encrypted, because the ServerHello above is the proof
    C->S  application_data   (record type 23) carrying MARKER-A2
    ACK, FIN

  flow B (client port 4445), TLS 1.3
    the same shape; both hellos carry supported_versions, the change cipher
    spec records are the compatibility sentinels, and the server flight after
    the ServerHello is already type 23. A TLS 1.3 server flight is small, so
    this is the flow the guard must not misread.

The markers are plaintext-looking payloads inside encrypted records, and
test.rules matches on them: no alert may be produced, in either direction, on
a correct engine. This is the false-positive half - a guard that demands more
evidence than a ServerHello, or that reads the track of the wrong stream,
would leave these records under stream payload inspection and alert here.

The server's encrypted record carries a marker of its own (sid:5) so that the
zero counts cover the to-client track too, and one rule (sid:6) matches
the client's own cleartext TLS record header (16 03 03, to_server track) -
so that "nothing alerted" is always read against "this was inspected".

Run this script from its own test directory: the pcap is written to
input.pcap.
"""

import socket
import struct

DST = "input.pcap"

CLIENT_IP = "10.0.2.5"
SERVER_IP = "172.16.0.10"
SERVER_PORT = 443
PORT_12 = 4444
PORT_13 = 4445

MAC_C = bytes.fromhex("aabbccddee01")
MAC_S = bytes.fromhex("aabbccddee02")

SNI = b"control.example.com"
MARKERS = {
    "12": (b"MARKER-A1-encrypted-record-payload", b"MARKER-A2-encrypted-record-payload"),
    "13": (b"MARKER-B1-encrypted-record-payload", b"MARKER-B2-encrypted-record-payload"),
}
# one marker for both server flights, so one rule (sid:5) covers both flows
SERVER_MARKER = b"MARKER-S1-encrypted-server-record-payload"
# the ServerHello session id filler (to_client; unmatchable in a tracked
# run - no to_client handshake byte reaches the content matcher)
SH_SESSION_ID = b"\x22" * 32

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


def supported_versions_requested(versions):
    body = struct.pack("!B", 2 * len(versions))
    for version in versions:
        body += struct.pack("!H", version)
    return extension(0x002b, body)


def supported_versions_negotiated(version):
    return extension(0x002b, struct.pack("!H", version))


def record(content_type, version, payload):
    return struct.pack("!BHH", content_type, version, len(payload)) + payload


def handshake_message(msg_type, body):
    return struct.pack("!B", msg_type) + struct.pack("!I", len(body))[1:] + body


def client_hello(tls13, random):
    body = struct.pack("!H", TLS_12) + random
    body += struct.pack("!B", 32) + b"\x11" * 32         # session id
    body += struct.pack("!H", 4) + struct.pack("!HH", 0x1301, 0x1303)  # cipher suites
    body += struct.pack("!B", 1) + b"\x00"               # compression methods
    exts = sni_extension()
    if tls13:
        exts += supported_versions_requested([TLS_13, TLS_12])
    body += struct.pack("!H", len(exts)) + exts
    return record(HS, TLS_12, handshake_message(1, body))


def server_hello(tls13, random):
    body = struct.pack("!H", TLS_12) + random
    body += struct.pack("!B", 32) + SH_SESSION_ID        # session id
    body += struct.pack("!H", 0x1301)                    # selected cipher suite
    body += struct.pack("!B", 0)                         # compression method
    exts = supported_versions_negotiated(TLS_13) if tls13 else b""
    body += struct.pack("!H", len(exts)) + exts
    return record(HS, TLS_12, handshake_message(2, body))


def add_flow(packets, sport, tls13):
    """One handshake plus two client application_data records.

    Sequence numbers: a SYN and a SYN/ACK each consume one, so the data of
    each side starts one past its own syn. Getting this wrong leaves a gap
    that makes the parser see the second record's payload as a record
    header, which is a framing artefact and not what the test asserts.
    """
    cseq, sseq = 1000 + sport, 5000 + sport
    markers = MARKERS["13" if tls13 else "12"]

    packets.append((CLIENT_IP, SERVER_IP, sport, SERVER_PORT, cseq, 0, SYN, b""))
    cseq += 1
    packets.append((SERVER_IP, CLIENT_IP, SERVER_PORT, sport, sseq, cseq, SYNACK, b""))
    sseq += 1
    packets.append((CLIENT_IP, SERVER_IP, sport, SERVER_PORT, cseq, sseq, ACK, b""))

    hello = client_hello(tls13, bytes(range(32)))
    packets.append((CLIENT_IP, SERVER_IP, sport, SERVER_PORT, cseq, sseq, PSHACK, hello))
    cseq += len(hello)

    # the ServerHello is the evidence the record guard reads; the change
    # cipher spec and the encrypted application data that follow are what a
    # TLS 1.3 server flight looks like
    shello = server_hello(tls13, bytes(range(64, 96)))
    packets.append((SERVER_IP, CLIENT_IP, SERVER_PORT, sport, sseq, cseq, PSHACK, shello))
    sseq += len(shello)
    sentinel = record(CCS, TLS_12, b"\x01")
    packets.append((SERVER_IP, CLIENT_IP, SERVER_PORT, sport, sseq, cseq, PSHACK, sentinel))
    sseq += len(sentinel)
    # the server's own encrypted record, padded to the 48 bytes it was before
    # the marker went in; its payload must not be read either, and sid:5 is
    # what shows the to-client track really left inspection
    flight = record(APPDATA, TLS_12,
                    SERVER_MARKER + bytes(range(48 - len(SERVER_MARKER))))
    packets.append((SERVER_IP, CLIENT_IP, SERVER_PORT, sport, sseq, cseq, PSHACK, flight))
    sseq += len(flight)

    # the client has the server flight by now, so its own encrypted records
    # follow: the first one is the record the fix must go on trusting
    packets.append((CLIENT_IP, SERVER_IP, sport, SERVER_PORT, cseq, sseq, ACK, b""))
    client_ccs = record(CCS, TLS_12, b"\x01")
    packets.append((CLIENT_IP, SERVER_IP, sport, SERVER_PORT, cseq, sseq, PSHACK, client_ccs))
    cseq += len(client_ccs)
    for marker in markers:
        appdata = record(APPDATA, TLS_12, marker)
        packets.append((CLIENT_IP, SERVER_IP, sport, SERVER_PORT, cseq, sseq, PSHACK, appdata))
        cseq += len(appdata)
    packets.append((SERVER_IP, CLIENT_IP, SERVER_PORT, sport, sseq, cseq, ACK, b""))
    packets.append((CLIENT_IP, SERVER_IP, sport, SERVER_PORT, cseq, sseq, FINACK, b""))


def build():
    packets = []
    add_flow(packets, PORT_12, False)
    add_flow(packets, PORT_13, True)
    return packets


def write(packets, path=DST):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for src, dst, sport, dport, seq, ack, flags, payload in packets:
            pkt = struct.pack("!6s6sH", MAC_C if src == SERVER_IP else MAC_S,
                              MAC_S if src == SERVER_IP else MAC_C, 0x0800)
            pkt += ip4(src, dst, tcp(src, dst, sport, dport, seq, ack, flags, payload))
            f.write(struct.pack("<IIII", 0, 0, len(pkt), len(pkt)))
            f.write(pkt)


if __name__ == "__main__":
    pkts = build()
    write(pkts)
    print("wrote %s: %d packets" % (DST, len(pkts)))
