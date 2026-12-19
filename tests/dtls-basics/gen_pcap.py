#!/usr/bin/env python3
"""Generate the input.pcap files for the DTLS suricata-verify tests.

Usage: gen_pcap.py <kind> <out.pcap>

Kinds and the test directories they feed (all under tests/):

  basics      dtls-basics            DTLS 1.2 handshake (CH, HVR, CH+cookie, SH, SHD)
  frag-retrans dtls-frag-retrans     Fragmented CH, HVR, fragmented CH+cookie (same
                                     message_seq), SH: the reassembly state must
                                     survive the cookie exchange
  dtls13      dtls13                 DTLS 1.3 ClientHello (supported_versions = 0xfefc + 0xfefd)
  dtls13-server dtls13-server        DTLS 1.3 client flight followed by the server's
                                     first datagram: cleartext ServerHello coalesced
                                     with an encrypted record (unified header, RFC 9147)
  frag        dtls-frag              ClientHello split across two datagrams, in order
  frag-ooo    dtls-frag-unordered    ClientHello split across two datagrams, out of order
  records     dtls-records           CH followed by a datagram coalescing CCS + appdata + alert
  errors      dtls-errors            three flows, each CH then an invalid record/handshake/length
  dtls10      dtls10                 DTLS 1.0 ClientHello (record and hello version 0xfeff)
  negative    dtls-negative          garbage on port 5060 and a valid CH on a port that
                                     is not a DTLS detection port (both must NOT detect)
  toserver-sh dtls-toserver-sh       a toserver datagram holding a ClientHello and a
                                     (spoofed) ServerHello: inspection must survive
  midstream  dtls-midstream           protected records only, no handshake: the flow is
                                     detected mid-session and the records are bounded to
                                     one transaction per direction
  ext-unknown dtls-ext-unknown       a ClientHello with unlisted extension types
                                     (GREASE and ECH): the hello must still be logged

Packet timestamps are fixed (0) so the output is fully deterministic:
re-running the script reproduces the committed input.pcap byte for byte.
"""
import struct
import sys

ETH_HDR = bytes.fromhex("0200000000010200000000020800")
CLIENT_IP = "10.0.0.1"
SERVER_IP = "10.0.0.2"
CLIENT_PORT = 33444
SERVER_PORT = 5060

DTLS_VERSION_10 = 0xFEFF
DTLS_VERSION_12 = 0xFEFD
DTLS_VERSION_13 = 0xFEFC

# Content types.
CCS = 0x14
ALERT = 0x15
HANDSHAKE = 0x16
APP_DATA = 0x17


def udp_pkt(src_ip, dst_ip, src_port, dst_port, payload):
    udp_len = 8 + len(payload)
    udp = struct.pack("!HHHH", src_port, dst_port, udp_len, 0) + payload
    ip_len = 20 + len(udp)
    ip = (
        struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_len, 0x1234, 0x4000, 64, 17, 0,
                    bytes(int(o) for o in src_ip.split(".")),
                    bytes(int(o) for o in dst_ip.split(".")))
        + udp
    )
    return ETH_HDR + ip


def dtls_record(content_type, version, epoch, seq, payload):
    return (
        bytes([content_type, version >> 8, version & 0xFF])
        + struct.pack("!H", epoch)
        + seq.to_bytes(6, "big")
        + struct.pack("!H", len(payload))
        + payload
    )


def dtls_handshake(msg_type, message_seq, body, frag_offset=0):
    return (
        bytes([msg_type])
        + len(body).to_bytes(3, "big")          # uint24 length
        + struct.pack("!H", message_seq)        # uint16 message_seq
        + frag_offset.to_bytes(3, "big")        # uint24 fragment_offset
        + (len(body) - frag_offset).to_bytes(3, "big")  # uint24 fragment_length
        + body[frag_offset:]
    )


def dtls_handshake_fragment(msg_type, message_seq, full_len, frag_offset, frag):
    """A single handshake fragment with an explicit full length + fragment."""
    return (
        bytes([msg_type])
        + full_len.to_bytes(3, "big")
        + struct.pack("!H", message_seq)
        + frag_offset.to_bytes(3, "big")
        + len(frag).to_bytes(3, "big")
        + frag
    )


def ext(etype, data):
    return struct.pack("!HH", etype, len(data)) + data


def sni_ext(name):
    server_name = name.encode()
    entry = bytes([0]) + struct.pack("!H", len(server_name)) + server_name
    return ext(0, struct.pack("!H", len(entry)) + entry)


def supported_groups_ext(groups):
    return ext(10, struct.pack("!H", len(groups) * 2) +
               b"".join(struct.pack("!H", g) for g in groups))


def ec_point_formats_ext(formats):
    # The extension data is a length-prefixed list of point format
    # values (RFC 8422 4.2.7): one length byte, then the formats.
    return ext(11, struct.pack("!B", len(formats)) + bytes(formats))


def signature_algorithms_ext(algs):
    return ext(13, struct.pack("!H", len(algs) * 2) +
               b"".join(struct.pack("!H", a) for a in algs))


def alpn_ext(alpns):
    entries = b"".join(
        struct.pack("!B", len(a.encode())) + a.encode() for a in alpns
    )
    return ext(16, struct.pack("!H", len(entries)) + entries)


def supported_versions_ext(versions):
    # The version vector is prefixed by a single byte length, as for TLS
    # (RFC 8446 4.2.1, RFC 9147 5.2).
    return ext(43, struct.pack("!B", len(versions) * 2) +
               b"".join(struct.pack("!H", v) for v in versions))


def empty_ext(etype):
    return ext(etype, b"")


def client_hello_body(supported_versions=None, cookie=b"",
                      legacy_version=DTLS_VERSION_12, extra_exts=b"",
                      sni_name="dtls.example.com"):
    ciphers = [0xC02F, 0xC02B, 0xC024, 0xC023, 0x009F, 0x009E, 0x0035, 0x002F, 0x000A]
    extensions = (
        sni_ext(sni_name)
        + supported_groups_ext([29, 23, 21])
        + ec_point_formats_ext([0])
        + signature_algorithms_ext([0x0403, 0x0804, 0x0401])
        + alpn_ext(["dtls-example"])
        + empty_ext(35)  # session_ticket
        + empty_ext(23)  # extended_master_secret
    )
    if supported_versions is not None:
        extensions += supported_versions_ext(supported_versions)
    extensions += extra_exts
    return (
        struct.pack("!H", legacy_version)  # legacy_version
        + bytes(32)  # random
        + bytes([0])  # legacy_session_id
        + bytes([len(cookie)]) + cookie  # legacy_cookie
        + struct.pack("!H", len(ciphers) * 2)
        + b"".join(struct.pack("!H", c) for c in ciphers)
        + bytes([1, 0])  # compression methods
        + struct.pack("!H", len(extensions)) + extensions
    )


def hello_verify_request_body(cookie):
    return struct.pack("!H", DTLS_VERSION_12) + bytes([len(cookie)]) + cookie


def server_hello_body():
    extensions = alpn_ext(["dtls-example"]) + ext(65281, b"\x00")  # renegotiation_info (RFC 5746)
    return (
        struct.pack("!H", DTLS_VERSION_12)  # version
        + bytes(32)  # random
        + bytes([32]) + bytes(32)  # session_id
        + struct.pack("!H", 0xC02F)  # cipher_suite
        + bytes([0])  # compression
        + struct.pack("!H", len(extensions)) + extensions
    )


def ch_datagram(client_port, supported_versions=None, cookie=b"",
                version=DTLS_VERSION_12, server_port=SERVER_PORT,
                sni_name="dtls.example.com"):
    """A to-server ClientHello datagram on the given client port."""
    body = client_hello_body(supported_versions=supported_versions,
                             cookie=cookie, legacy_version=version,
                             sni_name=sni_name)
    return udp_pkt(CLIENT_IP, SERVER_IP, client_port, server_port,
                   dtls_record(HANDSHAKE, version, 0, 0,
                               dtls_handshake(1, 0, body)))


def write_pcap(path, packets):
    out = open(path, "wb")
    out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for p in packets:
        out.write(struct.pack("<IIII", 0, 0, len(p), len(p)) + p)
    out.close()
    print(f"wrote {path} with {len(packets)} packets")


def build_basics(path):
    cookie = bytes(range(16))
    packets = [
        ch_datagram(CLIENT_PORT, supported_versions=[DTLS_VERSION_12]),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(3, 0, hello_verify_request_body(cookie)))),
        ch_datagram(CLIENT_PORT, supported_versions=[DTLS_VERSION_12], cookie=cookie),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake(2, 0, server_hello_body()))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 2,
                            dtls_handshake(14, 1, b""))),
    ]
    write_pcap(path, packets)


def build_frag_retrans(path):
    # The reassembly-state regression scenario (RFC 6347 4.2.5):
    #
    #  1-2. a fragmented ClientHello (message_seq 0)
    #  3.   the server's HelloVerifyRequest
    #  4-5. the ClientHello retransmitted with the cookie appended:
    #       same message_seq 0, longer body, fragmented again
    #  6.   the ServerHello
    #
    # The retransmitted ClientHello must reassemble against its own
    # length and be logged, and the parser must stay alive for the
    # ServerHello.
    cookie = bytes(range(16))
    body1 = client_hello_body(supported_versions=[DTLS_VERSION_12])
    body2 = client_hello_body(supported_versions=[DTLS_VERSION_12],
                              cookie=cookie)
    half1 = len(body1) // 2
    half2 = len(body2) // 2
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake_fragment(1, 0, len(body1), 0,
                                                    body1[:half1]))),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake_fragment(1, 0, len(body1), half1,
                                                    body1[half1:]))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(3, 0,
                                           hello_verify_request_body(cookie)))),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 2,
                            dtls_handshake_fragment(1, 0, len(body2), 0,
                                                    body2[:half2]))),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 3,
                            dtls_handshake_fragment(1, 0, len(body2), half2,
                                                    body2[half2:]))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake(2, 0, server_hello_body()))),
    ]
    write_pcap(path, packets)


def build_dtls13(path):
    # DTLS 1.3 ClientHello: record layer stays DTLS 1.2, supported_versions
    # advertises both DTLS 1.3 and 1.2.
    packets = [ch_datagram(CLIENT_PORT,
                           supported_versions=[DTLS_VERSION_13, DTLS_VERSION_12])]
    write_pcap(path, packets)


def dtls13_unified_record(seq, payload, epoch_bits=1):
    """A DTLS 1.3 DTLSCiphertext with the unified header (RFC 9147 4).

    First byte 001CSLEE: C=0 (no Connection ID), S=1 (16 bit sequence
    number), L=1 (length present), E = the low two bits of the
    connection epoch. No content type and no version field: the record
    is always protected.
    """
    b0 = 0x20 | 0x08 | 0x04 | epoch_bits
    return (
        bytes([b0])
        + struct.pack("!H", seq)
        + struct.pack("!H", len(payload))
        + payload
    )


def build_dtls13_server(path):
    # The client's DTLS 1.3 ClientHello, then the server's first
    # datagram: the cleartext ServerHello (DTLS 1.2 record layer, the
    # chosen version in the supported_versions extension) coalesced
    # with the first encrypted record, which uses the DTLS 1.3 unified
    # header. The unified record must be framed, not reported as
    # invalid_record; it must not stop the parsing of the flow, and it
    # must not create a transaction: the handshake has already been
    # seen in both directions. The final encrypted ClientHello
    # retransmission is the same case from the toserver direction.
    sv = ext(43, struct.pack("!H", DTLS_VERSION_13))  # the server form:
    # one version, no vector length prefix (RFC 8446 4.1.3)
    sh_body = (
        struct.pack("!H", DTLS_VERSION_12)  # legacy version
        + bytes(32)                         # random
        + bytes([0])                        # legacy_session_id
        + struct.pack("!H", 0xC02F)         # cipher_suite
        + bytes([0])                        # compression (single byte in a SH)
        + struct.pack("!H", len(sv))
        + sv
    )
    packets = [
        ch_datagram(CLIENT_PORT,
                    supported_versions=[DTLS_VERSION_13, DTLS_VERSION_12]),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(2, 1, sh_body))
                + dtls13_unified_record(1, b"\x40" * 16)),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls13_unified_record(1, b"\x40" * 24)),
    ]
    write_pcap(path, packets)


def build_toserver_sh(path):
    # The first toserver datagram coalesces a ClientHello and a
    # ServerHello: the ServerHello is in the wrong direction, so it
    # must not complete the handshake. The second datagram is the
    # cookie-carrying ClientHello of the DTLS 1.2 cookie exchange: a
    # fresh message (same message_seq, longer body), which must still
    # be inspected - the dtls.sni rule in test.rules matches it. A
    # direction-blind handshake completion flag would have ended the
    # inspection after the first datagram and the rule would never
    # fire.
    cookie = bytes(range(16))
    body = client_hello_body(supported_versions=[DTLS_VERSION_12])
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(1, 0, body))
                + dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                              dtls_handshake(2, 1, server_hello_body()))),
        ch_datagram(CLIENT_PORT, supported_versions=[DTLS_VERSION_12],
                    cookie=cookie),
    ]
    write_pcap(path, packets)


def build_midstream(path):
    # A session picked up mid-stream: ten DTLS 1.2 application data
    # records, epoch 1, alternating directions, no handshake at all.
    # The probe matches any protected record with a DTLS version, so
    # the flow is detected as DTLS; without the handshake the
    # protected records are still bounded to one transaction per
    # direction, not one per datagram.
    packets = []
    for i in range(10):
        rec = dtls_record(23, DTLS_VERSION_12, 1, i, bytes([i]) * 48)
        if i % 2 == 0:
            packets.append(udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, rec))
        else:
            packets.append(udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, rec))
    write_pcap(path, packets)


def build_ext_unknown(path):
    # A ClientHello carrying extension types that are not in the
    # engine's name table: GREASE (0x0a0a) and ECH (0xfe0d). Both are
    # well formed; they must not break the hello logging: the dtls
    # event is logged with the types, without names.
    extra = ext(0x0A0A, b"\x0a") + ext(0xFE0D, b"\x00" * 8)
    body = client_hello_body(supported_versions=[DTLS_VERSION_12],
                             extra_exts=extra)
    packets = [udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                       dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                                   dtls_handshake(1, 0, body)))]
    write_pcap(path, packets)


def build_dtls10(path):
    # DTLS 1.0 ClientHello: record layer and legacy_version are 0xfeff,
    # and there is no supported_versions extension (it does not exist
    # for DTLS 1.0).
    packets = [ch_datagram(CLIENT_PORT, version=DTLS_VERSION_10)]
    write_pcap(path, packets)


def build_negative(path):
    # Two flows that must NOT be detected as DTLS:
    # Flow A (33447 -> 5060): all-zero datagram, not a DTLS record.
    # Flow B (33448 -> 9999): a fully valid DTLS 1.2 ClientHello, but on a
    #                         port that is not a DTLS detection port.
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, 33447, SERVER_PORT, b"\x00" * 20),
        ch_datagram(33448, supported_versions=[DTLS_VERSION_12], server_port=9999),
    ]
    write_pcap(path, packets)


def build_fragmented(path, out_of_order):
    body = client_hello_body(supported_versions=[DTLS_VERSION_12])
    half = len(body) // 2
    frag_first = dtls_handshake_fragment(1, 0, len(body), 0, body[:half])
    frag_second = dtls_handshake_fragment(1, 0, len(body), half, body[half:])
    if out_of_order:
        frag_first, frag_second = frag_second, frag_first
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0, frag_first)),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1, frag_second)),
    ]
    write_pcap(path, packets)


def build_records(path):
    # Packet 1: ClientHello (establishes the flow).
    # Packet 2: one datagram coalescing CCS + application data + alert,
    #           sent by the server (to-client).
    appdata = dtls_record(CCS, DTLS_VERSION_12, 1, 0, b"\x01")
    appdata += dtls_record(APP_DATA, DTLS_VERSION_12, 1, 1, b"secret-payload")
    appdata += dtls_record(ALERT, DTLS_VERSION_12, 1, 2, b"\x01\x00")
    packets = [
        ch_datagram(CLIENT_PORT, supported_versions=[DTLS_VERSION_12]),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, appdata),
    ]
    write_pcap(path, packets)


def build_errors(path):
    # Three independent flows. Each starts with a valid ClientHello so the
    # flow is detected as DTLS, then carries one malformed datagram.
    packets = [
        # Flow A (port 33444): record with an invalid version -> invalid_record
        ch_datagram(33444, supported_versions=[DTLS_VERSION_12]),
        udp_pkt(CLIENT_IP, SERVER_IP, 33444, SERVER_PORT,
                dtls_record(HANDSHAKE, 0x0303, 0, 1, b"\x01")),
        # Flow B (port 33445): unknown handshake msg type -> invalid_handshake
        ch_datagram(33445, supported_versions=[DTLS_VERSION_12]),
        udp_pkt(CLIENT_IP, SERVER_IP, 33445, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake(0x3F, 0, b"\x01\x02"))),
        # Flow C (port 33446): declared length > 64KiB -> frag_too_long
        ch_datagram(33446, supported_versions=[DTLS_VERSION_12]),
        udp_pkt(CLIENT_IP, SERVER_IP, 33446, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake_fragment(1, 0, 0x10001, 0, b"\x00" * 10))),
    ]
    write_pcap(path, packets)


# A HelloRetryRequest is a ServerHello-format message identified by the
# reserved random value (RFC 8446 4.1.3, RFC 9147 5.7).
HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")


def sh13_body(hs_random, cookie=b""):
    """A DTLS 1.3 ServerHello body: legacy 1.2 version, chosen 1.3 in
    supported_versions (server form: one version, no vector length)."""
    exts = ext(43, struct.pack("!H", DTLS_VERSION_13))
    if cookie:
        exts += ext(44, struct.pack("!H", len(cookie)) + cookie)
    return (
        struct.pack("!H", DTLS_VERSION_12)
        + hs_random
        + bytes([0])                        # legacy_session_id_echo
        + struct.pack("!H", 0x1301)         # cipher_suite
        + bytes([0])                        # compression
        + struct.pack("!H", len(exts)) + exts
    )


def build_hrr(path):
    # DTLS 1.3 handshake with a HelloRetryRequest: CH1 (offering 1.3,
    # SNI first.example), the HRR (ServerHello format, reserved random,
    # cookie extension), CH2 (message_seq 1, cookie extension, SNI
    # evil.example) and the real ServerHello. The HRR must not be taken
    # for a handshake completion: all four messages are logged, and CH2
    # is still inspected (both SNI rules fire). The HRR itself is logged
    # as a server_hello, as tshark sees it.
    cookie = bytes(range(16))
    ch1 = client_hello_body(supported_versions=[DTLS_VERSION_13,
                                               DTLS_VERSION_12],
                            sni_name="first.example")
    ch2 = client_hello_body(supported_versions=[DTLS_VERSION_13,
                                               DTLS_VERSION_12],
                            sni_name="evil.example",
                            extra_exts=ext(44, struct.pack("!H", len(cookie))
                                           + cookie))
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(1, 0, ch1))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(2, 0, sh13_body(HRR_RANDOM,
                                                           cookie)))),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake(1, 1, ch2))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake(2, 1, sh13_body(bytes(range(32)))))),
    ]
    write_pcap(path, packets)


def build_hvr(path):
    # DTLS 1.2 cookie exchange where the second ClientHello is a fresh
    # message (message_seq 1) carrying the cookie and a different SNI
    # (evil.example): a HelloVerifyRequest must not end inspection
    # either, so both SNIs are seen and the ServerHello is logged.
    cookie = bytes(range(16))
    ch1 = client_hello_body(supported_versions=[DTLS_VERSION_12],
                            sni_name="first.example")
    ch2 = client_hello_body(supported_versions=[DTLS_VERSION_12],
                            cookie=cookie, sni_name="evil.example")
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(1, 0, ch1))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(3, 0,
                                           hello_verify_request_body(cookie)))),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake(1, 1, ch2))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake(2, 1, server_hello_body()))),
    ]
    write_pcap(path, packets)


def build_garbage_sh(path):
    # A ServerHello whose body is too short to decode (5 bytes, the
    # header carried the full length): the undecodable hello must not
    # end the flow, the next ClientHello is still inspected.
    ch1 = client_hello_body(supported_versions=[DTLS_VERSION_12],
                            sni_name="first.example")
    ch2 = client_hello_body(supported_versions=[DTLS_VERSION_12],
                            sni_name="evil.example")
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(1, 0, ch1))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(2, 0, b"\x00" * 5))),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake(1, 1, ch2))),
    ]
    write_pcap(path, packets)


def build_bad_record(path):
    # The evasion case: an alert record, then one datagram whose
    # record header carries a TLS version (0x0303) so it is invalid,
    # then a valid ClientHello with SNI evil.example in the same flow.
    # The invalid record is reported once (one invalid_record anomaly)
    # and must not stop the parsing: the hello is still logged and the
    # SNI rule fires.
    garbage = b"\x17\x03\x03" + b"\x00" * 6 + b"hello"
    ch = client_hello_body(supported_versions=[DTLS_VERSION_12],
                           sni_name="evil.example")
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(ALERT, DTLS_VERSION_12, 0, 0, b"\x01\x00")),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, garbage),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake(1, 0, ch))),
    ]
    write_pcap(path, packets)


def build_cid_after(path):
    # A completed DTLS 1.3 handshake, then a unified header record with
    # the C bit set (RFC 9147 4.2.2 connection ID): plausible protected
    # traffic after the switch, it must be framed silently, with no
    # invalid_record anomaly and no transaction.
    ch = client_hello_body(supported_versions=[DTLS_VERSION_13,
                                              DTLS_VERSION_12],
                           sni_name="evil.example")
    cid_rec = bytes([0x3E]) + b"\x00\x01\x00\x10" + bytes([0x55] * 20)
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(1, 0, ch))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(2, 0, sh13_body(bytes(range(32)))))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, cid_rec),
    ]
    write_pcap(path, packets)


def build_cid12_after(path):
    # The same case for RFC 9146 tls12_cid records (content type 25)
    # after a DTLS 1.2 handshake: epoch 1, a connection ID, silent.
    cid_rec = (bytes([25]) + struct.pack("!H", DTLS_VERSION_12)
               + struct.pack("!H", 1) + b"\x00" * 6
               + bytes([0xAA]) * 4 + struct.pack("!H", 16)
               + bytes([0x55] * 16))
    packets = [
        ch_datagram(CLIENT_PORT, supported_versions=[DTLS_VERSION_12],
                    sni_name="evil.example"),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(2, 0, server_hello_body()))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT, cid_rec),
    ]
    write_pcap(path, packets)


def build_cid_first(path):
    # A C-bit record as the first datagram of the flow, before any
    # handshake: it cannot be framed (no length field is trusted yet),
    # but the valid ClientHello that follows in the same flow must
    # still be inspected.
    cid_rec = bytes([0x3D]) + b"\x00\x01\x00\x08" + bytes([0xAA] * 8) \
        + bytes([0x55] * 8)
    ch = client_hello_body(supported_versions=[DTLS_VERSION_12],
                           sni_name="evil.example")
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(ALERT, DTLS_VERSION_12, 0, 0, b"\x01\x00")),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, cid_rec),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake(1, 0, ch))),
    ]
    write_pcap(path, packets)


def build_frag_mixed(path, first_type, second_type):
    # A ClientHello in two fragments whose handshake message headers
    # disagree on the type. Fragments of one message must agree on it
    # (RFC 6347 4.2.2): the message is logged under the type of the
    # fragment that completed it and the disagreement raises
    # dtls.conflicting_retransmission. Which half carries the SNI
    # decides whether a buffer lands, never whether the attempt is
    # visible.
    body = client_hello_body(supported_versions=[DTLS_VERSION_12],
                             sni_name="evil.example")
    half = len(body) // 2
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake_fragment(first_type, 0,
                                                    len(body), 0,
                                                    body[:half]))),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake_fragment(second_type, 0,
                                                    len(body), half,
                                                    body[half:]))),
    ]
    write_pcap(path, packets)


def build_type_decoy(path):
    # A one-byte certificate-typed decoy fragment carrying the
    # ClientHello's own first byte at the hello's message number and
    # length, then the hello delivered whole. The completion carries
    # the message: it is logged as the hello it is, with its SNI, and
    # the type disagreement raises dtls.conflicting_retransmission.
    body = client_hello_body(supported_versions=[DTLS_VERSION_12],
                             sni_name="evil.example")
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake_fragment(11, 0, len(body), 0,
                                                    body[:1]))),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake(1, 0, body))),
    ]
    write_pcap(path, packets)


def build_after_bad_record(path):
    # Two flows, each starting with a good ClientHello, then a
    # datagram pairing a broken handshake record with a second
    # ClientHello (RFC 6347 4.1.2.7: the invalid record is discarded,
    # the datagram is not). Flow A's bad record is a truncated
    # handshake header; flow B's declares a fragment longer than the
    # record. The second hello must be parsed in both.
    body1 = client_hello_body(supported_versions=[DTLS_VERSION_12],
                              sni_name="first.example")
    body2 = client_hello_body(supported_versions=[DTLS_VERSION_12],
                              cookie=b"ck", sni_name="second.example")
    hello1 = dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                         dtls_handshake(1, 0, body1))
    hello2 = dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 2,
                         dtls_handshake(1, 1, body2))
    bad_trunc = dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            b"\x01\x00\x00\x0a\x00\x01\x00\x00")
    # A header declaring the full message as this fragment while the
    # record carries only 16 bytes of it.
    bad_hdr = (bytes([1]) + len(body2).to_bytes(3, "big")
               + struct.pack("!H", 1) + (0).to_bytes(3, "big")
               + len(body2).to_bytes(3, "big"))
    oversized = dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            bad_hdr + b"\xaa" * 16)
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, hello1),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                bad_trunc + hello2),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT + 1, SERVER_PORT, hello1),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT + 1, SERVER_PORT,
                oversized + hello2),
    ]
    write_pcap(path, packets)


def build_quic_port(path):
    # A DTLS ClientHello on port 443 while QUIC is enabled on it.
    # QUIC's probe accepts the byte shapes DTLS (and TLS) records
    # start with, so DTLS has to be asked before QUIC, like TLS
    # already is; the hello must stay attributed to dtls.
    body = client_hello_body(supported_versions=[DTLS_VERSION_12],
                             sni_name="dtls-on-443.example")
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, 443,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(1, 0, body))),
    ]
    write_pcap(path, packets)


def build_nohash(path):
    # A plain DTLS 1.2 hello pair, run with --disable-hashing: the
    # JA3 string is not a hash and stays, the JA3 hash and the JA4
    # are not computed and do not appear, as for TLS.
    body = client_hello_body(supported_versions=[DTLS_VERSION_12],
                             sni_name="dtls.example.com")
    sh = server_hello_body()
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(1, 0, body))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(2, 0, sh))),
    ]
    write_pcap(path, packets)


def build_ack(path):
    # A plaintext DTLS 1.3 ACK (content type 26, epoch 0, RFC 9147 7)
    # between the two hello records of a 1.3 handshake: an ACK carries
    # no handshake message and nothing to log, it must be consumed
    # silently and must not be reported as an invalid record.
    ch = client_hello_body(supported_versions=[DTLS_VERSION_13,
                                              DTLS_VERSION_12],
                           sni_name="evil.example")
    ack_body = struct.pack("!HHH", 0, 1, 0)  # epochs 0..1, no ranges
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(1, 0, ch))),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(26, DTLS_VERSION_12, 0, 1, ack_body)),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(2, 0, sh13_body(bytes(range(32)))))),
    ]
    write_pcap(path, packets)


def build_certstatus(path):
    # An OCSP-stapled DTLS 1.2 server flight, one message per
    # datagram: ServerHello, Certificate, CertificateStatus (type 22)
    # and ServerHelloDone. CertificateStatus is a known message type:
    # it is logged by type, and it must not raise the unknown
    # handshake anomaly.
    cert_body = b"\x00\x00\x05" + b"\x00\x00\x02" + b"\x30\x00"
    cs_body = b"\x01" + b"\x00\x00\x02" + b"oc"
    packets = [
        ch_datagram(CLIENT_PORT, supported_versions=[DTLS_VERSION_12],
                    sni_name="evil.example"),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(2, 0, server_hello_body()))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake(11, 1, cert_body))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 2,
                            dtls_handshake(22, 2, cs_body))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 3,
                            dtls_handshake(14, 3, b"\x00"))),
    ]
    write_pcap(path, packets)


def build_flight_split(path):
    # A DTLS 1.2 flight split into one record per datagram: hellos,
    # then a cleartext application data record after the hellos (the
    # epoch has not switched yet), the CCS, and protected records on
    # both sides of the switch. Every datagram is framed, nothing
    # raises an anomaly, and the flow stays inspectable.
    packets = [
        ch_datagram(CLIENT_PORT, supported_versions=[DTLS_VERSION_12]),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(2, 0, server_hello_body()))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake(11, 1, b"\x00\x00\x05"
                                           + b"\x00\x00\x02\x30\x00"))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(APP_DATA, DTLS_VERSION_12, 0, 2,
                            b"cleartext-after")),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(CCS, DTLS_VERSION_12, 0, 3, b"\x01")),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 1, 0,
                            dtls_handshake(20, 2, b"\x11" * 12))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(APP_DATA, DTLS_VERSION_12, 1, 0, b"\x22" * 16)),
    ]
    write_pcap(path, packets)


def build_fragflood_first(path):
    # The same eviction flood delivered before the
    # split ClientHello rather than between its halves. The far-ahead
    # fragment starts never enter the queue at all, so the hello is
    # never the newest entry and cannot be evicted by the flood.
    evil = client_hello_body(sni_name="evil.example")
    half = len(evil) // 2
    packets = []
    for i in range(16):
        packets.append(
            udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                    dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1 + i,
                                dtls_handshake_fragment(1, 100 + i, 10, 0,
                                                        b"\x00"))))
    packets.append(
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake_fragment(1, 0, len(evil), 0,
                                                    evil[:half]))))
    packets.append(
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake_fragment(1, 0, len(evil), half,
                                                    evil[half:]))))
    write_pcap(path, packets)


def build_fraglength_first(path):
    # The length decoy arriving BEFORE the hello it
    # would interrupt. Order must not pick the outcome: both messages
    # are tracked at their (number, length), and the hello completes.
    evil = client_hello_body(sni_name="evil.example")
    half = len(evil) // 2
    write_pcap(path, [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake_fragment(1, 0, 10, 0, b"\x00"))),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake_fragment(1, 0, len(evil), 0,
                                                    evil[:half]))),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake_fragment(1, 0, len(evil), half,
                                                    evil[half:]))),
    ])


def build_farahead_whole(path):
    # A whole ClientHello at a wild message_seq
    # (delivered, it is complete), then an honest split hello at 0.
    # Complete messages are delivered whatever their number, and buy
    # the sender nothing downstream.

    good = client_hello_body(sni_name="good.example")
    evil = client_hello_body(sni_name="evil.example")
    half = len(evil) // 2
    write_pcap(path, [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(1, 40000, good))),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake_fragment(1, 0, len(evil), 0,
                                                    evil[:half]))),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake_fragment(1, 0, len(evil), half,
                                                    evil[half:]))),
    ])


def build_flood_tails(path):
    # The eviction flood as TAIL fragments (offset 9 of 10)
    # delivered before the split hello. The fragments queue like any
    # others and the pressure eats the flood's own highest numbers,
    # flagged, while the hello at the lowest number completes.
    evil = client_hello_body(sni_name="evil.example")
    half = len(evil) // 2
    packets = []
    for i in range(16):
        packets.append(
            udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                    dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1 + i,
                                dtls_handshake_fragment(1, 100 + i, 10, 9,
                                                        b"\x00"))))
    packets.append(
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake_fragment(1, 0, len(evil), 0,
                                                    evil[:half]))))
    packets.append(
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake_fragment(1, 0, len(evil), half,
                                                    evil[half:]))))
    write_pcap(path, packets)


def build_fraglength(path):
    # One 1-byte fragment claiming message_seq 0 of
    # a 10-byte message, between the halves of a split ClientHello at
    # the same number. A fragment of a different total length is not a
    # restart (a restart takes a new number): the hello in progress is
    # kept, the intruder dropped, and the episode is flagged.
    evil = client_hello_body(sni_name="evil.example")
    half = len(evil) // 2
    write_pcap(path, [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake_fragment(1, 0, len(evil), 0,
                                                    evil[:half]))),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake_fragment(1, 0, 10, 0, b"\x00"))),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake_fragment(1, 0, len(evil), half,
                                                    evil[half:]))),
    ])


def build_decoy(path, second_seq):
    # A second ClientHello that
    # repeats the message_seq, length and type of the delivered one
    # with different bytes (other SNI, other cookie) is not a
    # retransmission. second_seq 0 is the attack shape; 1 is the RFC
    # 6347 4.2.4 cookie answer (control).
    good = client_hello_body(supported_versions=[DTLS_VERSION_12],
                             sni_name="good.example")
    evil = client_hello_body(supported_versions=[DTLS_VERSION_12],
                             sni_name="evil.example")
    assert len(good) == len(evil)  # the identity must collide exactly
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(1, 0, good))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(3, 0,
                                          hello_verify_request_body(
                                              b"\xcc" * 16)))),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake(1, second_seq, evil))),
    ]
    write_pcap(path, packets)


def build_fragflood(path, between, seq_base=100):
    # A ClientHello in two fragments with 16 one-byte fragments of
    # other messages delivered between them. At seq_base 2 the flood
    # occupies the queue and the message-count limit is what bites:
    # eviction runs by number and drops the flood's own highest,
    # never the hello in progress, and says so
    # (reassembly_overflow). seq_base 0, interleaved between the
    # hello's halves, is the control.
    evil = client_hello_body(sni_name="evil.example")
    half = len(evil) // 2
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake_fragment(1, 0, len(evil), 0,
                                                    evil[:half]))),
    ]
    for i in range(between):
        packets.append(
            udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                    dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1 + i,
                                dtls_handshake_fragment(1, seq_base + i, 10, 0,
                                                        b"\x00"))))
    packets.append(
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 17,
                            dtls_handshake_fragment(1, 0, len(evil), half,
                                                    evil[half:]))))
    write_pcap(path, packets)


def build_fallback(path):
    # A DTLS 1.3 offer answered by a DTLS 1.2 ServerHello (RFC 9147 1:
    # the fallback for servers without 1.3). The final ServerHello
    # settles the version of the session: the client's later messages
    # must log as DTLS 1.2, not as the offer, and dtls.version must
    # match the selected |fe fd| in both directions.
    body = client_hello_body(supported_versions=[DTLS_VERSION_13,
                                                 DTLS_VERSION_12])
    cert = b"\x00\x00\x05" + b"\x00\x00\x02\x30\x00"
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(1, 0, body))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(2, 0, server_hello_body()))),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake(16, 1, cert))),
        udp_pkt(SERVER_IP, CLIENT_IP, SERVER_PORT, CLIENT_PORT,
                dtls_record(ALERT, DTLS_VERSION_12, 0, 1, b"\x01\x00")),
    ]
    write_pcap(path, packets)


def build_grease(path):
    # A ClientHello that carries GREASE values (RFC 8701) and the
    # look-alikes that a nibble test would also drop: two GREASE
    # ciphers and one 0xXaYa cipher, one GREASE extension type and
    # one 0xXaYa extension type. JA3 skips the sixteen real GREASE
    # values exactly as the TLS decoder does, and keeps the
    # look-alikes; the logged extension list keeps both (wire data).
    grease_ext = ext(0x0A0A, b"") + ext(0x0A1A, b"")
    groups = ext(10, struct.pack("!H", 6) + struct.pack(
        "!HHH", 0x3A3A, 0x001D, 0x0017))
    extra = (sni_ext("evil.example") + grease_ext + groups
             + ec_point_formats_ext([0])
             + signature_algorithms_ext([0x0403])
             + supported_versions_ext([DTLS_VERSION_12]))
    # client_hello_body() brings its own SNI/groups/signature_algorithms;
    # this hello replaces the cipher list and adds the GREASE items.
    base = client_hello_body(supported_versions=[DTLS_VERSION_12],
                             extra_exts=grease_ext)
    # splice in the GREASE cipher at the head of the cipher list:
    suites_at = base.find(struct.pack("!H", 0xC02F))
    body = (base[:suites_at - 2] + struct.pack("!H", 12)
            + struct.pack("!HHHHHH", 0x1A1A, 0x0A0A, 0x1A0A,
                          0xC02F, 0xC02B, 0xC030)
            + base[suites_at + 18:])
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 0,
                            dtls_handshake(1, 0, body))),
    ]
    write_pcap(path, packets)



def build_flood_near(path, count, seq_base):
    # A flood of one-byte head fragments at admitted numbers, before
    # the split hello: next-in-line (count 16, base 1), or wrapped
    # behind (base 40000). Eviction runs by number, so the hello at 0
    # survives whichever way the queue fills.
    evil = client_hello_body(sni_name="evil.example")
    half = len(evil) // 2
    packets = []
    for i in range(count):
        packets.append(
            udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                    dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, i,
                                dtls_handshake_fragment(1, seq_base + i, 10,
                                                        0, b"\x00"))))
    packets.append(
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, count,
                            dtls_handshake_fragment(1, 0, len(evil), 0,
                                                    evil[:half]))))
    packets.append(
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, count + 1,
                            dtls_handshake_fragment(1, 0, len(evil), half,
                                                    evil[half:]))))
    write_pcap(path, packets)


def build_length_decoys(path, decoys):
    # The length decoys of the hello's number arriving before it, two
    # slots full. Up to two lengths coexist; a third is refused.
    evil = client_hello_body(sni_name="evil.example")
    half = len(evil) // 2
    packets = []
    for i in range(decoys):
        packets.append(
            udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                    dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, i,
                                dtls_handshake_fragment(1, 0, 10 + i, 0,
                                                        b"\x00"))))
    packets.append(
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, decoys,
                            dtls_handshake_fragment(1, 0, len(evil), 0,
                                                    evil[:half]))))
    packets.append(
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, decoys + 1,
                            dtls_handshake_fragment(1, 0, len(evil), half,
                                                    evil[half:]))))
    write_pcap(path, packets)


def build_length_decoys_unfrag(path, decoys=2):
    # The same two length decoys at the hello's number, but the hello
    # arrives whole: an unfragmented message completes on arrival and
    # needs no slot, so the decoys cannot blind it. This is the shape
    # honest clients actually send.
    evil = client_hello_body(sni_name="evil.example")
    packets = []
    for i in range(decoys):
        packets.append(
            udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                    dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, i,
                                dtls_handshake_fragment(1, 0, 10 + i, 0,
                                                        b"\x00"))))
    packets.append(
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, decoys,
                            dtls_handshake_fragment(1, 0, len(evil), 0,
                                                    evil))))
    write_pcap(path, packets)


def build_stepping_zeros(path, count):
    # A burst of whole zero-length messages, each 64 numbers ahead of
    # the last, then a split hello: there is no baseline to walk, the
    # hello is the lowest outstanding number and it completes.
    evil = client_hello_body(sni_name="evil.example")
    half = len(evil) // 2
    zeros = b"".join(
        dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, k % 2**16,
                    dtls_handshake(0, (64 * k) & 0xFFFF, b""))
        for k in range(1, count + 1))
    packets = [
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT, zeros),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 1,
                            dtls_handshake_fragment(1, 0, len(evil), 0,
                                                    evil[:half]))),
        udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, 2,
                            dtls_handshake_fragment(1, 0, len(evil), half,
                                                    evil[half:]))),
    ]
    write_pcap(path, packets)


def build_budget_evict(path, short=False):
    # Byte-budget pressure with the hello waiting LAST, as in a real
    # opening flight that trails retransmitted certificates: first
    # fragments of Certificate-type messages A (message_seq 1) and B
    # (2), 64 KiB each in 16 KiB fragments, then the hello's first
    # half at 0. A completes its fill to one byte short; B fills
    # while the queue's own accounting (64 bytes of overhead per
    # stored fragment) stays inside the 128 KiB budget; the attack
    # adds B's last fragment, which tips it over. Eviction by number
    # drops B, the highest, flagged as reassembly_overflow, and the
    # hello - which the old arrival-order trim would have dropped as
    # the newest entry, in silence - finishes. short=True is the
    # control: B one fragment short, nothing evicted.
    evil = client_hello_body(sni_name="evil.example")
    half = len(evil) // 2
    chunk = 16000
    ovh = 64
    total = 65536
    budget = 128 * 1024
    seqn = [0]
    packets = []
    def rec(payload):
        packets.append(
            udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                    dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, seqn[0],
                                payload)))
        seqn[0] += 1
    used = 0
    off = 0
    while off < total - 1:
        n = min(chunk, total - 1 - off)
        rec(dtls_handshake_fragment(11, 1, total, off, b"\x00" * n))
        used += n + ovh
        off += n
    n = min(chunk, total - 1)
    rec(dtls_handshake_fragment(11, 2, total, 0, b"\x00" * n))
    used += n + ovh
    rec(dtls_handshake_fragment(1, 0, len(evil), 0, evil[:half]))
    used += half + ovh
    off = n
    while off < total - 1 and used + min(chunk, total - 1 - off) + ovh <= budget:
        n = min(chunk, total - 1 - off)
        rec(dtls_handshake_fragment(11, 2, total, off, b"\x00" * n))
        used += n + ovh
        off += n
    if not short and off < total - 1:
        n = min(chunk, total - 1 - off)
        assert used + n + ovh > budget
        rec(dtls_handshake_fragment(11, 2, total, off, b"\x00" * n))
    rec(dtls_handshake_fragment(11, 1, total, total - 1, b"\x00"))
    rec(dtls_handshake_fragment(1, 0, len(evil), half, evil[half:]))
    write_pcap(path, packets)



def build_frag_overlap(path, rev=False):
    # Two different bodies for the first range of one message: the
    # first half of a good ClientHello, then the first half of an
    # evil one (rev: the other order), then the tail. The later bytes
    # win, as in OpenSSL, and the rewrite is flagged; the tail closes
    # with the winner's bytes so the hello is the winner whole.
    good = client_hello_body(sni_name="good.example")
    evil = client_hello_body(sni_name="evil.example")
    n = len(client_hello_body(sni_name="x.example")) - 30
    first, second = (evil, good) if rev else (good, evil)
    tail = evil if rev else good
    tail = second[n:]
    seqn = [0]
    packets = []
    def rec(payload):
        packets.append(
            udp_pkt(CLIENT_IP, SERVER_IP, CLIENT_PORT, SERVER_PORT,
                    dtls_record(HANDSHAKE, DTLS_VERSION_12, 0, seqn[0],
                                payload)))
        seqn[0] += 1
    rec(dtls_handshake_fragment(1, 0, len(second), 0, first[:n]))
    rec(dtls_handshake_fragment(1, 0, len(second), 0, second[:n]))
    rec(dtls_handshake_fragment(1, 0, len(second), n, second[n:]))
    write_pcap(path, packets)


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    kind, path = sys.argv[1], sys.argv[2]
    builders = {
        "basics": build_basics,
        "frag-retrans": build_frag_retrans,
        "dtls13": build_dtls13,
        "dtls13-server": build_dtls13_server,
        "toserver-sh": build_toserver_sh,
        "midstream": build_midstream,
        "ext-unknown": build_ext_unknown,
        "frag": lambda p: build_fragmented(p, out_of_order=False),
        "frag-ooo": lambda p: build_fragmented(p, out_of_order=True),
        "records": build_records,
        "errors": build_errors,
        "dtls10": build_dtls10,
        "negative": build_negative,
        "hrr": build_hrr,
        "hvr": build_hvr,
        "garbage-sh": build_garbage_sh,
        "decoy-ch": lambda p: build_decoy(p, 0),
        "decoy-ch-rfc": lambda p: build_decoy(p, 1),
        "frag-flood": lambda p: build_fragflood(p, 16, seq_base=2),
        "frag-flood-rfc": lambda p: build_fragflood(p, 0),
        "frag-flood-first": build_fragflood_first,
        "frag-length": build_fraglength,
        "frag-length-first": build_fraglength_first,
        "farahead-whole": build_farahead_whole,
        "flood-tails": build_flood_tails,
        "flood-near": lambda p: build_flood_near(p, 16, 1),
        "flood-wrapped": lambda p: build_flood_near(p, 16, 40000),
        "length-decoys": lambda p: build_length_decoys(p, 2),
        "length-decoys-unfrag": lambda p: build_length_decoys_unfrag(p),
        "stepping-zeros": lambda p: build_stepping_zeros(p, 513),
        "budget-evict": build_budget_evict,
        "budget-evict-rfc": lambda p: build_budget_evict(p, short=True),
        "frag-overlap": lambda p: build_frag_overlap(p, False),
        "frag-overlap-rev": lambda p: build_frag_overlap(p, True),
        "frag-length-first": build_fraglength_first,
        "farahead-whole": build_farahead_whole,
        "flood-tails": build_flood_tails,
        "bad-record": build_bad_record,
        "cid-after": build_cid_after,
        "cid12-after": build_cid12_after,
        "cid-first": build_cid_first,
        "frag-lastcert": lambda p: build_frag_mixed(p, 1, 11),
        "frag-firstcert": lambda p: build_frag_mixed(p, 11, 1),
        "ack": build_ack,
        "certstatus": build_certstatus,
        "flight-split": build_flight_split,
        "fallback": build_fallback,
        "grease": build_grease,
        "type-decoy": build_type_decoy,
        "after-bad-record": build_after_bad_record,
        "quic-port": build_quic_port,
        "nohash": build_nohash,
    }
    if kind not in builders:
        print(f"unknown kind {kind}; choose from {sorted(builders)}")
        sys.exit(1)
    builders[kind](path)


if __name__ == "__main__":
    main()
