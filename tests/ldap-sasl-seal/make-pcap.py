#!/usr/bin/env python3
"""Generate input.pcap for the ldap-sasl-seal Suricata-Verify test."""

import struct
from scapy.all import Ether, IP, Raw, TCP, wrpcap

CLIENT_MAC = "00:01:02:03:04:05"
SERVER_MAC = "05:04:03:02:01:00"
LDAP_PORT = 389


def ber_tlv(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 0x80:
        length = bytes([n])
    elif n < 0x100:
        length = bytes([0x81, n])
    else:
        length = bytes([0x82, (n >> 8) & 0xFF, n & 0xFF])
    return bytes([tag]) + length + value


def ber_int(val: int) -> bytes:
    return ber_tlv(0x02, bytes([val]))


def ber_enum(val: int) -> bytes:
    return ber_tlv(0x0A, bytes([val]))


def ber_octets(val: bytes) -> bytes:
    return ber_tlv(0x04, val)


def ldap_msg(msg_id: int, op: bytes) -> bytes:
    return ber_tlv(0x30, ber_int(msg_id) + op)


def sasl_bind_request(msg_id: int, mechanism: bytes, creds: bytes) -> bytes:
    sasl = ber_tlv(0xA3, ber_octets(mechanism) + ber_octets(creds))
    body = ber_int(3) + ber_octets(b"") + sasl
    return ldap_msg(msg_id, ber_tlv(0x60, body))


def bind_response(msg_id: int, result_code: int, server_creds: bytes = b"") -> bytes:
    body = ber_enum(result_code) + ber_octets(b"") + ber_octets(b"")
    if server_creds:
        body += ber_tlv(0x87, server_creds)
    return ldap_msg(msg_id, ber_tlv(0x61, body))


def search_request(msg_id: int, base_dn: bytes, attr: bytes, val: bytes) -> bytes:
    eq_filter = ber_tlv(0xA3, ber_octets(attr) + ber_octets(val))
    body = (
        ber_octets(base_dn)
        + ber_enum(0)  # baseObject
        + ber_enum(0)  # neverDerefAliases
        + ber_int(0)  # sizeLimit
        + ber_int(0)  # timeLimit
        + ber_tlv(0x01, b"\x00")  # typesOnly = false
        + eq_filter
        + ber_tlv(0x30, b"")  # attributes: empty
    )
    return ldap_msg(msg_id, ber_tlv(0x63, body))


def search_result_done(msg_id: int, result_code: int = 0) -> bytes:
    body = ber_enum(result_code) + ber_octets(b"") + ber_octets(b"")
    return ldap_msg(msg_id, ber_tlv(0x65, body))


def unbind_request(msg_id: int) -> bytes:
    return ldap_msg(msg_id, ber_tlv(0x42, b""))


def sasl_wrap(payload: bytes) -> bytes:
    """RFC 4422 Section 3.7: 4-octet big-endian buffer length + wrapped token."""
    return struct.pack(">I", len(payload)) + payload


class FlowBuilder:
    def __init__(self, packets, src_ip, dst_ip, sport, c_seq=1000, s_seq=5000):
        self.packets = packets
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.sport = sport
        self.c_seq = c_seq
        self.s_seq = s_seq

    def _add(self, pkt):
        pkt.time = 1_700_000_000 + len(self.packets) / 1000
        self.packets.append(pkt)

    def _c(self, flags="A", payload=b""):
        pkt = (
            Ether(src=CLIENT_MAC, dst=SERVER_MAC)
            / IP(src=self.src_ip, dst=self.dst_ip)
            / TCP(
                sport=self.sport,
                dport=LDAP_PORT,
                seq=self.c_seq,
                ack=self.s_seq,
                flags=flags,
            )
        )
        if payload:
            pkt /= Raw(payload)
        self._add(pkt)
        self.c_seq += len(payload)
        if "S" in flags or "F" in flags:
            self.c_seq += 1

    def _s(self, flags="A", payload=b""):
        pkt = (
            Ether(src=SERVER_MAC, dst=CLIENT_MAC)
            / IP(src=self.dst_ip, dst=self.src_ip)
            / TCP(
                sport=LDAP_PORT,
                dport=self.sport,
                seq=self.s_seq,
                ack=self.c_seq,
                flags=flags,
            )
        )
        if payload:
            pkt /= Raw(payload)
        self._add(pkt)
        self.s_seq += len(payload)
        if "S" in flags or "F" in flags:
            self.s_seq += 1

    def handshake(self):
        self._c("S")
        self._s("SA")
        self._c("A")

    def client_send(self, payload: bytes):
        self._c("PA", payload)
        self._s("A")

    def server_send(self, payload: bytes):
        self._s("PA", payload)
        self._c("A")

    def close(self):
        self._c("FA")
        self._s("FA")
        self._c("A")


def main():
    packets = []

    # Simulated GSS-API RFC 4121 wrap tokens (signed/sealed SASL buffers)
    gss_wrap_req_1 = sasl_wrap(
        bytes.fromhex(
            "050406ff000000000000000000000001"
            "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        )
    )
    gss_wrap_resp_1 = sasl_wrap(
        bytes.fromhex(
            "050407ff000000000000000000000001"
            "112233445566778899aabbccddeeff00"
            "0102030405060708"
        )
    )
    gss_wrap_req_2 = sasl_wrap(
        bytes.fromhex(
            "050406ff000000000000000000000002"
            "cafebabedeadbeef"
        )
    )

    # Flow 1: Multi-stage GSS-SPNEGO SASL bind followed by SASL-sealed PDUs.
    # The first wrapped PDU triggers the SASL security layer transition and
    # subsequent wrapped PDUs in both directions are ignored without parser
    # errors or dangling LDAP PDU frames.
    f1 = FlowBuilder(packets, "10.0.0.1", "10.0.0.2", 40001, 1000, 5000)
    f1.handshake()
    f1.client_send(
        sasl_bind_request(1, b"GSS-SPNEGO", b"\x60\x06\x06\x02\x2b\x06\x01\x05")
    )
    f1.server_send(bind_response(1, 14, b"\xa1\x06\x30\x04\x0a\x01\x01\x00"))
    f1.client_send(
        sasl_bind_request(2, b"GSS-SPNEGO", b"\xa1\x06\x30\x04\x04\x02\xaa\xbb")
    )
    f1.server_send(bind_response(2, 0, b"\xa1\x05\x30\x03\x0a\x01\x00"))
    f1.client_send(gss_wrap_req_1)
    f1.server_send(gss_wrap_resp_1)
    f1.client_send(gss_wrap_req_2)
    f1.close()

    # Flow 2: SASL bind that negotiates auth-only (no security layer).
    # Plaintext LDAP PDUs follow and must keep parsing cleanly.
    f2 = FlowBuilder(packets, "10.0.0.3", "10.0.0.4", 40002, 2000, 6000)
    f2.handshake()
    f2.client_send(sasl_bind_request(1, b"GSS-SPNEGO", b"\x60\x04\x01\x02\x03\x04"))
    f2.server_send(bind_response(1, 0))
    f2.client_send(search_request(2, b"dc=example,dc=com", b"objectClass", b"top"))
    f2.server_send(search_result_done(2, 0))
    f2.client_send(unbind_request(3))
    f2.close()

    # Flow 3: Failed SASL bind (invalidCredentials = 49) followed by non-LDAP
    # bytes. No security layer was negotiated, so the parser must error.
    f3 = FlowBuilder(packets, "10.0.0.5", "10.0.0.6", 40003, 3000, 7000)
    f3.handshake()
    f3.client_send(sasl_bind_request(1, b"GSS-SPNEGO", b"\x60\x04\x01\x02\x03\x04"))
    f3.server_send(bind_response(1, 49))
    f3.client_send(gss_wrap_req_1)
    f3.close()

    # Flow 4: Auth-only SASL bind followed by a plaintext SearchRequest and then
    # invalid bytes. Once plaintext LDAP parses after the bind, sasl_bound is
    # cleared and subsequent invalid data must still raise invalid_data.
    f4 = FlowBuilder(packets, "10.0.0.7", "10.0.0.8", 40004, 4000, 8000)
    f4.handshake()
    f4.client_send(sasl_bind_request(1, b"GSS-SPNEGO", b"\x60\x04\x01\x02\x03\x04"))
    f4.server_send(bind_response(1, 0))
    f4.client_send(search_request(2, b"dc=example,dc=com", b"objectClass", b"top"))
    f4.client_send(gss_wrap_req_1)
    f4.close()

    # Malformed LDAP PDU starting with a 0x30 SEQUENCE header (invalid op 0xff)
    malformed_ldap_seq = bytes.fromhex("3005020102ff00")

    # Flow 5: Successful SASL bind immediately followed by a malformed LDAP PDU
    # starting with 0x30 (SEQUENCE) from the client. Must not be swallowed as a
    # SASL security layer.
    f5 = FlowBuilder(packets, "10.0.0.9", "10.0.0.10", 40005, 5000, 9000)
    f5.handshake()
    f5.client_send(sasl_bind_request(1, b"GSS-SPNEGO", b"\x60\x04\x01\x02\x03\x04"))
    f5.server_send(bind_response(1, 0))
    f5.client_send(malformed_ldap_seq)
    f5.close()

    # Flow 6: Rogue server replies BindResponse(success) immediately followed by
    # a malformed 0x30 LDAP PDU in the same segment. Must raise invalid_data and
    # a parser error instead of being swallowed.
    f6 = FlowBuilder(packets, "10.0.0.11", "10.0.0.12", 40006, 6000, 10000)
    f6.handshake()
    f6.client_send(sasl_bind_request(1, b"GSS-SPNEGO", b"\x60\x04\x01\x02\x03\x04"))
    f6.server_send(bind_response(1, 0) + malformed_ldap_seq)
    f6.close()

    wrpcap("input.pcap", packets)


if __name__ == "__main__":
    main()
