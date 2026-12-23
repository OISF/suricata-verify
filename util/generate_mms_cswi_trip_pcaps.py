#!/usr/bin/env python3
"""
Generate IEC 61850 MMS CSWI trip (分闸) pcaps for ics-dev-state-change.rules.

Scenarios (DOMAIN=LD0, LN=CSWI1$CO$Pos):
  sbo-positive     SBOw(false) -> Oper(false)     expect alert 9000010
  sbo-cancel-oper  SBOw(false) -> Cancel -> Oper  expect no 9000010
  sbo-close        SBOw(true)  -> Oper(true)      expect no 9000010 (合闸)
  oper-only        Oper(false) only               expect no 9000010 (no SBOw)

Run from suricata-verify with Scapy installed:
  python3 util/generate_mms_cswi_trip_pcaps.py --case all
  python3 util/generate_mms_cswi_trip_pcaps.py --case sbo-positive -o /tmp/trip

The CLI completes the legacy Initiate exchange before writing each input.pcap.
The SBOw order fixtures reuse the packet builders without this conversion.
"""

import argparse
import struct
from pathlib import Path
from tempfile import TemporaryDirectory

from scapy.all import Ether, IP, Raw, TCP, wrpcap

from complete_mms_control_pcaps import complete_capture


ALERTS_DIR = Path(__file__).resolve().parents[1] / "tests-industrial" / "mms" / "alerts"


# ---------------------------------------------------------------------------
# BER / TLV primitives (reused from generate_mms_read_data_choice_pcap.py)
# ---------------------------------------------------------------------------

def ber_len(length):
    if length < 0x80:
        return bytes([length])
    if length < 0x100:
        return bytes([0x81, length])
    return bytes([0x82, (length >> 8) & 0xFF, length & 0xFF])


def tlv(tag, value):
    return bytes([tag]) + ber_len(len(value)) + value


def ber_unsigned_content(value):
    if value == 0:
        return b"\x00"
    length = (value.bit_length() + 7) // 8
    content = value.to_bytes(length, "big")
    if content[0] & 0x80:
        content = b"\x00" + content
    return content


def ber_signed_content(value):
    for length in range(1, 9):
        try:
            content = value.to_bytes(length, "big", signed=True)
        except OverflowError:
            continue
        if int.from_bytes(content, "big", signed=True) != value:
            continue
        if length == 1:
            return content
        redundant_positive = value >= 0 and content[0] == 0x00 and (content[1] & 0x80) == 0
        redundant_negative = value < 0 and content[0] == 0xFF and (content[1] & 0x80) != 0
        if not redundant_positive and not redundant_negative:
            return content
    raise ValueError(f"integer out of supported range: {value}")


def ber_integer(value):
    return tlv(0x02, ber_signed_content(value))


def visible_string(value):
    return tlv(0x1A, value.encode("ascii"))


# ---------------------------------------------------------------------------
# TPKT / COTP framing
# ---------------------------------------------------------------------------

def tpkt_cotp_dt(payload):
    cotp = b"\x02\xF0\x80"
    length = 4 + len(cotp) + len(payload)
    return b"\x03\x00" + length.to_bytes(2, "big") + cotp + payload


def presentation_data_mms(mms_pdu):
    """Wrap MMS PDU for data-transfer phase:
    Session Give Tokens (01 00) + Data Transfer (01 00) +
    Presentation fully-encoded-data [APPLICATION 1] (0x61) +
      PDV-list SEQUENCE: context-id=3 + single-ASN1-type [0]
    """
    pdv = ber_integer(3) + tlv(0xA0, mms_pdu)
    return b"\x01\x00\x01\x00" + tlv(0x61, tlv(0x30, pdv))


def session_len(length):
    """Encode Session layer length (ISO 8327-1 §8.2).
    NOT the same as BER length encoding:
      0..254:   single byte
      255+:     0xFF + 2-byte big-endian
    """
    if length <= 254:
        return bytes([length])
    return b"\xFF" + length.to_bytes(2, "big")


def session_param(param_type, value):
    """Build a Session parameter TLV (type + length + value)."""
    return bytes([param_type]) + session_len(len(value)) + value


def session_init_mms(spdu_type, acse_tag, mms_pdu):
    """Wrap MMS Initiate PDU in the full OSI stack:
    Session CONNECT(0x0D)/ACCEPT(0x0E) +
    Presentation CP-type/CPA-type (SET 0x31) +
      normal-mode-parameters [2] (0xA2) +
        fully-encoded-data [APPLICATION 1] (0x61) +
          PDV-list entry:
            context-id=1 (ACSE): AARQ/AARE with user-information → EXTERNAL → MMS PDU

    MMS PDU is carried only inside the ACSE user-information EXTERNAL.
    No separate context-id=3 PDV-list entry during association setup.
    """
    # MMS application-context OID: 1.0.9506.2.3
    mms_context_oid = b"\x28\xCA\x22\x02\x03"
    # ACSE abstract-syntax / transfer-syntax OID: 2.2.1.0.1
    acse_oid = b"\x52\x01\x00\x01"
    # BER transfer-syntax OID: 2.1.1 (first two arcs: 2*40+1=0x51, third arc: 0x01)
    ber_transfer_syntax_oid = b"\x51\x01"
    # MMS abstract-syntax OID: 1.0.9506.2.1
    mms_abstract_oid = b"\x28\xCA\x22\x02\x01"

    # --- Layer 1: EXTERNAL wrapping MMS PDU ---
    # EXTERNAL ::= [UNIVERSAL 8] IMPLICIT SEQUENCE {
    #   direct-reference       OID OPTIONAL,       -- transfer-syntax
    #   indirect-reference     INTEGER OPTIONAL,    -- presentation-context-id
    #   encoding CHOICE { single-ASN1-type [0] }
    # }
    external_body = tlv(0x06, ber_transfer_syntax_oid)  # direct-reference: 2.1.1
    external_body += ber_integer(3)                      # indirect-reference: 3 (MMS context)
    external_body += tlv(0xA0, mms_pdu)                  # encoding: single-ASN1-type [0]
    external = tlv(0x28, external_body)

    # --- Layer 2: ACSE AARQ (0x60) or AARE (0x61) ---
    acse_body = b""
    if acse_tag == 0x60:
        # AARQ: application-context-name [1]
        acse_body += tlv(0xA1, tlv(0x06, mms_context_oid))
    else:
        # AARE: application-context-name [1] + result [2] + result-source-diagnostic [3]
        acse_body += tlv(0xA1, tlv(0x06, mms_context_oid))
        acse_body += tlv(0xA2, ber_integer(0))  # result = accepted(0)
        # result-source-diagnostic [3]: acse-service-user [1] = null(0)
        acse_body += tlv(0xA3, tlv(0xA1, ber_integer(0)))
    acse_body += tlv(0xBE, external)   # user-information [30] IMPLICIT
    acse = tlv(acse_tag, acse_body)

    # --- Layer 3: PDV-list entry (ACSE only) ---
    # During association setup, only one PDV-list entry for context-id=1 (ACSE).
    # The MMS PDU is carried inside the ACSE user-information EXTERNAL.
    acse_pdv = tlv(0x30, ber_integer(1) + tlv(0xA0, acse))

    # --- Layer 4: fully-encoded-data [APPLICATION 1] = 0x61 ---
    fed = tlv(0x61, acse_pdv)

    # --- Layer 5: Presentation CP-type / CPA-type ---
    mode_selector = tlv(0xA0, tlv(0x80, b"\x01"))  # mode-value [0] IMPLICIT INTEGER = normal-mode(1)

    if spdu_type == 0x0D:
        # CP-type: presentation-context-definition-list [4]
        ctx_def_1 = tlv(0x30, ber_integer(1)
                        + tlv(0x06, acse_oid)
                        + tlv(0x30, tlv(0x06, acse_oid)))
        ctx_def_3 = tlv(0x30, ber_integer(3)
                        + tlv(0x06, mms_abstract_oid)
                        + tlv(0x30, tlv(0x06, acse_oid)))
        context_def_list = tlv(0xA4, ctx_def_1 + ctx_def_3)
        normal_mode = tlv(0xA2, context_def_list + fed)
    else:
        # CPA-type: presentation-context-definition-result-list [5]
        # Each Result-list item SEQUENCE: result [0] IMPLICIT INTEGER = acceptance(0),
        #   transfer-syntax-name [1] IMPLICIT OID
        accept_result = tlv(0x30, tlv(0x80, b"\x00") + tlv(0x81, acse_oid))
        context_result_list = tlv(0xA5, accept_result + accept_result)
        normal_mode = tlv(0xA2, context_result_list + fed)

    cp = tlv(0x31, mode_selector + normal_mode)

    # --- Layer 6: Session SPDU ---
    # Connect Accept Item (05)
    cai_body = bytes([0x13, 0x01, 0x00,    # Protocol Options: 0
                      0x16, 0x01, 0x02])    # Version Number: 2
    session_body = session_param(0x05, cai_body)
    # Session Requirement (14): Duplex functional unit (0x0002)
    session_body += session_param(0x14, b"\x00\x02")
    # Calling SS-user Reference (33)
    session_body += session_param(0x33, b"\x00\x01")
    # Called SS-user Reference (34)
    session_body += session_param(0x34, b"\x00\x01")
    # Session User Data (C1) — contains the Presentation layer
    session_body += session_param(0xC1, cp)

    return bytes([spdu_type]) + session_len(len(session_body)) + session_body


def tpkt_cotp_mms(mms_pdu):
    """Wrap MMS data PDU in TPKT/COTP/Session/Presentation."""
    return tpkt_cotp_dt(presentation_data_mms(mms_pdu))


def tpkt_cotp_mms_init(spdu_type, acse_tag, mms_pdu):
    """Wrap MMS Initiate PDU in TPKT/COTP/Session CONNECT or ACCEPT."""
    return tpkt_cotp_dt(session_init_mms(spdu_type, acse_tag, mms_pdu))


def tpkt_cotp_cr():
    cotp = b"\x0E\xE0\x00\x00\x00\x06\x00\xC1\x02\x00\x02\xC2\x02\x00\x01"
    length = 4 + len(cotp)
    return b"\x03\x00" + length.to_bytes(2, "big") + cotp


def tpkt_cotp_cc():
    cotp = b"\x11\xD0\x00\x06\x00\x04\x00\xC1\x02\x00\x02\xC2\x02\x00\x02\xC0\x01\x0A"
    length = 4 + len(cotp)
    return b"\x03\x00" + length.to_bytes(2, "big") + cotp


# ---------------------------------------------------------------------------
# TCP session helper (reused from generate_mms_read_data_choice_pcap.py)
# ---------------------------------------------------------------------------

class TcpSession:
    CLIENT_MAC = "00:11:22:33:44:55"
    SERVER_MAC = "00:66:77:88:99:aa"

    def __init__(self):
        self.pkts = []
        self.client_seq = 1000
        self.server_seq = 2000
        self.client_ip = "10.10.10.1"
        self.server_ip = "10.10.10.2"
        self.client_port = 49152
        self.server_port = 102
        self.ts = 1000.0

    def ether_ip(self, src_ip, dst_ip):
        if src_ip == self.client_ip:
            src_mac, dst_mac = self.CLIENT_MAC, self.SERVER_MAC
        else:
            src_mac, dst_mac = self.SERVER_MAC, self.CLIENT_MAC
        return (
            Ether(src=src_mac, dst=dst_mac)
            / IP(src=src_ip, dst=dst_ip)
        )

    def add(self, pkt):
        pkt.time = self.ts
        self.pkts.append(pkt)
        self.ts += 0.001

    def handshake(self):
        self.add(
            self.ether_ip(self.client_ip, self.server_ip)
            / TCP(sport=self.client_port, dport=self.server_port,
                  flags="S", seq=self.client_seq)
        )
        self.client_seq += 1
        self.add(
            self.ether_ip(self.server_ip, self.client_ip)
            / TCP(sport=self.server_port, dport=self.client_port,
                  flags="SA", seq=self.server_seq, ack=self.client_seq)
        )
        self.server_seq += 1
        self.add(
            self.ether_ip(self.client_ip, self.server_ip)
            / TCP(sport=self.client_port, dport=self.server_port,
                  flags="A", seq=self.client_seq, ack=self.server_seq)
        )

    def client_send(self, data):
        self.add(
            self.ether_ip(self.client_ip, self.server_ip)
            / TCP(sport=self.client_port, dport=self.server_port,
                  flags="PA", seq=self.client_seq, ack=self.server_seq)
            / Raw(load=data)
        )
        self.client_seq += len(data)
        self.add(
            self.ether_ip(self.server_ip, self.client_ip)
            / TCP(sport=self.server_port, dport=self.client_port,
                  flags="A", seq=self.server_seq, ack=self.client_seq)
        )

    def server_send(self, data):
        self.add(
            self.ether_ip(self.server_ip, self.client_ip)
            / TCP(sport=self.server_port, dport=self.client_port,
                  flags="PA", seq=self.server_seq, ack=self.client_seq)
            / Raw(load=data)
        )
        self.server_seq += len(data)
        self.add(
            self.ether_ip(self.client_ip, self.server_ip)
            / TCP(sport=self.client_port, dport=self.server_port,
                  flags="A", seq=self.client_seq, ack=self.server_seq)
        )

    def teardown(self):
        self.add(
            self.ether_ip(self.client_ip, self.server_ip)
            / TCP(sport=self.client_port, dport=self.server_port,
                  flags="FA", seq=self.client_seq, ack=self.server_seq)
        )
        self.client_seq += 1
        self.add(
            self.ether_ip(self.server_ip, self.client_ip)
            / TCP(sport=self.server_port, dport=self.client_port,
                  flags="A", seq=self.server_seq, ack=self.client_seq)
        )
        self.add(
            self.ether_ip(self.server_ip, self.client_ip)
            / TCP(sport=self.server_port, dport=self.client_port,
                  flags="FA", seq=self.server_seq, ack=self.client_seq)
        )
        self.server_seq += 1
        self.add(
            self.ether_ip(self.client_ip, self.server_ip)
            / TCP(sport=self.client_port, dport=self.server_port,
                  flags="A", seq=self.client_seq, ack=self.server_seq)
        )


# ---------------------------------------------------------------------------
# MMS PDU construction
# ---------------------------------------------------------------------------

def mms_initiate_request():
    body = tlv(0x80, ber_unsigned_content(1024))
    body += tlv(0x81, ber_unsigned_content(5))
    body += tlv(0x82, ber_unsigned_content(5))
    body += tlv(0x83, ber_unsigned_content(4))
    return tlv(0xA8, body)


def mms_initiate_response():
    body = tlv(0x80, ber_unsigned_content(1024))
    body += tlv(0x81, ber_unsigned_content(5))
    body += tlv(0x82, ber_unsigned_content(5))
    body += tlv(0x83, ber_unsigned_content(4))
    return tlv(0xA9, body)


def mms_confirmed_request(invoke_id, service_tag, service_body):
    body = ber_integer(invoke_id) + tlv(service_tag, service_body)
    return tlv(0xA0, body)


def mms_confirmed_response(invoke_id, service_tag, service_body):
    body = ber_integer(invoke_id) + tlv(service_tag, service_body)
    return tlv(0xA1, body)


def object_name_domain_specific(domain, item):
    return tlv(0xA1, visible_string(domain) + visible_string(item))


def variable_access_specification_list(names):
    """Build variableAccessSpecification as listOfVariable [0].

    VariableAccessSpecification ::= CHOICE {
        listOfVariable  [0] IMPLICIT SEQUENCE OF ...  → tag 0xA0
        variableListName [1] ObjectName               → tag 0xA1
    }
    """
    entries = b""
    for name in names:
        entries += tlv(0x30, tlv(0xA0, name))
    return tlv(0xA0, entries)


# ---------------------------------------------------------------------------
# Data CHOICE constructors (MMS Data types)
# Tag mapping: boolean=[3], bit-string=[4], integer=[5], unsigned=[6],
#              octet-string=[9], utc-time=[17], structure=[2](constructed)
# ---------------------------------------------------------------------------

def data(tag, content, constructed=False):
    tag_byte = (0xA0 if constructed else 0x80) | tag
    return tlv(tag_byte, content)


def data_boolean(value):
    return data(3, b"\xFF" if value else b"\x00")


def data_integer(value):
    return data(5, ber_signed_content(value))


def data_unsigned(value):
    return data(6, ber_unsigned_content(value))


def data_octet_string(value):
    return data(9, value)


def data_bit_string(unused_bits, value_bytes):
    return data(4, bytes([unused_bits]) + value_bytes)


def data_utc_time(seconds, fraction, quality):
    content = seconds.to_bytes(4, "big")
    content += fraction.to_bytes(3, "big")
    content += bytes([quality])
    return data(17, content)


def data_structure(children):
    return data(2, b"".join(children), constructed=True)


# ---------------------------------------------------------------------------
# IEC 61850 control structure helpers
# ---------------------------------------------------------------------------

def control_origin(or_cat, or_ident):
    """Build the origin sub-structure: { orCat(integer), orIdent(octet-string) }."""
    return data_structure([
        data_integer(or_cat),
        data_octet_string(or_ident),
    ])


def control_structure_oper(ctl_val, oper_tm_seconds, or_cat, or_ident,
                          ctl_num, timestamp_seconds, test, check_bytes):
    """
    Build IEC 61850 Oper/SBOw control structure (7 members):
      ctlVal, operTm, origin, ctlNum, T, Test, Check
    """
    return data_structure([
        data_boolean(ctl_val),                          # ctlVal
        data_utc_time(oper_tm_seconds, 0, 0),           # operTm
        control_origin(or_cat, or_ident),               # origin
        data_unsigned(ctl_num),                          # ctlNum
        data_utc_time(timestamp_seconds, 0, 0x18),      # T (quality=0x18: leapSecondsKnown=0, clockFailure=0, clockNotSynchronized=0, timeAccuracy=24)
        data_boolean(test),                              # Test
        data_bit_string(6, check_bytes),                 # Check (2 bits used, 6 unused)
    ])


def control_structure_cancel(ctl_val, or_cat, or_ident,
                             ctl_num, timestamp_seconds, test):
    """
    Build IEC 61850 Cancel control structure (5 members, no operTm/Check):
      ctlVal, origin, ctlNum, T, Test
    """
    return data_structure([
        data_boolean(ctl_val),                          # ctlVal
        control_origin(or_cat, or_ident),               # origin
        data_unsigned(ctl_num),                          # ctlNum
        data_utc_time(timestamp_seconds, 0, 0x18),      # T
        data_boolean(test),                              # Test
    ])


# ---------------------------------------------------------------------------
# Write request / response PDU builders
# ---------------------------------------------------------------------------

def write_request_body(variable_access, data_items):
    """Build Write-Request service body (tag 0xA5 content)."""
    return variable_access + tlv(0xA0, b"".join(data_items))


def write_result_success():
    """Write result: success (tag 0x81, empty)."""
    return tlv(0x81, b"")


def write_result_failure(error_code):
    """Write result: failure (tag 0x80, DataAccessError)."""
    return tlv(0x80, ber_unsigned_content(error_code))


def write_response_body(results):
    """Build Write-Response service body (tag 0xA5 content)."""
    return b"".join(results)


# ---------------------------------------------------------------------------
# Read request / response PDU builders (for ctlModel read)
# ---------------------------------------------------------------------------

def read_request_body(names):
    # Read-Request ::= SEQUENCE {
    #     specificationWithResult  [0] IMPLICIT BOOLEAN DEFAULT FALSE,
    #     variableAccessSpecification  [1] VariableAccessSpecification
    # }
    # [1] on a CHOICE type is always EXPLICIT → wrap in 0xA1
    return tlv(0xA1, variable_access_specification_list(names))


def read_response_body(results):
    return tlv(0xA1, b"".join(results))


# ---------------------------------------------------------------------------
# Session-level helpers
# ---------------------------------------------------------------------------

def start_mms_session(session):
    """Perform TCP handshake, COTP CR/CC, MMS Initiate with full ACSE."""
    session.handshake()
    session.client_send(tpkt_cotp_cr())
    session.server_send(tpkt_cotp_cc())
    # Initiate uses Session CONNECT/ACCEPT + Presentation CP/CPA + ACSE AARQ/AARE
    session.client_send(tpkt_cotp_mms_init(0x0D, 0x60, mms_initiate_request()))
    session.server_send(tpkt_cotp_mms_init(0x0E, 0x61, mms_initiate_response()))


def send_read_request(session, invoke_id, domain, item):
    """Send a Read request for a single domain-specific variable."""
    names = [object_name_domain_specific(domain, item)]
    pdu = mms_confirmed_request(invoke_id, 0xA4, read_request_body(names))
    session.client_send(tpkt_cotp_mms(pdu))


def send_read_response(session, invoke_id, result_data):
    """Send a Read response with a single AccessResult."""
    pdu = mms_confirmed_response(invoke_id, 0xA4, read_response_body([result_data]))
    session.server_send(tpkt_cotp_mms(pdu))


def send_write_request(session, invoke_id, domain, item, data_item):
    """Send a Write request for a single domain-specific variable."""
    names = [object_name_domain_specific(domain, item)]
    var_access = variable_access_specification_list(names)
    body = write_request_body(var_access, [data_item])
    pdu = mms_confirmed_request(invoke_id, 0xA5, body)
    session.client_send(tpkt_cotp_mms(pdu))


def send_write_response_success(session, invoke_id):
    """Send a Write response indicating success."""
    body = write_response_body([write_result_success()])
    pdu = mms_confirmed_response(invoke_id, 0xA5, body)
    session.server_send(tpkt_cotp_mms(pdu))


def send_write_response_failure(session, invoke_id, error_code):
    """Send a Write response indicating failure."""
    body = write_response_body([write_result_failure(error_code)])
    pdu = mms_confirmed_response(invoke_id, 0xA5, body)
    session.server_send(tpkt_cotp_mms(pdu))


def write_capture(session, output_path):
    """Finalize session and write pcap."""
    session.teardown()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(output_path), session.pkts)


# ---------------------------------------------------------------------------
# Common control parameters
# ---------------------------------------------------------------------------

DOMAIN = "LD0"
LN_PREFIX = "CSWI1$CO$Pos"

# origin: remote-control (orCat=3), operator identifier "OP1"
OR_CAT = 3
OR_IDENT = b"OP1"

# Timestamps: use a fixed reference time (2024-01-15 12:00:00 UTC = 1705320000)
REF_TIMESTAMP = 1705320000


def _control_write(session, invoke_id, suffix, ctl_val, ctl_num, ts_offset=0, cancel=False):
    if cancel:
        data = control_structure_cancel(
            ctl_val=ctl_val,
            or_cat=OR_CAT,
            or_ident=OR_IDENT,
            ctl_num=ctl_num,
            timestamp_seconds=REF_TIMESTAMP + ts_offset,
            test=False,
        )
    else:
        data = control_structure_oper(
            ctl_val=ctl_val,
            oper_tm_seconds=0,
            or_cat=OR_CAT,
            or_ident=OR_IDENT,
            ctl_num=ctl_num,
            timestamp_seconds=REF_TIMESTAMP + ts_offset,
            test=False,
            check_bytes=b"\xC0",
        )
    send_write_request(session, invoke_id, DOMAIN, f"{LN_PREFIX}${suffix}", data)
    send_write_response_success(session, invoke_id)


def build_sbo_positive_pcap(output_dir):
    """SBOw(false) then Oper(false) — expect alert 9000010."""
    session = TcpSession()
    start_mms_session(session)
    _control_write(session, 1, "SBOw", False, 1, 0)
    _control_write(session, 2, "Oper", False, 1, 1)
    output = output_dir / "iec61850_mms_cswi_trip_sbo_positive.pcap"
    write_capture(session, output)
    return output


def build_sbo_cancel_oper_pcap(output_dir):
    """SBOw(false) -> Cancel -> Oper(false) — expect no 9000010."""
    session = TcpSession()
    start_mms_session(session)
    _control_write(session, 1, "SBOw", False, 5, 0)
    _control_write(session, 2, "Cancel", False, 5, 1, cancel=True)
    _control_write(session, 3, "Oper", False, 5, 2)
    output = output_dir / "iec61850_mms_cswi_trip_sbo_cancel_oper.pcap"
    write_capture(session, output)
    return output


def build_sbo_close_pcap(output_dir):
    """SBOw(true) then Oper(true) — 合闸, expect no 9000010."""
    session = TcpSession()
    start_mms_session(session)
    _control_write(session, 1, "SBOw", True, 1, 0)
    _control_write(session, 2, "Oper", True, 1, 1)
    output = output_dir / "iec61850_mms_cswi_trip_sbo_close.pcap"
    write_capture(session, output)
    return output


def build_oper_only_pcap(output_dir):
    """Oper(false) without prior SBOw — expect no 9000010."""
    session = TcpSession()
    start_mms_session(session)
    _control_write(session, 1, "Oper", False, 1, 0)
    output = output_dir / "iec61850_mms_cswi_trip_oper_only.pcap"
    write_capture(session, output)
    return output


BUILDERS = {
    "sbo-positive": build_sbo_positive_pcap,
    "sbo-cancel-oper": build_sbo_cancel_oper_pcap,
    "sbo-close": build_sbo_close_pcap,
    "oper-only": build_oper_only_pcap,
}


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--case", choices=["all", *BUILDERS], default="all")
    parser.add_argument(
        "-o", "--output-dir", type=Path, default=ALERTS_DIR,
        help="parent of mms-cswi-trip-*/input.pcap (default: %(default)s)",
    )
    args = parser.parse_args()
    with TemporaryDirectory() as temp:
        for case in BUILDERS if args.case == "all" else [args.case]:
            legacy = BUILDERS[case](Path(temp))
            path = args.output_dir / f"mms-cswi-trip-{case}" / "input.pcap"
            path.parent.mkdir(parents=True, exist_ok=True)
            complete_capture(legacy, path)
            print(f"wrote {path}")


if __name__ == "__main__":
    main()
