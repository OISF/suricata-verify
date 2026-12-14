#!/usr/bin/env python3
"""Regenerate the synthetic MMS service PCAPs offline (requires Scapy)."""

import argparse
from decimal import Decimal
from pathlib import Path
from struct import pack

from scapy.all import Ether, IP, IPv6, PcapReader, TCP, wrpcap


TESTDIR = Path(__file__).resolve().parents[1] / "tests-industrial" / "mms" / "protocol-parsing"
TEMPLATE = TESTDIR / "mms-expect-named-list" / "input.pcap"


def ber(tag, content=b""):
    """Encode a BER tag octet, length, and value."""
    length = len(content)
    if length >= 128:
        length_bytes = length.to_bytes((length.bit_length() + 7) // 8, "big")
        return bytes((tag, 0x80 | len(length_bytes))) + length_bytes + content
    return bytes((tag, length)) + content


def context(number, content=b"", *, constructed=False):
    tag = 0xA0 if constructed else 0x80
    if number < 31:
        return ber(tag | number, content)
    # All extended MMS service tags used here fit in a single base-128 octet.
    return bytes((tag | 31,)) + ber(number, content)


def confirmed_pdu(response, service):
    return context(int(response), ber(0x02, b"\x07") + service, constructed=True)


def confirmed_services():
    domain = b"FixtureDomain"
    program = b"FixtureProgram"
    program_name = context(0, program)
    domain_names = context(1, ber(0x1A, domain), constructed=True)
    semaphore_name = context(0, context(0, b"FixtureSemaphore"), constructed=True)

    # Body contents follow the MMS ASN.1 service types. The last two flags
    # specify whether the request and response service tags are constructed.
    return {
        "rename": (
            3,
            context(0, context(0, b"\x00"), constructed=True)
            + context(1, context(0, b"FixtureOld"), constructed=True)
            + context(2, b"FixtureNew"),
            b"", True, False,
        ),
        "get_capability_list": (
            71, b"",
            context(0, ber(0x1A, b"FixtureCapability"), constructed=True)
            + context(1, b"\x00"),
            True, True,
        ),
        "get_alarm_summary": (63, b"", context(0, constructed=True), True, True),
        "delete_domain": (36, domain, b"", False, False),
        "get_domain_attributes": (
            37, domain,
            context(0, constructed=True) + context(1, b"\x02")
            + context(2, b"\xff") + context(3, b"\x00")
            + context(4, constructed=True) + context(5, b"\x00"),
            False, True,
        ),
        "create_program_invocation": (38, program_name + domain_names, b"", True, False),
        "delete_program_invocation": (39, program, b"", False, False),
        "get_program_invocation_attributes": (
            45, program,
            context(0, b"\x02") + domain_names + context(2, b"\xff")
            + context(3, b"\xff") + context(4, b"\x00") + context(5, b""),
            False, True,
        ),
        "start": (40, program_name, b"", True, False),
        "stop": (41, program_name, b"", True, False),
        "resume": (42, program_name, b"", True, False),
        "reset": (43, program_name, b"", True, False),
        "kill": (44, program_name, b"", True, False),
        "take_control": (19, semaphore_name, context(0), True, True),
        "relinquish_control": (20, semaphore_name, b"", True, False),
    }


def unconfirmed_services():
    report_values = (
        context(10, b"FixtureReport")
        + context(4, b"\x06\x00\x00")  # 10 optional-field bits, all clear
        + context(4, b"\x07\x80")      # one included dataset member
        + context(6, b"\x07")
    )
    # The negotiation bitmap uses positions 78–80 for unconfirmed services.
    return {
        "information_report": (
            79, 0,
            context(1, context(0, b"RPT"), constructed=True)
            + context(0, report_values, constructed=True),
        ),
        "unsolicited_status": (78, 1, context(0, b"\x00") + context(1, b"\x00")),
        "event_notification": (
            80, 2,
            context(0, context(0, b"FixtureEnrollment"), constructed=True)
            + context(1, context(1), constructed=True)  # undefined event condition
            + context(2, b"\x01")
            + context(4, context(1, b"\x01"), constructed=True),  # transition sequence
        ),
    }


def tpkt(data):
    return pack("!BBH", 3, 0, len(data) + 4) + data


def data_transfer(pdu):
    # COTP Data, session give-tokens/Data, and presentation context 3 (MMS).
    pdv_list = ber(0x30, ber(0x02, b"\x03") + context(0, pdu, constructed=True))
    return tpkt(b"\x02\xf0\x80\x01\x00\x01\x00" + ber(0x61, pdv_list))


def negotiation_template():
    stages = (
        (True, 0xE, None, "COTP connection request"),
        (False, 0xD, None, "COTP connection confirm"),
        (True, 0xF, 0x0D, "MMS Initiate request (Session CONNECT)"),
        (False, 0xF, 0x0E, "MMS Initiate response (Session ACCEPT)"),
    )
    payloads = []
    connection = None
    with PcapReader(str(TEMPLATE)) as packets:
        for packet in packets:
            tcp = packet.getlayer(TCP)
            network = packet.getlayer(IP) or packet.getlayer(IPv6)
            if tcp is None or network is None:
                continue
            payload = bytes(tcp.payload)
            if (
                len(payload) < 6
                or payload[:2] != b"\x03\x00"
                or int.from_bytes(payload[2:4], "big") != len(payload)
            ):
                continue

            from_client, cotp_type, session_type, _ = stages[len(payloads)]
            cotp_length = payload[4]
            session_offset = 5 + cotp_length
            min_cotp_length = 2 if session_type is not None else 6
            if (
                cotp_length < min_cotp_length
                or session_offset > len(payload)
                or payload[5] >> 4 != cotp_type
            ):
                continue

            flow = ((network.src, tcp.sport), (network.dst, tcp.dport))
            if connection is None:
                if tcp.dport != 102:
                    continue
                connection = flow
            elif flow != (connection if from_client else connection[::-1]):
                continue

            if session_type is not None and (
                session_offset == len(payload) or payload[session_offset] != session_type
            ):
                continue

            payloads.append(payload)
            if len(payloads) == len(stages):
                return tuple(payloads)

    missing = stages[len(payloads)][3]
    raise ValueError(f"{TEMPLATE}: missing {missing}")


def advertise_service(initiate, support_bit):
    # In both template Initiate PDUs, servicesSupportedCalling/Called is the
    # final TLV, with 85 usable bits and three padding bits.
    if initiate[-14:-11] != b"\x82\x0c\x03":
        raise ValueError("unexpected MMS Initiate service bitmap in template")
    bitmap = bytearray(11)
    bitmap[support_bit // 8] = 0x80 >> (support_bit % 8)
    return initiate[:-11] + bytes(bitmap)


def capture(template, support_bit, service_pdus):
    ips = ("192.0.2.10", "192.0.2.20")
    macs = ("02:00:00:00:00:10", "02:00:00:00:00:20")
    ports = (41000, 102)
    sequence = [1000, 2000]
    packets = []

    def send(src, flags, payload=b""):
        dst = 1 - src
        packet = (
            Ether(src=macs[src], dst=macs[dst])
            / IP(src=ips[src], dst=ips[dst], id=len(packets) + 1)
            / TCP(
                sport=ports[src],
                dport=ports[dst],
                flags=flags,
                seq=sequence[src],
                ack=sequence[dst] if "A" in flags else 0,
            )
        )
        if payload:
            packet /= payload
        packet.time = Decimal("1700000000") + Decimal("0.001") * len(packets)
        packets.append(packet)
        sequence[src] += len(payload) + int("S" in flags or "F" in flags)

    send(0, "S")
    send(1, "SA")
    send(0, "A")
    cotp_request, cotp_response, initiate_request, initiate_response = template
    send(0, "PA", cotp_request)
    send(1, "PA", cotp_response)
    send(0, "PA", advertise_service(initiate_request, support_bit))
    send(1, "PA", advertise_service(initiate_response, support_bit))
    for src, pdu in service_pdus:
        send(src, "PA", data_transfer(pdu))
    send(0, "FA")
    send(1, "FA")
    send(0, "A")
    return packets


def write_capture(output_dir, name, packets):
    output = output_dir / ("mms-expect-service-" + name.replace("_", "-"))
    output.mkdir(parents=True, exist_ok=True)
    wrpcap(str(output / "input.pcap"), packets)


def field_coverage():
    """Yield the boundary fixtures shared with the Zeek MMS JSON replay tests."""
    value = context(3, b"\xff")
    results = context(1, value * 257, constructed=True)
    read = confirmed_pdu(True, context(4, results, constructed=True))
    yield "read_result_limit", 4, [(1, read)]

    member = ber(0x30, context(0, context(0, b"member"), constructed=True))
    members = context(1, member * 257, constructed=True)
    body = context(0, b"\xff") + members
    attributes = confirmed_pdu(True, context(12, body, constructed=True))
    yield "named_list_member_limit", 12, [(1, attributes)]

    # Reuse the invoke ID only after each completed exchange.
    exchanges = []
    for depth in (16, 17):
        name = context(0, f"FixtureArray{depth}".encode("ascii"))
        request = confirmed_pdu(False, context(6, context(0, name, constructed=True), constructed=True))
        element = context(3)
        for _ in range(depth):
            spec = context(1, b"\x01") + context(2, element, constructed=True)
            element = context(1, spec, constructed=True)
        body = context(0, b"\x00") + context(2, element, constructed=True)
        exchanges.extend([(0, request), (1, confirmed_pdu(True, context(6, body, constructed=True)))])
    yield "gva_type_depth_limit", 6, exchanges

    server = context(0, context(0, ber(0x06, b"\x28\xca\x22\x02\x01"), constructed=True), constructed=True)
    source = context(1, ber(0x19, b"source.bin"), constructed=True)
    destination = context(2, ber(0x19, b"destination.bin"), constructed=True)
    obtain = confirmed_pdu(False, context(46, server + source + destination, constructed=True))
    yield "obtain_source_server", 46, [(0, obtain), (1, confirmed_pdu(True, context(46)))]

    for name, access, count in (
        ("report_result_limit", context(1, context(0, b"RPT"), constructed=True), 2050),
        ("report_unsupported_vas", context(2), 1),
    ):
        body = access + context(0, value * count, constructed=True)
        report = context(3, context(0, body, constructed=True), constructed=True)
        yield name, 79, [(1, report)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir", type=Path, default=TESTDIR,
        help="parent directory for the generated test fixtures (default: tests-industrial/mms/protocol-parsing)",
    )
    output_dir = parser.parse_args().output_dir
    template = negotiation_template()
    for name, bit, pdus in field_coverage():
        write_capture(output_dir, name, capture(template, bit, pdus))
    for name, service in confirmed_services().items():
        tag, request_body, response_body, request_constructed, response_constructed = service
        request = context(tag, request_body, constructed=request_constructed)
        response = context(tag, response_body, constructed=response_constructed)
        pdus = ((0, confirmed_pdu(False, request)), (1, confirmed_pdu(True, response)))
        write_capture(output_dir, name, capture(template, tag, pdus))
    for name, (bit, tag, body) in unconfirmed_services().items():
        pdu = context(3, context(tag, body, constructed=True), constructed=True)
        write_capture(output_dir, name, capture(template, bit, [(1, pdu)]))


if __name__ == "__main__":
    main()
