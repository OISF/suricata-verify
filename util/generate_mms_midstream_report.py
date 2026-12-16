#!/usr/bin/env python3
"""Generate a midstream MMS regression capture using only synthetic data."""
from decimal import Decimal
from pathlib import Path
import argparse

from scapy.all import Ether, IP, TCP, wrpcap

from generate_mms_service_pcaps import (
    TESTDIR, confirmed_pdu, context, data_transfer, tpkt,
)


def build(size):
    sequences = [1000, 2000]
    ports = [41000, 102]
    addresses = ["192.0.2.10", "192.0.2.20"]
    macs = ["02:00:00:00:00:10", "02:00:00:00:00:20"]
    packets = []

    def send(sender, payload=b""):
        peer = 1 - sender
        packet = (
            Ether(src=macs[sender], dst=macs[peer])
            / IP(src=addresses[sender], dst=addresses[peer], id=len(packets) + 1)
            / TCP(sport=ports[sender], dport=ports[peer], flags="PA" if payload else "A",
                  seq=sequences[sender], ack=sequences[peer], window=32768)
        )
        if payload:
            packet /= payload
        packet.time = Decimal("1700000000") + Decimal("0.001") * len(packets)
        packets.append(packet)
        sequences[sender] += len(payload)

    # The capture starts within an established association. Split one report
    # into COTP Data TPDUs with a 1024-byte maximum including the COTP header.
    variable = context(1, context(0, b"RPT"), constructed=True)
    values = (context(10, b"FixtureReport") + context(4, b"\x06\x00\x00")
              + context(4, b"\x07\x80") + context(9, b"X" * size))
    body = variable + context(0, values, constructed=True)
    report = context(3, context(0, body, constructed=True), constructed=True)
    tsdu = data_transfer(report)[7:]
    for offset in range(0, len(tsdu), 1021):
        chunk = tsdu[offset:offset + 1021]
        eot = 0x80 if offset + len(chunk) == len(tsdu) else 0
        send(1, tpkt(bytes((2, 0xf0, eot)) + chunk))
        send(0)

    # Read a synthetic named variable list, then acknowledge its response.
    spec = context(1, context(0, b"FixtureList"), constructed=True)
    request = context(4, context(1, spec, constructed=True), constructed=True)
    result = context(1, context(6, b"\x07"), constructed=True)
    response = context(4, result, constructed=True)
    send(0, data_transfer(confirmed_pdu(False, request)))
    send(1, data_transfer(confirmed_pdu(True, response)))
    send(0)
    return packets


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path,
                        default=TESTDIR / "mms-midstream-fragmented-report" / "input.pcap")
    parser.add_argument("--size", type=int, default=9759)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(args.output), build(args.size))
