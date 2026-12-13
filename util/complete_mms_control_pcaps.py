#!/usr/bin/env python3
"""Complete the Initiate exchange in a legacy synthetic MMS control PCAP (Scapy).

Run from the suricata-verify checkout after regenerating a legacy fixture:
    python3 util/complete_mms_control_pcaps.py legacy.pcap input.pcap
"""

import argparse
from pathlib import Path

from scapy.all import IP, TCP, Raw, rdpcap, wrpcap

from generate_mms_service_pcaps import ber, tpkt


def initiate(response, *, legacy=False):
    """Build the two fixed session templates. The legacy form identifies eligible inputs."""
    acse_syntax = bytes.fromhex("52 01 00 01")  # 2.2.1.0.1
    mms_syntax = bytes.fromhex("28 ca 22 02 01")
    basic_encoding = bytes.fromhex("51 01")  # 2.1.1
    transfer = acse_syntax if legacy else basic_encoding

    # Preserve the original local detail (1024), outstanding calls (5/5) and depth (4).
    limits = ber(0x80, b"\x04\x00") + ber(0x81, b"\x05") + ber(0x82, b"\x05") + ber(0x83, b"\x04")
    detail = b""
    if not legacy:
        # Version 1, parameter CBB and 85 service bits from mms-fields-write.
        parameters = ber(0x81, bytes.fromhex("05 f1 00"))
        services = ber(0x82, bytes.fromhex("03 ee 1c 00 00 00 00 00 00 00 ed 18"))
        detail = ber(0xA4, ber(0x80, b"\x01") + parameters + services)
    mms = ber(0xA9 if response else 0xA8, limits + detail)

    # ACSE is presentation context 1 and carries an MMS EXTERNAL for context 3.
    external = ber(0x28, ber(0x06, basic_encoding) + ber(0x02, b"\x03") + ber(0xA0, mms))
    context = ber(0xA1, ber(0x06, bytes.fromhex("28 ca 22 02 03")))
    if response:
        context += ber(0xA2, ber(0x02, b"\x00")) + ber(0xA3, ber(0xA1, ber(0x02, b"\x00")))
        accepted = ber(0x30, ber(0x80, b"\x00") + ber(0x81, transfer))
        contexts = ber(0xA5, accepted + accepted)
    else:
        syntaxes = ber(0x30, ber(0x06, transfer))
        acse = ber(0x30, ber(0x02, b"\x01") + ber(0x06, acse_syntax) + syntaxes)
        data = ber(0x30, ber(0x02, b"\x03") + ber(0x06, mms_syntax) + syntaxes)
        contexts = ber(0xA4, acse + data)
    association = ber(0x61 if response else 0x60, context + ber(0xBE, external))
    user_data = ber(0x61, ber(0x30, ber(0x02, b"\x01") + ber(0xA0, association)))
    presentation = ber(0x31, ber(0xA0, ber(0x80, b"\x01")) + ber(0xA2, contexts + user_data))

    # Session length fields below 255 use a single octet, including values above 127.
    params = bytes.fromhex("05 06 13 01 00 16 01 02 14 02 00 02 33 02 00 01 34 02 00 01")
    body = params + bytes([0xC1, len(presentation)]) + presentation
    session = bytes([0x0E if response else 0x0D, len(body)]) + body
    return tpkt(b"\x02\xf0\x80" + session)


def complete_capture(source, destination):
    packets = rdpcap(str(source))
    if len(packets) < 12 or any(IP not in p or TCP not in p for p in packets):
        raise ValueError(f"{source}: expected a synthetic IPv4/TCP control capture")
    # Offsets apply to exactly one TCP connection in these fixtures.
    endpoints = {
        frozenset(((p[IP].src, p[TCP].sport), (p[IP].dst, p[TCP].dport)))
        for p in packets
    }
    if len(endpoints) != 1 or packets[7][TCP].dport != 102:
        raise ValueError(f"{source}: expected a single MMS connection to TCP port 102")
    replies = {8: False, 10: True}
    for frame, response in replies.items():
        tcp = packets[frame - 1][TCP]
        if (tcp.sport == 102) != response or bytes(tcp.payload) != initiate(response, legacy=True):
            raise ValueError(f"{source}: unexpected legacy negotiation at frame {frame}")

    offsets = {False: 0, True: 0}
    for frame, packet in enumerate(packets, 1):
        if frame < 8:
            continue
        tcp = packet[TCP]
        server = tcp.sport == 102
        tcp.seq = (tcp.seq + offsets[server]) % (1 << 32)
        if tcp.flags.A:
            tcp.ack = (tcp.ack + offsets[not server]) % (1 << 32)
        if frame in replies:
            payload = initiate(server)
            offsets[server] = len(payload) - len(bytes(tcp.payload))
            tcp.remove_payload()
            tcp.add_payload(Raw(payload))
            del packet[IP].len
            packet.wirelen = None
        del tcp.chksum, packet[IP].chksum
    wrpcap(str(destination), packets)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="original capture from the legacy generator")
    parser.add_argument("destination", type=Path, help="new input.pcap")
    args = parser.parse_args()
    if args.source.resolve() == args.destination.resolve():
        parser.error("choose a separate output file to keep the original capture")
    complete_capture(args.source, args.destination)
