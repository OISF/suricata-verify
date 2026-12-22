#!/usr/bin/env python
"""
Generate a DCE/RPC-over-TCP pcap with one call whose request and response are
each split over two fragments, for the dcerpc.flags multi-integer test.

  1. client -> server : REQUEST   pfc_flags 0x01
  2. client -> server : REQUEST   pfc_flags 0x02
  3. server -> client : RESPONSE  pfc_flags 0x11
  4. server -> client : RESPONSE  pfc_flags 0x12
"""

import struct

from scapy.all import Ether, IP, TCP, Raw, wrpcap

CLIENT_IP = "192.168.0.1"
SERVER_IP = "192.168.0.2"
CLIENT_PORT = 1025
SERVER_PORT = 135


def pdu(ptype, pfc_flags, stub):
    # request: alloc hint, context id, opnum
    # response: alloc hint, context id, cancel count, reserved
    body = struct.pack("<IHH", len(stub), 0, 0) + stub
    return struct.pack("<BBBB4sHHI", 5, 0, ptype, pfc_flags,
                       b"\x10\x00\x00\x00", 16 + len(body), 0, 1) + body


def create_pcap(flow):
    cseq, sseq = 1000, 2000
    pkts = []

    def send(to_server, flags, payload=b""):
        nonlocal cseq, sseq
        if to_server:
            pkt = (Ether(dst="00:00:00:00:00:02", src="00:00:00:00:00:01")
                   / IP(src=CLIENT_IP, dst=SERVER_IP)
                   / TCP(sport=CLIENT_PORT, dport=SERVER_PORT, flags=flags,
                         seq=cseq, ack=sseq if "A" in flags else 0))
        else:
            pkt = (Ether(dst="00:00:00:00:00:01", src="00:00:00:00:00:02")
                   / IP(src=SERVER_IP, dst=CLIENT_IP)
                   / TCP(sport=SERVER_PORT, dport=CLIENT_PORT, flags=flags,
                         seq=sseq, ack=cseq))
        pkts.append(pkt / Raw(load=payload) if payload else pkt)
        used = len(payload) + (1 if "S" in flags or "F" in flags else 0)
        if to_server:
            cseq += used
        else:
            sseq += used

    send(True, "S")
    send(False, "SA")
    send(True, "A")
    for to_server, payload in flow:
        send(to_server, "PA", payload)
        send(not to_server, "A")
    send(True, "FA")
    send(False, "FA")
    send(True, "A")
    return pkts


wrpcap("input.pcap", create_pcap([
    (True, pdu(0x00, 0x01, b"A" * 8)),
    (True, pdu(0x00, 0x02, b"B" * 8)),
    (False, pdu(0x02, 0x11, b"a" * 8)),
    (False, pdu(0x02, 0x12, b"b" * 8)),
]))
