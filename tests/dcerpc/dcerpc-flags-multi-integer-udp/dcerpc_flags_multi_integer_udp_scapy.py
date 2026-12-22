#!/usr/bin/env python
"""
Generate a DCE/RPC-over-UDP pcap with one call whose request is split over
three fragments and whose response is split over two, for the dcerpc.flags
multi-integer test.

  1. client -> server : REQUEST   flags1 0x04 (frag)
  2. client -> server : REQUEST   flags1 0x24 (frag, idempotent)
  3. client -> server : REQUEST   flags1 0x06 (frag, last frag)
  4. server -> client : RESPONSE  flags1 0x04 (frag)
  5. server -> client : RESPONSE  flags1 0x06 (frag, last frag)
"""

import struct

from scapy.all import Ether, IP, UDP, Raw, wrpcap

CLIENT_IP = "192.168.0.1"
SERVER_IP = "192.168.0.2"
CLIENT_PORT = 1025
SERVER_PORT = 135

ACTIVITY = bytes(range(1, 17))


def pdu(ptype, flags1, fragnum, stub):
    h = bytearray(80)
    h[0] = 0x04               # rpc_vers (connectionless == 4)
    h[1] = ptype
    h[2] = flags1
    h[4:7] = b"\x10\x00\x00"  # drep (little-endian)
    h[40:56] = ACTIVITY
    struct.pack_into("<H", h, 74, len(stub))
    struct.pack_into("<H", h, 76, fragnum)
    return bytes(h) + stub


def to_server(payload):
    return (Ether(dst="00:00:00:00:00:02", src="00:00:00:00:00:01")
            / IP(src=CLIENT_IP, dst=SERVER_IP)
            / UDP(sport=CLIENT_PORT, dport=SERVER_PORT) / Raw(load=payload))


def to_client(payload):
    return (Ether(dst="00:00:00:00:00:01", src="00:00:00:00:00:02")
            / IP(src=SERVER_IP, dst=CLIENT_IP)
            / UDP(sport=SERVER_PORT, dport=CLIENT_PORT) / Raw(load=payload))


wrpcap("input.pcap", [
    to_server(pdu(0x00, 0x04, 0, b"A" * 8)),
    to_server(pdu(0x00, 0x24, 1, b"B" * 8)),
    to_server(pdu(0x00, 0x06, 2, b"C" * 8)),
    to_client(pdu(0x02, 0x04, 0, b"a" * 8)),
    to_client(pdu(0x02, 0x06, 1, b"b" * 8)),
])
