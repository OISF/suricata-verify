#!/usr/bin/env python3
"""Generate input.pcap for issue-9364-dnp3-packed-objects.

One TCP connection carrying nine complete DNP3 write requests. Each request
carries a packed object, most of them followed by a 4-point g1v2 object.
Packed objects are encoded as specified by IEEE 1815: single-bit objects
8 points to an octet, double-bit objects 4 points to an octet, with no
padding octet when the last octet is full.

After each request the server ACKs it and the client sends a pure ACK, so
the request is parsed and inspected before the next one is sent.
"""

from scapy.all import IP, TCP, Raw, wrpcap

OUTPUT = "input.pcap"

SRC_IP = "192.168.1.100"
DST_IP = "192.168.1.200"
SRC_PORT = 10000
DST_PORT = 20000

# DNP3 link-layer addresses
DNP3_SRC = 3
DNP3_DST = 2


def dnp3_crc(data):
    crc = 0x0000
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA6BC
            else:
                crc >>= 1
    return ((~crc) & 0xFFFF).to_bytes(2, "little")


def packed(group, variation, count, width, data):
    """A packed object with `count` points of `width` bits each: range
    qualifier 0 (1 octet start and stop), start 0. `data` supplies the
    packed octets and must be exactly as long as the specification
    requires."""
    per_octet = 8 // width
    assert len(data) == (count + per_octet - 1) // per_octet
    return bytes([group, variation, 0x00, 0x00, count - 1]) + data


def g1v2(count):
    """A `count`-point binary input with flags object: one octet per
    point, state set and online."""
    return bytes([0x01, 0x02, 0x00, 0x00, count - 1]) + b"\x81" * count


# The object data of each request, in order.
REQUESTS = [
    # Single-bit objects filling their last octet.
    packed(1, 1, 8, 1, b"\xa5") + g1v2(4),
    packed(1, 1, 16, 1, b"\xa5\x5a") + g1v2(4),
    # Double-bit objects: 5 points need 2 octets, 16 points need 4.
    # 0xe4 is states 0, 1, 2, 3 from the low bits up.
    packed(3, 1, 5, 2, b"\xe4\x02") + g1v2(4),
    packed(3, 1, 16, 2, b"\xe4" * 4) + g1v2(4),
    # The remaining packed objects.
    packed(10, 1, 8, 1, b"\xa5") + g1v2(4),
    packed(12, 3, 8, 1, b"\xa5") + g1v2(4),
    packed(80, 1, 16, 1, b"\xa5\x5a") + g1v2(4),
    # A packed object that fills its last octet and ends the message.
    packed(1, 1, 8, 1, b"\xa5"),
    # Control: the last octet is not full.
    packed(1, 1, 7, 1, b"\x25") + g1v2(4),
]


def build_frame(seq, objects):
    # Transport header FIR+FIN and application control FIR+FIN: each
    # frame is a complete request. Function code 2 (Write).
    th = 0xC0 | (seq & 0x3F)
    app_ctrl = 0xC0 | (seq & 0x0F)
    user_data = bytes([th, app_ctrl, 0x02]) + objects

    # User data in 16-byte chunks, each followed by its CRC.
    chunks = []
    for i in range(0, len(user_data), 16):
        chunk = user_data[i:i + 16]
        chunks.append(chunk + dnp3_crc(chunk))

    length = 5 + len(user_data)
    ctrl = 0xC4  # DIR=1, PRM=1 (request, master -> outstation)
    header = bytes([0x05, 0x64, length, ctrl]) + DNP3_DST.to_bytes(2, "little") \
        + DNP3_SRC.to_bytes(2, "little")
    return header + dnp3_crc(header) + b"".join(chunks)


def main():
    cseq, sseq = 1000, 5000
    pkts = []

    def cli(flags, payload=b""):
        p = IP(src=SRC_IP, dst=DST_IP) / TCP(sport=SRC_PORT, dport=DST_PORT,
                                             flags=flags, seq=cseq, ack=sseq)
        return p / Raw(load=payload) if payload else p

    def srv(flags):
        return IP(src=DST_IP, dst=SRC_IP) / TCP(sport=DST_PORT, dport=SRC_PORT,
                                                flags=flags, seq=sseq, ack=cseq)

    pkts.append(cli("S"))
    cseq += 1
    pkts.append(srv("SA"))
    sseq += 1
    pkts.append(cli("A"))

    for seq, objects in enumerate(REQUESTS):
        frame = build_frame(seq, objects)
        pkts.append(cli("PA", frame))
        cseq += len(frame)
        pkts.append(srv("A"))
        pkts.append(cli("A"))

    pkts.append(cli("FA"))
    cseq += 1
    pkts.append(srv("FA"))
    sseq += 1
    pkts.append(cli("A"))

    for i, p in enumerate(pkts):
        p.time = 1700000000.0 + i * 0.01
    wrpcap(OUTPUT, pkts)
    print("%s: %d requests, %d packets" % (OUTPUT, len(REQUESTS), len(pkts)))


if __name__ == "__main__":
    main()
