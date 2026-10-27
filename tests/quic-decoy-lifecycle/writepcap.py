#!/usr/bin/env python3
"""Regenerate input.pcap for the decoy-lifecycle regression capture."""
import importlib.util
import socket
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "quic_gen", ROOT / "util" / "gen-quic-connections.py"
)
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)

D = bytes([1]) * 8
C = bytes([11]) * 8
H = None


def rust_hello(name, pad=0):
    """Match the SNI-only ClientHello used by the Rust test helper."""
    name = name.encode()
    body = b"\x03\x03" + bytes(32) + b"\x00\x00\x02\x13\x01\x01\x00"
    ext = b""
    sni = (
        struct.pack("!H", len(name) + 3)
        + b"\x00"
        + struct.pack("!H", len(name))
        + name
    )
    ext += b"\x00\x00" + struct.pack("!H", len(sni)) + sni
    if pad:
        ext += b"\x00\x15" + struct.pack("!H", pad) + bytes(pad)
    body += struct.pack("!H", len(ext)) + ext
    return b"\x01" + len(body).to_bytes(3, "big") + body


def ci(pn, offset, data):
    return True, g.initial(1, D, D, C, pn, True, offset, data)


def write_pcap(path, cases):
    client_ip = socket.inet_aton("10.1.0.1")
    server_ip = socket.inet_aton("10.1.0.2")
    output = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
    timestamp = 0
    for index, name in enumerate(sorted(cases)):
        port = 50001 + index
        for client, payload in cases[name]:
            if client:
                src, dst, sport, dport = client_ip, server_ip, port, 443
            else:
                src, dst, sport, dport = server_ip, client_ip, 443, port
            packet = struct.pack(
                ">BBHHHBBH4s4s", 0x45, 0, 28 + len(payload), 1, 0, 64, 17, 0,
                src, dst,
            ) + struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
            timestamp += 1
            output += struct.pack(
                "<IIII", 1700000000 + timestamp // 100,
                timestamp % 100 * 10000, len(packet), len(packet),
            ) + packet
    path.write_bytes(output)


def main():
    global H
    H = rust_hello("real.example")
    decoy = rust_hello("decoy.example")
    cases = {}
    cases["split_control"] = [ci(0, 0, H[:45]), ci(1, 45, H[45:])]
    cases["decoy_first"] = [ci(0, 10, b"\xff"), ci(1, 0, H)]
    cases["decoy_between_halves"] = [
        ci(0, 0, H[:45]), ci(1, 10, b"\xff"), ci(2, 45, H[45:]),
    ]
    cases["decoy_between_reversed"] = [
        ci(0, 45, H[45:]), ci(1, len(H) - 1, b"\xff"), ci(2, 0, H[:45]),
    ]
    cases["decoy_first_then_halves"] = [
        ci(0, 10, b"\xff"), ci(1, 0, H[:45]), ci(2, 45, H[45:]),
    ]

    for n in [0, 3, 4, 6]:
        for after in [False, True]:
            def dec(i):
                return True, g.initial(
                    1, bytes([i + 100]) * 8, bytes([i + 100]) * 8, b"", 0,
                    True, 0, decoy[:20],
                )

            packets = []
            if not after:
                packets.extend(dec(i) for i in range(n))
            packets.append((True, g.initial(1, D, D, b"", 0, True, 0, H[:45])))
            if after:
                packets.extend(dec(i) for i in range(n))
            packets.append(
                (
                    False,
                    g.initial(
                        1, D, b"", bytes([99]) * 8, 0, False, 0, g.server_hello()
                    ),
                )
            )
            packets.append(
                (
                    True,
                    g.initial(1, D, bytes([99]) * 8, b"", 1, True, 45, H[45:]),
                )
            )
            cases[f"fan_{n}_{'after' if after else 'before'}"] = packets

    prefix = bytes([1, 0, 1, 0, 3, 3])
    cases["prefix_between_halves"] = [
        ci(0, 0, H[:45]), ci(1, 0, decoy[:20]), ci(2, 45, H[45:]),
    ]
    cases["prefix6_between_halves"] = [
        ci(0, 0, H[:45]), ci(1, 0, prefix), ci(2, 45, H[45:]),
    ]
    cases["prefix_first_then_halves"] = [
        ci(0, 0, decoy[:20]), ci(1, 0, H[:45]), ci(2, 45, H[45:]),
    ]
    cases["prefix_first_then_whole"] = [ci(0, 0, decoy[:20]), ci(1, 0, H)]
    cases["prefix_after_tail_first"] = [
        ci(0, 45, H[45:]), ci(1, 0, decoy[:20]), ci(2, 0, H[:45]),
    ]
    cases["nonprefix_tail_first"] = [
        ci(0, 45, H[45:]), ci(1, 50, b"\xff" * 4), ci(2, 0, H[:45]),
    ]
    cases["three_parts_decoy_each"] = [
        ci(0, 0, H[:30]), ci(1, 5, b"\xff"), ci(2, 30, H[30:60]),
        ci(3, 35, b"\xff"), ci(4, 60, H[60:]),
    ]

    def bad(i):
        packet = bytearray(g.initial(1, D, D, C, i, True, 45, H[45:]))
        packet[-1] ^= 0xFF
        return True, bytes(packet)

    for n in [0, 1, 127, 128, 200]:
        packets = [ci(0, 0, H[:45])]
        packets.extend(bad((i % 60) + 2) for i in range(n))
        new_connection = packets.copy()
        packets.append(ci(1, 45, H[45:]))
        cases[f"bad_{n}_tail"] = packets
        new_connection.append(
            (True, g.initial(1, bytes([77]) * 8, bytes([77]) * 8, bytes([78]) * 8,
                             0, True, 0, H))
        )
        cases[f"bad_{n}_newconn"] = new_connection

    # A decoy longer than the real first part, with the real tail first.
    long_decoy = bytearray(decoy[:60])
    long_decoy[10] = 1
    long_decoy[11] = 0x80
    cases["zz_long_split"] = [
        ci(0, 0, bytes(long_decoy)),
        ci(1, 45, H[45:]),
        ci(2, 0, H[:45]),
    ]

    # Nine different conflicting starts before a whole real ClientHello.
    packets = []
    for i in range(9):
        varied = bytearray(decoy[:60])
        varied[10] = i + 1
        varied[11] = 0x80 | (i >> 8)
        packets.append(ci(100 + i, 0, bytes(varied)))
    packets.append(ci(200, 0, H))
    cases["zz_nine_whole"] = packets

    # The failure limit must not hide the older real connection behind four
    # newer connections with the same client SCID.
    packets = [ci(0, 0, H[:45])]
    packets.extend(bad((i % 60) + 2) for i in range(128))
    for i in range(4):
        packets.append(
            (
                True,
                g.initial(
                    1,
                    bytes([i + 100]) * 8,
                    bytes([i + 100]) * 8,
                    C,
                    0,
                    True,
                    0,
                    decoy[:20],
                ),
            )
        )
    packets.append(
        (
            False,
            g.initial(1, D, C, bytes([99]) * 8, 0, False, 0, g.server_hello()),
        )
    )
    packets.append(
        (
            True,
            g.initial(1, D, bytes([99]) * 8, C, 1, True, 45, H[45:]),
        )
    )
    cases["zz_trial_fan"] = packets

    # Exact decoy-boundary orders requested by review: the decoy ends where
    # the real first part ends, in both arrival orders.
    cases["zzz_boundary_forward"] = [
        ci(0, 0, H[:45]),
        ci(1, 0, decoy[:45]),
        ci(2, 45, H[45:]),
    ]
    cases["zzz_boundary_reverse"] = [
        ci(0, 45, H[45:]),
        ci(1, 0, decoy[:45]),
        ci(2, 0, H[:45]),
    ]

    # More than 32 small packets, with the final two pieces swapped and no
    # decoys. The range-cap path must join touching ranges without losing SNI.
    large = rust_hello("real.example", 1628)
    assert len(large) == 1700
    order = list(range(34))
    order[-1], order[-2] = order[-2], order[-1]
    packets = []
    for pn, i in enumerate(order):
        packets.append(
            (
                True,
                g.initial(1, D, D, C, pn, True, i * 50, large[i * 50:(i + 1) * 50]),
            )
        )
    cases["zzzz_large_pieces"] = packets

    write_pcap(Path(__file__).with_name("input.pcap"), cases)


if __name__ == "__main__":
    main()
