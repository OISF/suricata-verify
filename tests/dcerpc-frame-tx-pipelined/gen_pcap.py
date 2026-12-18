#!/usr/bin/env python3
"""Build a pipelined DCERPC/TCP stream from the PDUs of the suricata-verify
test dcerpc/dcerpc-dce-iface-02.

The flow: bind, bind-ack, then call 30 completes (request + response) while two
more calls (31, 32) are pipelined and answered out of order - 32's answer
arrives before 31's. The point is that the tx a frame belongs to is then
neither the newest tx nor the one at the back of the parser's tx list: call 30's
tx is freed once both halves are seen, and the list shifts under the two calls
still open.

PDU bytes are taken from that capture so the interface and version numbers stay
plausible; only the call id (header bytes 12..16) and the last four stub bytes
(a per-call marker so a rule can name the call) change.

Run from this directory: python3 gen_pcap.py
"""
import struct
import sys
import os

from scapy.all import rdpcap, wrpcap, Ether, IP, TCP, Raw

SOURCE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    os.pardir, "dcerpc", "dcerpc-dce-iface-02", "input.pcap")


def pdu(base, call_id, marker):
    """The PDU of `base` re-numbered to `call_id` and tagged at the end."""
    b = bytearray(base)
    b[12:16] = struct.pack("<I", call_id)
    b[-len(marker):] = marker
    return bytes(b)


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else SOURCE
    pk = rdpcap(src)
    # pick the PDUs by header type rather than by position: the capture
    # interleaves short continuation segments with them
    pdu_types = {}   # 0 request, 2 response, 11 bind, 12 bindack
    for p in pk:
        if TCP in p:
            b = bytes(p[TCP].payload)
            if len(b) > 16 and b[2] in (0, 2, 11, 12) and b[:2] == b"\x05\x00":
                pdu_types.setdefault(b[2], b)
    bind, bindack = pdu_types[11], pdu_types[12]
    req, resp = pdu_types[0], pdu_types[2]

    cli, srv = pk[0][IP].src, pk[0][IP].dst
    cport, sport = pk[0][TCP].sport, pk[0][TCP].dport
    cn, sn = 1000, 5000
    out = []

    def add(from_client, flags, payload=b""):
        nonlocal cn, sn
        if from_client:
            p = IP(src=cli, dst=srv) / TCP(
                sport=cport, dport=sport, flags=flags, seq=cn, ack=sn)
            cn += len(payload) + (1 if "S" in flags or "F" in flags else 0)
        else:
            p = IP(src=srv, dst=cli) / TCP(
                sport=sport, dport=cport, flags=flags, seq=sn, ack=cn)
            sn += len(payload) + (1 if "S" in flags or "F" in flags else 0)
        if payload:
            p = p / Raw(payload)
        out.append(p)

    out.append(IP(src=cli, dst=srv) / TCP(sport=cport, dport=sport, flags="S", seq=cn))
    cn += 1
    out.append(IP(src=srv, dst=cli) / TCP(
        sport=sport, dport=cport, flags="SA", seq=sn, ack=cn))
    sn += 1
    add(True, "A")
    add(True, "PA", bind)
    add(False, "A")
    add(False, "PA", bindack)
    add(True, "A")
    # call 30: both halves seen, so its tx completes while two others are open
    add(True, "PA", pdu(req, 30, b"AAAA"))
    add(False, "A")
    add(False, "PA", pdu(resp, 30, b"aaaa"))
    add(True, "A")
    # calls 31 and 32 pipelined, answered in the other order
    add(True, "PA", pdu(req, 31, b"BBBB"))
    add(False, "A")
    add(True, "PA", pdu(req, 32, b"CCCC"))
    add(False, "A")
    add(False, "PA", pdu(resp, 32, b"cccc"))
    add(True, "A")
    add(False, "PA", pdu(resp, 31, b"bbbb"))
    add(True, "A")
    add(True, "FA")
    add(False, "FA")
    add(True, "A")

    frames = []
    for i, p in enumerate(out):
        f = Ether(src="00:00:00:00:00:01", dst="00:00:00:00:00:02") / p
        f.time = 1700000000 + i * 0.001
        frames.append(f)
    wrpcap("input.pcap", frames)
    print("wrote input.pcap ({} packets)".format(len(frames)))


main()
