#!/usr/bin/env python3
"""Generate test.pcap and test.rules for the inspect.to_clear_queue
overflow reproducer (Redmine #9114).

  - test.pcap : HTTP request whose header block is split over two TCP
    segments, so the HTTP1 tx stays in the header progress state for the
    first data packet (GetData1() -> GetBufferForTX() == NULL -> NULL
    setup appended to det_ctx->inspect.to_clear_queue without bound check).
  - test.rules: N pcre-only `http.header` rules (no MPM pattern, so the
    non-PF tx prefilter adds all of them as candidates on progress 2).
    Each candidate appends one queue entry per NULL setup while the tx
    is in the header state; N must exceed de_ctx->buffer_type_id (the
    queue capacity) for the overflow. sid 1 matches the completed header
    block so a fixed build produces a deterministic alert.

Usage: python3 generate.py [N_RULES]   (default 10000)
"""

import os
import subprocess
import sys

from scapy.all import IP, TCP, Ether, Raw, wrpcap

N_RULES = int(sys.argv[1]) if len(sys.argv) > 1 else 10000
OUTDIR = os.path.dirname(os.path.abspath(__file__))

CLIENT_IP = "10.1.1.10"
SERVER_IP = "10.1.1.20"
CLIENT_PORT = 40000
SERVER_PORT = 80
CISN = 1000
SISN = 5000
CMAC = "02:00:00:00:00:01"
SMAC = "02:00:00:00:00:02"


def build_pcap(path):
    pkt = []

    def c2s(seq, ack, flags, payload=b""):
        return (Ether(src=CMAC, dst=SMAC) / IP(src=CLIENT_IP, dst=SERVER_IP) /
                TCP(sport=CLIENT_PORT, dport=SERVER_PORT, flags=flags, seq=seq, ack=ack) /
                Raw(payload))

    def s2c(seq, ack, flags, payload=b""):
        return (Ether(src=SMAC, dst=CMAC) / IP(src=SERVER_IP, dst=CLIENT_IP) /
                TCP(sport=SERVER_PORT, dport=CLIENT_PORT, flags=flags, seq=seq, ack=ack) /
                Raw(payload))

    pkt.append(c2s(CISN, 0, "S"))
    pkt.append(s2c(SISN, CISN + 1, "SA"))
    pkt.append(c2s(CISN + 1, SISN + 1, "A"))

    # First data segment: header block is NOT terminated -> tx progress == HEADERS.
    seg1 = b"GET / HTTP/1.1\r\nHost: a\r\n"
    pkt.append(c2s(CISN + 1, SISN + 1, "PA", seg1))
    pkt.append(s2c(SISN + 1, CISN + 1 + len(seg1), "A"))

    # Second data segment: rest of the headers + body.
    seg2 = b"X-Pad: " + b"x" * 64 + b"\r\n\r\n"
    pkt.append(c2s(CISN + 1 + len(seg1), SISN + 1, "PA", seg2))
    pkt.append(s2c(SISN + 1, CISN + 1 + len(seg1) + len(seg2), "A"))

    # Server response keeps tshark happy as a complete exchange.
    resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    pkt.append(s2c(SISN + 1, CISN + 1 + len(seg1) + len(seg2), "PA", resp))
    pkt.append(c2s(CISN + 1 + len(seg1) + len(seg2), SISN + 1 + len(resp), "A"))

    pkt.append(c2s(CISN + 1 + len(seg1) + len(seg2), SISN + 1 + len(resp), "FA"))
    pkt.append(s2c(SISN + 1 + len(resp), CISN + 2 + len(seg1) + len(seg2), "FA"))
    pkt.append(c2s(CISN + 2 + len(seg1) + len(seg2), SISN + 2 + len(resp), "A"))

    wrpcap(path, pkt)
    return path


def build_rules(path, n):
    sid = 1000000
    with open(path, "w") as f:
        # rule 1 matches the completed header block: deterministic alert once fixed
        f.write('alert http1 any any -> any any (msg:"issue-9114 http.header X-Pad '
                'present"; http.header; pcre:"/X-Pad/"; sid:1; rev:1;)\n')
        for i in range(n - 1):
            # pcre-only: no content pattern, so no MPM/prefilter registration;
            # the sig is a candidate as soon as the tx is in the header state.
            f.write(
                'alert http1 any any -> any any (msg:"candidates http.header %d"; '
                'http.header; pcre:"/ZZZ%d/"; sid:%d; rev:1;)\n' % (i, i, sid + i))
    return path


def verify(path):
    if not shutil_which("tshark"):
        return "tshark not available"
    try:
        out = subprocess.check_output(
            ["tshark", "-r", path, "-Y", "http", "-T", "fields", "-e",
             "http.request.method", "-e", "http.request.uri"],
            stderr=subprocess.STDOUT, timeout=60).decode(errors="replace")
        return "tshark http fields: %s" % out.split()
    except subprocess.CalledProcessError as e:
        return "tshark failed: %s" % e.output.decode(errors="replace")


def shutil_which(name):
    return any(os.access(os.path.join(p, name), os.X_OK)
               for p in os.environ.get("PATH", "").split(os.pathsep) if p)


def main():
    pcap = build_pcap(os.path.join(OUTDIR, "test.pcap"))
    rules = build_rules(os.path.join(OUTDIR, "test.rules"), N_RULES)
    print("pcap : %s" % pcap)
    print("rules: %s (%d http.header rules)" % (rules, N_RULES))
    print("tshark: %s" % verify(pcap))


if __name__ == "__main__":
    main()
