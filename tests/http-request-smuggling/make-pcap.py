#!/usr/bin/env python3
"""Craft input.pcap: requests and responses whose body framing two peers can
read differently. Run with python3 and scapy."""

from scapy.all import Ether, IP, TCP, Raw, wrpcap

CM = "02:00:00:00:00:01"
SM = "02:00:00:00:00:02"
C = "10.0.0.1"
S = "10.0.0.2"

OK = b"HTTP/1.1 200 OK\r\nServer: test\r\nContent-Length: 2\r\n\r\nok"

# Chunked body with a Content-Length next to it.
REQ_TE_CL = (
    b"POST /a HTTP/1.1\r\n"
    b"Host: 10.0.0.2\r\n"
    b"Content-Length: 15\r\n"
    b"Transfer-Encoding: chunked\r\n"
    b"\r\n"
    b"d\r\n"
    b"bar=1&foo=123\r\n"
    b"0\r\n"
    b"\r\n"
)
# Same in a response.
GET = b"GET /b HTTP/1.1\r\nHost: 10.0.0.2\r\n\r\n"
RESP_TE_CL = (
    b"HTTP/1.1 200 OK\r\n"
    b"Server: test\r\n"
    b"Transfer-Encoding: chunked\r\n"
    b"Content-Length: 4\r\n"
    b"\r\n"
    b"5\r\n"
    b"hello\r\n"
    b"0\r\n"
    b"\r\n"
)
# Two Content-Length headers with the same value.
REQ_DUP_CL = (
    b"POST /c HTTP/1.1\r\n"
    b"Host: 10.0.0.2\r\n"
    b"Content-Length: 10\r\n"
    b"Content-Length: 11\r\n"
    b"\r\n"
    b"0123456789"
)
# The same value twice: not ambiguous, a recipient may collapse the copies.
REQ_DUP_CL_SAME = (
    b"POST /c2 HTTP/1.1\r\n"
    b"Host: 10.0.0.2\r\n"
    b"Content-Length: 10\r\n"
    b"Content-Length: 10\r\n"
    b"\r\n"
    b"0123456789"
)
# Transfer-Encoding in a protocol that does not define it.
REQ_TE_10 = (
    b"POST /d HTTP/1.0\r\n"
    b"Host: 10.0.0.2\r\n"
    b"Content-Length: 5\r\n"
    b"Transfer-Encoding: chunked\r\n"
    b"\r\n"
    b"5\r\n"
    b"hello\r\n"
    b"0\r\n"
    b"\r\n"
)
# Content-Length continued on a folding line.
REQ_FOLD_CL = (
    b"POST /e HTTP/1.1\r\n"
    b"Host: 10.0.0.2\r\n"
    b"Content-Length: 1\r\n"
    b" 0\r\n"
    b"\r\n"
    b"0123456789"
)
# An ambiguous request and a clean one in the same segment: the event belongs to
# the request that carries the framing, not to the last one parsed.
PIPE = (
    b"POST /f HTTP/1.1\r\n"
    b"Host: 10.0.0.2\r\n"
    b"Content-Length: 15\r\n"
    b"Transfer-Encoding: chunked\r\n"
    b"\r\n"
    b"d\r\n"
    b"bar=1&foo=123\r\n"
    b"0\r\n"
    b"\r\n"
    b"GET /g HTTP/1.1\r\n"
    b"Host: 10.0.0.2\r\n"
    b"Content-Length: 0\r\n"
    b"\r\n"
)

# A request that never completes. In a TE.CL desync the back end follows the
# Content-Length while libhtp waits for a chunk that never arrives, so an event
# raised only at completion would be lost exactly where it matters.
REQ_UNFINISHED = (
    b"POST /g HTTP/1.1\r\n"
    b"Host: 10.0.0.2\r\n"
    b"Content-Length: 4\r\n"
    b"Transfer-Encoding: chunked\r\n"
    b"\r\n"
    b"ffff\r\n"
    b"zz"
)
# The same headers with no body at all: the capture ends mid-request.
REQ_HEADERS_ONLY = (
    b"POST /h HTTP/1.1\r\n"
    b"Host: 10.0.0.2\r\n"
    b"Content-Length: 4\r\n"
    b"Transfer-Encoding: chunked\r\n"
    b"\r\n"
)
# TE next to C-L, and a body that is not a chunk size at all: libhtp fails in
# the chunk parser, so the request neither reaches body data nor completes.
REQ_TE_CL_UNPARSABLE = (
    b"POST /i HTTP/1.1\r\n"
    b"Host: 10.0.0.2\r\n"
    b"Content-Length: 15\r\n"
    b"Transfer-Encoding: chunked\r\n"
    b"\r\n"
    b"GET /j HTTP/1.1\r\n"
)

FLOWS = [
    (11001, [REQ_TE_CL], [OK]),
    (11002, [GET], [RESP_TE_CL]),
    (11003, [REQ_DUP_CL], [OK]),
    (11004, [REQ_TE_10], [OK]),
    (11005, [REQ_FOLD_CL], [OK]),
    (11006, [PIPE], [OK, OK]),
    (11007, [REQ_UNFINISHED], []),
    (11008, [REQ_HEADERS_ONLY], []),
    (11009, [REQ_TE_CL_UNPARSABLE], []),
    (11010, [REQ_DUP_CL_SAME], [OK]),
]


def flow(sport, req_parts, resp_parts):
    """A handshake, the request segments, the response segments and a close,
    with consistent sequence numbers."""

    def pkt(src, flags, seq, ack, load=None):
        if src == "c":
            e = Ether(src=CM, dst=SM) / IP(src=C, dst=S)
            t = TCP(sport=sport, dport=80, flags=flags, seq=seq, ack=ack, window=8192)
        else:
            e = Ether(src=SM, dst=CM) / IP(src=S, dst=C)
            t = TCP(sport=80, dport=sport, flags=flags, seq=seq, ack=ack, window=8192)
        if load:
            t = t / Raw(load=load)
        return e / t

    csq, ssq = 1000, 2000
    out = []
    out.append(pkt("c", "S", csq, ssq))
    csq += 1
    out.append(pkt("s", "SA", ssq, csq))
    ssq += 1
    out.append(pkt("c", "A", csq, ssq))
    for part in req_parts:
        out.append(pkt("c", "PA", csq, ssq, part))
        csq += len(part)
        # ACK before the next part, so a split stays a split in IDS: without
        # this the reassembler hands the stream one contiguous call.
        out.append(pkt("s", "A", ssq, csq))
    for part in resp_parts:
        out.append(pkt("s", "PA", ssq, csq, part))
        ssq += len(part)
        out.append(pkt("c", "A", csq, ssq))
    out.append(pkt("c", "FA", csq, ssq))
    csq += 1
    out.append(pkt("s", "FA", ssq, csq))
    ssq += 1
    out.append(pkt("c", "A", csq, ssq))
    return out


def stamp(pkts):
    """Fixed timestamps, so regenerating gives the same bytes."""
    for i, p in enumerate(pkts):
        p.time = 1700000000.0 + i * 0.001
    return pkts


pkts = []
for sport, req, resp in FLOWS:
    pkts += flow(sport, req, resp)
wrpcap("input.pcap", stamp(pkts))
print("wrote input.pcap: %d packets" % len(pkts))
