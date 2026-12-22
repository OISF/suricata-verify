#!/usr/bin/env python3
"""Craft input.pcap: chunked bodies whose framing peers can read differently.
Run with python3 and scapy."""

from scapy.all import Ether, IP, TCP, Raw, wrpcap

CM = "02:00:00:00:00:01"
SM = "02:00:00:00:00:02"
C = "10.0.0.1"
S = "10.0.0.2"

TE = b"Host: 10.0.0.2\r\nTransfer-Encoding: chunked\r\n\r\n"
OK = b"HTTP/1.1 200 OK\r\nServer: test\r\nContent-Length: 2\r\n\r\nok"
OK_HDR = b"HTTP/1.1 200 OK\r\nServer: test\r\nContent-Length: 5\r\n\r\nhello"
GET = b"GET / HTTP/1.1\r\nHost: 10.0.0.2\r\n\r\n"

# Chunk size padded with a leading zero.
REQ_ZEROS = b"POST /a HTTP/1.1\r\n" + TE + b"0a\r\nabcdefghij\r\n0\r\n\r\n"
RESP_ZEROS = (
    b"HTTP/1.1 200 OK\r\nServer: test\r\nTransfer-Encoding: chunked\r\n\r\n"
    b"0a\r\nabcdefghij\r\n0\r\n\r\n"
)
# Chunk size padded with whitespace.
REQ_WS = b"POST /b HTTP/1.1\r\n" + TE + b" 5 \r\nhello\r\n0\r\n\r\n"
RESP_WS = (
    b"HTTP/1.1 200 OK\r\nServer: test\r\nTransfer-Encoding: chunked\r\n\r\n"
    b" 5 \r\nhello\r\n0\r\n\r\n"
)
# Chunk lines end with a bare LF.
REQ_LF = b"POST /c HTTP/1.1\r\n" + TE + b"5\nhello\n0\n\n"
RESP_LF = (
    b"HTTP/1.1 200 OK\r\nServer: test\r\nTransfer-Encoding: chunked\r\n\r\n"
    b"5\nhello\n0\n\n"
)
# Chunk data is followed by junk instead of CRLF.
REQ_SEP = b"POST /d HTTP/1.1\r\n" + TE + b"5\r\nhelloXY\r\n0\r\n\r\n"
RESP_SEP = (
    b"HTTP/1.1 200 OK\r\nServer: test\r\nTransfer-Encoding: chunked\r\n\r\n"
    b"5\r\nhelloXY\r\n0\r\n\r\n"
)
# An extension on the size line and junk after the chunk data: two conditions,
# both of which have to be reported.
RESP_EXT_SEP = (
    b"HTTP/1.1 200 OK\r\nServer: test\r\nTransfer-Encoding: chunked\r\n\r\n"
    b"5;a=1\r\nhelloXY\r\n0\r\n\r\n"
)
# Data after the size that is neither whitespace nor an extension. "0x5" ends the
# body here, while a peer parsing with a base-16 integer conversion reads 5.
REQ_TRAILING = b"POST /e HTTP/1.1\r\n" + TE + b"0x5\r\nhello\r\n0\r\n\r\n"
# The same bytes, split so that a terminator straddles the segment boundary:
# "hello\r" | "\n" is a CRLF, and "helloXY" | "\r\n" is a bad separator.
RESP_CLEAN_A = (
    b"HTTP/1.1 200 OK\r\nServer: test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r",
    b"\n0\r\n\r\n",
)
RESP_JUNK_A = (
    b"HTTP/1.1 200 OK\r\nServer: test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXY",
    b"\r\n0\r\n\r\n",
)
REQ_CLEAN_A = (
    b"POST /f HTTP/1.1\r\n" + TE + b"5\r\nhello\r",
    b"\n0\r\n\r\n",
)

# A size with a leading zero in a body that never completes: the sender decides
# whether a request finishes, so the condition must not wait for completion.
REQ_ZEROS_EOF = b"POST /g HTTP/1.1\r\n" + TE + b"0a\r\nzz"
# Junk after chunk data, cut off from its line ending by the segment boundary.
# Those bytes used to be buffered and prepended to the next size line, which then
# read a 16-byte chunk and swallowed the request pipelined behind it.
REQ_JUNK_SPLIT = (
    b"POST /h HTTP/1.1\r\n" + TE + b"5\r\nhello1",
    b"\r\n0\r\n\r\nGET /i HTTP/1.1\r\nHost: 10.0.0.2\r\n\r\n",
)
# Data after a response size that is neither whitespace nor an extension.
RESP_TRAILING = (
    b"HTTP/1.1 200 OK\r\nServer: test\r\nTransfer-Encoding: chunked\r\n\r\n"
    b"0x5\r\nhello\r\n0\r\n\r\n"
)

FLOWS = [
    (11001, [REQ_ZEROS], [OK]),
    (11002, [GET], [RESP_ZEROS]),
    (11003, [REQ_WS], [OK]),
    (11004, [GET], [RESP_WS]),
    (11005, [REQ_LF], [OK]),
    (11006, [GET], [RESP_LF]),
    (11007, [REQ_SEP], [OK]),
    (11008, [GET], [RESP_SEP]),
    (11009, [GET], [RESP_EXT_SEP]),
    (11010, [GET], RESP_CLEAN_A),
    (11011, [GET], RESP_JUNK_A),
    (11012, [REQ_TRAILING], [OK]),
    (11013, REQ_CLEAN_A, [OK]),
    (11014, [GET], [RESP_TRAILING]),
    (11015, [REQ_ZEROS_EOF], []),
    (11016, REQ_JUNK_SPLIT, [OK]),
]


def flow(sport, req_parts, resp_parts):
    """A handshake, the request, the response and a close. Each side is a list of
    segments, so a boundary can fall inside a chunk terminator."""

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
