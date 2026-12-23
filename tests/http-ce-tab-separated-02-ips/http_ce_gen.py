#!/usr/bin/env python3
"""HTTP/1.1 responses with a Content-Encoding header and a body encoded in
layers, to compare what Suricata decodes with what a client decodes.

usage: http_ce_gen.py out.pcap --flow "CE|ENC[|zeros:N]" [--flow ...]
       [--keepalive] [--raw out.bin]
  CE:  Content-Encoding header value, e.g. "gzip, br"; \t is a tab
  ENC: encodings applied in order (gzip, deflate, br, zstd, none), e.g. gzip,br
  zeros:N: body of N zero bytes instead of the marker page
  one TCP flow per --flow, client ports 40001, 40002, ...; with --keepalive
  all responses go over one connection, one request each
  --raw: write the raw response bytes of the first flow (to serve to a client)
"""
import argparse
import gzip
import zlib
import brotli
from compression import zstd
from scapy.all import IP, TCP, Raw, wrpcap

ap = argparse.ArgumentParser()
ap.add_argument('out')
ap.add_argument('--flow', action='append', required=True)
ap.add_argument('--raw')
ap.add_argument('--keepalive', action='store_true')
a = ap.parse_args()

ENC = {'gzip': lambda d: gzip.compress(d, mtime=0), 'deflate': zlib.compress,
       'br': brotli.compress, 'zstd': zstd.compress, 'none': lambda d: d}
pkts = []
t = [1700000000.0]


def put(p):
    t[0] += 0.001
    p.time = t[0]
    pkts.append(p)


CLI, SRV = '10.0.0.1', '10.0.0.2'
C = dict(src=CLI, dst=SRV)
S = dict(src=SRV, dst=CLI)
st = {}


def open_conn(sport):
    st.update(cseq=1000, sseq=5000, cp=dict(sport=sport, dport=80), sp=dict(sport=80, dport=sport))
    put(IP(**C) / TCP(**st['cp'], flags='S', seq=st['cseq']))
    put(IP(**S) / TCP(**st['sp'], flags='SA', seq=st['sseq'], ack=st['cseq'] + 1))
    st['cseq'] += 1
    st['sseq'] += 1
    put(IP(**C) / TCP(**st['cp'], flags='A', seq=st['cseq'], ack=st['sseq']))


def send(d, data):
    cp, sp = st['cp'], st['sp']
    for i in range(0, len(data), 1400):
        seg = data[i:i + 1400]
        if d == 'c':
            put(IP(**C) / TCP(**cp, flags='PA', seq=st['cseq'], ack=st['sseq']) / Raw(seg))
            st['cseq'] += len(seg)
            put(IP(**S) / TCP(**sp, flags='A', seq=st['sseq'], ack=st['cseq']))
        else:
            put(IP(**S) / TCP(**sp, flags='PA', seq=st['sseq'], ack=st['cseq']) / Raw(seg))
            st['sseq'] += len(seg)
            put(IP(**C) / TCP(**cp, flags='A', seq=st['cseq'], ack=st['sseq']))


def close_conn():
    cp, sp = st['cp'], st['sp']
    put(IP(**S) / TCP(**sp, flags='FA', seq=st['sseq'], ack=st['cseq']))
    put(IP(**C) / TCP(**cp, flags='FA', seq=st['cseq'], ack=st['sseq'] + 1))
    put(IP(**S) / TCP(**sp, flags='A', seq=st['sseq'] + 1, ack=st['cseq'] + 1))


raw = b''
for n, flow in enumerate(a.flow):
    parts = flow.split('|')
    # a literal \t in CE stands for a tab
    ce, enc = parts[0].replace('\\t', '\t'), parts[1]
    body = b'<html>' + b'A' * 200 + b' EVIL marker ' + b'B' * 200 + b'</html>\n'
    if len(parts) > 2 and parts[2].startswith('zeros:'):
        body = bytes(int(parts[2][6:]))
    for e in [x for x in enc.split(',') if x]:
        body = ENC[e](body)
    last = n == len(a.flow) - 1
    conn = b'close' if (last or not a.keepalive) else b'keep-alive'
    resp = (b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: ' +
            ce.encode() + b'\r\nContent-Length: %d\r\nConnection: %s\r\n\r\n' %
            (len(body), conn) + body)
    raw += resp
    req = b'GET /%d HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip, deflate, br, zstd\r\n\r\n' % n
    if n == 0 or not a.keepalive:
        open_conn(40001 + n)
    send('c', req)
    send('s', resp)
    if last or not a.keepalive:
        close_conn()
    if a.raw and not a.keepalive and n == 0:
        open(a.raw, 'wb').write(resp)
if a.raw and a.keepalive:
    open(a.raw, 'wb').write(raw)
wrpcap(a.out, pkts)
