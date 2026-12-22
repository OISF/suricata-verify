#!/usr/bin/env python3
"""Craft a TCP flow where client data reaches stream.reassembly.depth before
the server ACKs it.

Client stream: --pre bytes (sent and ACKed first), then a contiguous burst of
--burst bytes, all sent before the server ACKs any of it. --http makes the
burst start with an HTTP POST request. The burst is 'X' filled and carries
--marker at stream offset --marker-at.

--order ooo sends the burst's last segment first (reaching depth out of
order), then the rest in order.

After the burst the server ACKs it (--ack all) or not (--ack none), the client
sends --triggers ACK-only packets, then the flow closes (--close).
"""
import argparse
from scapy.all import Ether, IP, TCP, Raw, PcapWriter

ap = argparse.ArgumentParser()
ap.add_argument('out')
ap.add_argument('--pre', default='')
ap.add_argument('--burst', type=int, default=30000)
ap.add_argument('--marker', default='EVIL')
ap.add_argument('--marker-at', type=int, default=4)
ap.add_argument('--http', action='store_true')
ap.add_argument('--order', choices=['normal', 'ooo'], default='normal')
ap.add_argument('--ack', choices=['all', 'none'], default='all')
ap.add_argument('--triggers', type=int, default=2)
ap.add_argument('--close', choices=['fin', 'rst', 'none'], default='fin')
ap.add_argument('--seg', type=int, default=1460)
ap.add_argument('--dport', type=int, default=4444)
ap.add_argument('--ack-now', action='store_true',
                help='server ACKs each burst segment right after it')
ap.add_argument('--ack-lag', type=int, default=0,
                help='server ACKs during the burst, this many segments behind')
ap.add_argument('--probe-at', type=int, default=-1,
                help='before the burst, send a 10 byte segment at this stream offset')
ap.add_argument('--srv-window', type=int, default=65535)
ap.add_argument('--no-wscale', action='store_true')
a = ap.parse_args()

C, S = '10.0.0.1', '10.0.0.2'
sp, dp = 40000, a.dport
cisn, sisn = 1000, 50000
eth = Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02')
ethr = Ether(src='02:00:00:00:00:02', dst='02:00:00:00:00:01')
t = [1700000000.0]
pw = PcapWriter(a.out, linktype=1, sync=False)


def put(pkt):
    t[0] += 0.0001
    pkt.time = t[0]
    pw.write(pkt)


def c2s(seq, ack, flags='A', data=b''):
    p = eth / IP(src=C, dst=S) / TCP(sport=sp, dport=dp, seq=seq, ack=ack, flags=flags,
                                     window=65535)
    if data:
        p = p / Raw(data)
    put(p)


def s2c(seq, ack, flags='A'):
    put(ethr / IP(src=S, dst=C) / TCP(sport=dp, dport=sp, seq=seq, ack=ack, flags=flags,
                                      window=a.srv_window))


opts = [('MSS', 1460)] if a.no_wscale else [('MSS', 1460), ('WScale', 7)]
put(eth / IP(src=C, dst=S) / TCP(sport=sp, dport=dp, seq=cisn, flags='S', window=65535,
                                 options=opts))
put(ethr / IP(src=S, dst=C) / TCP(sport=dp, dport=sp, seq=sisn, ack=cisn + 1, flags='SA',
                                  window=a.srv_window, options=opts))
c0 = cisn + 1
s0 = sisn + 1
c2s(c0, s0)

pre = a.pre.encode()
if pre:
    c2s(c0, s0, 'PA', pre)
    s2c(s0, c0 + len(pre))

burst = bytearray(b'X' * a.burst)
if a.http:
    body = a.burst
    while True:
        hdr = ('POST /upload HTTP/1.1\r\nHost: example.com\r\n'
               'Content-Length: %d\r\n\r\n' % body).encode()
        if len(hdr) + body == a.burst:
            break
        body = a.burst - len(hdr)
    burst[0:len(hdr)] = hdr
m = a.marker.encode()
mo = a.marker_at - len(pre)
burst[mo:mo + len(m)] = m

start = c0 + len(pre)
segs = []
off = 0
while off < a.burst:
    n = min(a.seg, a.burst - off)
    segs.append((start + off, bytes(burst[off:off + n])))
    off += n
if a.order == 'ooo':
    segs = segs[-1:] + segs[:-1]
if a.probe_at >= 0:
    c2s(c0 + a.probe_at, s0, 'PA', b'P' * 10)
for i, (seq, data) in enumerate(segs):
    c2s(seq, s0, 'PA', data)
    if a.ack_now:
        s2c(s0, seq + len(data))
    elif a.ack_lag and i >= a.ack_lag:
        s2c(s0, segs[i - a.ack_lag][0] + len(segs[i - a.ack_lag][1]))

end = start + a.burst
if a.ack == 'all':
    s2c(s0, end)
for _ in range(a.triggers):
    c2s(end, s0)
if a.close == 'fin':
    c2s(end, s0, 'FA')
    s2c(s0, end + 1, 'FA')
    c2s(end + 1, s0 + 1)
elif a.close == 'rst':
    c2s(end, s0, 'R')
pw.close()
