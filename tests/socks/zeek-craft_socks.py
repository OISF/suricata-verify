#!/usr/bin/env python3
"""Craft SOCKS protocol test captures.

Three modes, all Ethernet/IPv4/TCP with checksums computed by scapy:

1. `--patch-chosen SRC DST HEXBYTE`
   Byte-patch of a real capture: rewrite the SOCKS5 *method-selection* byte in
   the server's 2-byte greeting reply (`05 02` -> `05 <HEXBYTE>`), nothing else.
   Length is unchanged, so all seq/ack stay valid. Tests whether a parser
   branches on the selected-method byte or on the subnegotiation's own VER byte.

2. `--rechunk SRC DST SEG [HSKIP]`
   Same traffic as SRC, but everything after the first HSKIP (default 4) TCP
   payload frames is re-segmented into at most SEG-byte segments -- tunnel
   payload split across many segments. The SOCKS framing (greeting, DOMAIN
   CONNECT, reply) is copied verbatim from the source capture.

3. `--embed-tunnel SRC DST DOMAIN PORT SEG`
   Fresh SOCKS5 no-auth exchange (SYN/handshake, greeting `05 01 00`, reply
   `05 00`, CONNECT by DOMAIN ATYP=3 to `DOMAIN:PORT`, reply
   `05 00 00 01 0.0.0.0 PORT`), then SRC's TCP payload bytes carried through the
   tunnel in at most SEG-byte segments, alternating directions.

Used as:

    ./craft_socks.py --patch-chosen   ~/.../Traces/socks-auth.pcap       socks-auth-chosen-03.pcap 03
    ./craft_socks.py --patch-chosen   ~/.../Traces/socks-auth.pcap       socks-auth-chosen-fe.pcap fe
    ./craft_socks.py --rechunk        ~/.../Traces/socks-with-ssl.pcap   socks-domain-tls-manyseg.pcap 64
    ./craft_socks.py --embed-tunnel   ~/.../Traces/ssh/ssh.pcap  socks-domain-ssh-manyseg.pcap d:example.org 22 120 12000

Payload bytes come from the Zeek project's test-suite traces (see ../README.md
for attribution); the TCP framing of the `*manyseg*` files is generated here.
"""
import collections
import socket
import subprocess
import sys
import time

from scapy.all import IP, Raw, TCP, UDP, Ether, PcapReader, PcapWriter

MAC_OF = {}   # unused when fix_macs=False; kept for backwards compat


def payload_frames(path):
    """Return each direction's payload once, in sequence order.

    Reassembly can expose the same bytes in more than one tshark field. Track
    sequence numbers per direction so retransmissions and gap fills are not
    duplicated.
    """
    conv = collections.defaultdict(lambda: [None, bytearray()])
    out = []
    with PcapReader(path) as reader:
        for frame in reader:
            if IP not in frame or TCP not in frame or Raw not in frame:
                continue
            data = bytes(frame[Raw].load)
            if not data:
                continue
            ip, tcp = frame[IP], frame[TCP]
            key = (ip.src, tcp.sport, ip.dst, tcp.dport)
            seq = tcp.seq
            base, buf = conv[key]
            if base is None:
                base = seq
                conv[key][0] = base
            if seq < base:
                conv[key][1] = bytearray(base - seq) + buf
                conv[key][0] = seq
                base, buf = conv[key]
            off = seq - base
            if off > len(buf):
                buf.extend(bytes(off - len(buf)))
            end = off + len(data)
            if end <= len(buf):
                continue
            fresh_from = max(0, len(buf) - off)
            buf.extend(data[len(buf) - off if len(buf) > off else 0:])
            out.append((key[0], key[1], key[3],
                        bytes(data[fresh_from:]) if fresh_from else bytes(data)))
    return out


def patch_chosen(src, dst, byte):
    n = 0
    with PcapReader(src) as rd:
        pkts = list(rd)
    for p in pkts:
        if Raw in p and len(p[Raw].load) == 2 and p[Raw].load[:1] == b"\x05" and p[Raw].load[1:2] == b"\x02":
            p[Raw].load = b"\x05" + bytes([byte])
            del p[TCP].chksum
            del p[IP].chksum
            n += 1
    if n != 1:
        print("warning: patched %d selection frames" % n, file=sys.stderr)
    write(dst, pkts)
    return "%s (%d selection byte patched to 0x%02x)" % (dst, n, byte)


def rechunk(src, dst, seg, hskip=4):
    rows = payload_frames(src)
    if len(rows) <= hskip:
        raise SystemExit("source has no tunnel payload to re-segment")
    cli, cli_port = rows[0][0], rows[0][1]
    srv = next((r[0] for r in rows if r[0] != cli), None)
    srv_port = next((r[1] for r in rows if r[0] != cli), None)
    if srv is None:
        raise SystemExit("only one direction in %s" % src)
    out, seq, t0 = [], {cli: 1001, srv: 5001}, time.time() - 1000.0
    out.append(pkt(t0, cli, cli_port, srv, srv_port, "S", seq[cli], 0))
    seq[cli] += 1                  # the SYN consumes one sequence number
    out.append(pkt(t0, srv, srv_port, cli, cli_port, "SA", seq[srv], seq[cli]))
    seq[srv] += 1
    out.append(pkt(t0, cli, cli_port, srv, srv_port, "A", seq[cli], seq[srv]))
    for i, (a, ap, bp, data) in enumerate(rows):
        b, bport = (srv, srv_port) if a == cli else (cli, cli_port)
        pieces = [data] if i < hskip else [data[o:o + seg] for o in range(0, len(data), seg)]
        for piece in pieces:
            out.append(pkt(t0 + i * 0.001, a, ap, b, bport, "PA", seq[a], seq[b], piece))
            seq[a] += len(piece)
    write(dst, out, fix_macs=True)
    nseg = len([1 for p in out if Raw in p])
    return "%s (%d payload segments, <=%d B, from %d source frames)" % (dst, nseg, seg, len(rows))


def embed_tunnel(src, dst, target, port, seg, maxbytes=16000):
    """target is 'd:<domain>' (ATYP 3), '4:<ipv4>' (ATYP 1) or '6:<ipv6>' (ATYP 4).

    The tunnel payload is the first stream of SRC, frame by frame, re-split into
    segments of at most SEG bytes; direction of every piece follows the source
    frame it came from, so the embedded protocol stays byte-order correct.
    """
    rows = payload_frames(src)
    if not rows:
        raise SystemExit("no TCP payload in %s" % src)
    ep_a = rows[0][0]
    ep_b = next((r[0] for r in rows if r[0] != ep_a), ep_a)
    if ep_b == ep_a:
        raise SystemExit("%s has a single direction only" % src)
    picked, total = [], 0
    for ip, _sp, _dp, data in rows:
        if ip not in (ep_a, ep_b):
            continue                      # a different conversation, skip
        if total >= maxbytes:
            break
        picked.append((ip, data))
        total += len(data)
    body_total = sum(len(d) for _, d in picked)
    cli, srv, cli_port, srv_port = "192.0.2.10", "192.0.2.20", 41000, 1080
    out, seq, t0 = [], {cli: 1001, srv: 5001}, time.time() - 1000.0
    out.append(pkt(t0, cli, cli_port, srv, srv_port, "S", seq[cli], 0))
    seq[cli] += 1                  # the SYN consumes one sequence number
    out.append(pkt(t0, srv, srv_port, cli, cli_port, "SA", seq[srv], seq[cli]))
    seq[srv] += 1
    out.append(pkt(t0, cli, cli_port, srv, srv_port, "A", seq[cli], seq[srv]))
    kind, _, addr = target.partition(":")
    if kind == "d":
        req = bytes([5, 1, 0, 3, len(addr.encode())]) + addr.encode() + port.to_bytes(2, "big")
        rep = bytes([5, 0, 0, 1]) + bytes(4) + port.to_bytes(2, "big")
        label = "DOMAIN %s" % addr
    elif kind == "4":
        req = bytes([5, 1, 0, 1]) + socket.inet_aton(addr) + port.to_bytes(2, "big")
        rep = bytes([5, 0, 0, 1]) + socket.inet_aton(addr) + port.to_bytes(2, "big")
        label = "IPV4 %s" % addr
    elif kind == "6":
        req = bytes([5, 1, 0, 4]) + socket.inet_pton(socket.AF_INET6, addr) + port.to_bytes(2, "big")
        rep = bytes([5, 0, 0, 4]) + socket.inet_pton(socket.AF_INET6, addr) + port.to_bytes(2, "big")
        label = "IPV6 %s" % addr
    else:
        raise SystemExit("bad target %r (use a d:/4:/6: prefix)" % target)
    framing = [
        (cli, bytes([5, 1, 0])),                                                    # greeting, no auth
        (srv, bytes([5, 0])),                                                       # chosen: no auth
        (cli, req),                                                                 # CONNECT
        (srv, rep),                                                                 # granted
    ]
    t = t0
    for who, data in framing:
        a, ap, b, bp = (cli, cli_port, srv, srv_port) if who == cli else (srv, srv_port, cli, cli_port)
        out.append(pkt(t, a, ap, b, bp, "PA", seq[a], seq[b], data))
        seq[a] += len(data)
        t += 0.01
    for ip, data in picked:
        who = cli if ip == ep_a else srv
        a, ap, b, bp = (cli, cli_port, srv, srv_port) if who == cli else (srv, srv_port, cli, cli_port)
        for o in range(0, len(data), seg):
            piece = data[o:o + seg]
            out.append(pkt(t, a, ap, b, bp, "PA", seq[a], seq[b], piece))
            seq[a] += len(piece)
            t += 0.001
    write(dst, out, fix_macs=True)
    return "%s (CONNECT %s:%d, %d B tunnel payload in %d segments from %d source frames)" % (
        dst, label, port, body_total, len(out) - 7, len(picked))


def pkt(t, a, ap, b, bp, flags, seq, ack, payload=None):
    p = IP(src=a, dst=b, ttl=64) / TCP(sport=ap, dport=bp, flags=flags, seq=seq, ack=ack, window=65535)
    if payload:
        p = p / Raw(load=payload)
    eth = Ether(type=0x0800) / p            # MACs filled by write()
    eth.time = t
    return eth


# --- a small explicit flow builder for the synthetic cases ------------------

class Flow:
    """One TCP conversation (with handshake) plus optional UDP 'legs'."""

    def __init__(self, cli="192.0.2.10", srv="192.0.2.20", cport=41000, sport=1080):
        self.cli, self.srv, self.cport, self.sport = cli, srv, cport, sport
        self.seq = {cli: 1001, srv: 5001}
        self.t = time.time() - 1000.0
        self.pkts = []
        self.pkts.append(pkt(self.t, cli, cport, srv, sport, "S", self.seq[cli], 0))
        self.seq[cli] += 1          # the SYN consumes one sequence number
        self.pkts.append(pkt(self.t, srv, sport, cli, cport, "SA", self.seq[srv], self.seq[cli]))
        self.seq[srv] += 1
        self.pkts.append(pkt(self.t, cli, cport, srv, sport, "A", self.seq[cli], self.seq[srv]))

    def tcp(self, who, data, gap=0.01, src=None):
        """Append data from 'who' (cli/srv). src overrides the split point."""
        a, ap, b, bp = self._endpoints(who)
        if src is not None:
            self.pkts.append(pkt(self.t, a, ap, b, bp, "PA", self.seq[a], self.seq[b], src))
            self.seq[a] += len(src)
        self.pkts.append(pkt(self.t, a, ap, b, bp, "PA", self.seq[a], self.seq[b], data))
        self.seq[a] += len(data)
        self.t += gap

    def tcp_split(self, who, data, at, gap=0.01):
        """One message delivered in exactly two segments, split at byte `at`."""
        self.tcp(who, data[at:], gap=gap, src=data[:at])

    def udp(self, who, data, relay_port=None, frag=0, hdr_ip=None, hdr_port=None, gap=0.02):
        """A SOCKS5 UDP-request framed datagram (RSV RSV FRAG ATYP ADDR PORT).

        The *outer* addressing is always client <-> relay (RFC 1928 section 4.1:
        datagrams go to the relay address returned in the ASSOCIATE reply, and
        back to the client); the inner header carries the far endpoint, i.e.
        the target on the way out and the client's own address on the way in.
        """
        from scapy.all import UDP
        a, ap, b, bp = self._endpoints(who, sport=relay_port)
        hi, hip = (b, bp) if who == "srv" else (hdr_ip or b, hdr_port or bp)
        hdr = b"\x00\x00" + bytes([frag, 1]) + socket.inet_aton(hi) + hip.to_bytes(2, "big")
        p = IP(src=a, dst=b, ttl=64) / UDP(sport=ap, dport=bp) / Raw(load=hdr + data)
        eth = Ether(type=0x0800) / p
        eth.time = self.t
        self.pkts.append(eth)
        self.t += gap

    def fin(self, who="cli"):
        a, ap, b, bp = self._endpoints(who)
        self.pkts.append(pkt(self.t, a, ap, b, bp, "FA", self.seq[a], self.seq[b]))

    def _endpoints(self, who, sport=None):
        if who == "cli":
            return self.cli, self.cport, self.srv, sport or self.sport
        return self.srv, sport or self.sport, self.cli, self.cport


def greeting(methods):
    return bytes([5, len(methods)]) + bytes(methods)


def subneg(user, pwd):
    """RFC 1929 username/password request (bytes or str)."""
    u = user.encode() if isinstance(user, str) else user
    p = pwd.encode() if isinstance(pwd, str) else pwd
    return bytes([1, len(u)]) + u + bytes([len(p)]) + p


def reply(status, addr=None, port=0):
    """SOCKS5 reply: VER STATUS RSV ATYP BND.ADDR BND.PORT, or a 2 byte selection."""
    if addr is None:
        return bytes([5, status])
    addr = str(addr)
    if is_ip6(addr):
        body, at = socket.inet_pton(socket.AF_INET6, addr), 4
    elif is_ip4(addr):
        body, at = socket.inet_aton(addr), 1
    else:
        body, at = bytes([len(addr.encode())]) + addr.encode(), 3
    return bytes([5, status, 0, at]) + body + port.to_bytes(2, "big")


def is_ip4(s):
    try:
        socket.inet_pton(socket.AF_INET, s)
        return True
    except OSError:
        return False


def is_ip6(s):
    try:
        socket.inet_pton(socket.AF_INET6, s)
        return True
    except OSError:
        return False


def connect(cmd, atyp, addr, port):
    """SOCKS5 request: VER CMD RSV ATYP DST.ADDR DST.PORT."""
    addr = str(addr)
    if is_ip6(addr):
        a, at = socket.inet_pton(socket.AF_INET6, addr), 4
    elif is_ip4(addr):
        a, at = socket.inet_aton(addr), 1
    else:
        a, at = bytes([len(addr.encode())]) + addr.encode(), 3
    return bytes([5, cmd, 0, at]) + a + port.to_bytes(2, "big")


def udp_data_from(path, count=2):
    """First `count` UDP payloads (typically query, response) straight from the file."""
    rows = []
    with PcapReader(path) as reader:
        for frame in reader:
            if IP not in frame or UDP not in frame:
                continue
            data = bytes(frame[UDP].payload)
            if not data:
                continue
            rows.append(data)
            if len(rows) >= count:
                break
    return rows


def case_udp_associate(dst, dns_src, relay_port=41000, frag_test=False):
    """SOCKS5 UDP ASSOCIATE: cmd 0x03, relay address in the reply, UDP leg."""
    f = Flow()
    f.tcp("cli", greeting([0]))
    f.tcp("srv", reply(0))
    f.tcp("cli", connect(3, "ipv4", f.cli, 0))
    f.tcp("srv", reply(0, "192.0.2.20", relay_port))
    dns = udp_data_from(dns_src)
    if not dns:
        raise SystemExit("no UDP payload in %s" % dns_src)
    if frag_test:
        d = dns[0] * 40                      # 1600 B, over the 500 B minimum fragment
        half = 900                            # last fragment smaller, per RFC 1928 s5
        f.udp("cli", d[:half], relay_port=relay_port, frag=0, hdr_ip="8.8.8.8", hdr_port=53)
        f.udp("cli", d[half:], relay_port=relay_port, frag=1, hdr_ip="8.8.8.8", hdr_port=53)
    else:
        f.udp("cli", dns[0], relay_port=relay_port, hdr_ip="8.8.8.8", hdr_port=53)
        f.udp("srv", dns[1] if len(dns) > 1 else dns[0], relay_port=relay_port)
    f.fin()
    write(dst, f.pkts, fix_macs=True)
    return "%s (UDP ASSOCIATE%s, %d UDP datagrams on the relay leg)" % (
        dst, " + 2 fragments" if frag_test else "", 2 if not frag_test else 2)


def case_bind(dst, payload=None):
    """SOCKS5 BIND: cmd 0x02, first reply then the zero-version inbound-conn reply."""
    f = Flow()
    f.tcp("cli", greeting([0]))
    f.tcp("srv", reply(0))
    f.tcp("cli", connect(2, "ipv4", "0.0.0.0", 0))
    f.tcp("srv", reply(0, "192.0.2.20", 41000))          # bound, awaiting connection
    f.tcp("srv", bytes([0, 0, 0, 1]) + socket.inet_aton("203.0.113.7") + (5000).to_bytes(2, "big"))
    if payload:
        f.tcp("cli", payload[:400])
        f.tcp("srv", payload[400:800])
    f.fin()
    write(dst, f.pkts, fix_macs=True)
    return "%s (BIND, 2 server replies, second VER=0)" % dst


def case_nomethod(dst):
    f = Flow()
    f.tcp("cli", greeting([1]))                          # client offers GSSAPI only
    f.tcp("srv", reply(0xFF))                            # X'FF' no acceptable methods
    f.fin()
    write(dst, f.pkts, fix_macs=True)
    return "%s (0xFF no acceptable methods, connection then closed)" % dst


def case_auth_fail(dst, retry=False):
    f = Flow()
    f.tcp("cli", greeting([0, 2]))
    f.tcp("srv", reply(2))
    f.tcp("cli", subneg("bob", "wrongpassword"))
    if retry:
        f.tcp("srv", bytes([1, 0xFF]))                   # nonstandard retry attempt; parser must stop
        f.tcp("cli", subneg("bob", "secret"))
        f.tcp("srv", bytes([1, 0]))
    else:
        f.tcp("srv", bytes([1, 1]))                      # failure, no retry
    f.fin()
    write(dst, f.pkts, fix_macs=True)
    return "%s (user/pass auth %s)" % (dst, "fails; retry must be ignored" if retry else "fails")


def case_split(dst, what="connect", at=1):
    """One SOCKS message delivered across exactly two TCP segments."""
    f = Flow()
    if what == "greeting":
        f.tcp_split("cli", greeting([0, 2]), at)
        f.tcp("srv", reply(2))
        f.tcp("cli", subneg("bob", "secret"))
        f.tcp("srv", bytes([1, 0]))
        f.tcp("cli", connect(1, "ipv4", "192.0.2.30", 22))
    elif what == "subneg":
        f.tcp("cli", greeting([0, 2]))
        f.tcp("srv", reply(2))
        f.tcp_split("cli", subneg("bob", "secret"), at)
        f.tcp("srv", bytes([1, 0]))
        f.tcp("cli", connect(1, "ipv4", "192.0.2.30", 22))
    else:
        f.tcp("cli", greeting([0]))
        f.tcp("srv", reply(0))
        f.tcp_split("cli", connect(1, "domain", "www.example-long-domain-name.org", 443), at)
    f.tcp("srv", reply(0, "0.0.0.0", 0))
    f.fin()
    write(dst, f.pkts, fix_macs=True)
    return "%s (%s split after byte %d)" % (dst, what, at)


def case_creds(dst, user, pwd, seg=0):
    """Credential fields of arbitrary size / non-ASCII, optionally size-limited segments."""
    f = Flow()
    f.tcp("cli", greeting([0, 2]))
    f.tcp("srv", reply(2))
    m = subneg(user, pwd)
    if seg:
        for o in range(0, len(m), seg):
            f.tcp("cli", m[o:o + seg])
    else:
        f.tcp("cli", m)
    f.tcp("srv", bytes([1, 0]))
    f.tcp("cli", connect(1, "ipv4", "192.0.2.30", 22))
    f.tcp("srv", reply(0, "0.0.0.0", 0))
    f.fin()
    write(dst, f.pkts, fix_macs=True)
    return "%s (user %d B, pass %d B, subneg %d B%s)" % (
        dst, len(user.encode() if isinstance(user, str) else user),
        len(pwd.encode() if isinstance(pwd, str) else pwd), len(m),
        "" if not seg else ", %d B segments" % seg)


def _chunks(b, n):
    return [b[i:i + n] for i in range(0, len(b), n)]


def _ts_handshake_len(s):
    """greeting + one request, in bytes, at the head of a to-server stream."""
    q = 2 + s[1]                       # VER + NMETHODS + methods, then the request
    atyp = s[q + 3]
    # request is VER CMD RSV ATYP ADDR PORT: 4 + len(ADDR) + 2
    return q + {1: 10, 4: 22}.get(atyp, 7 + s[q + 4])


def _tc_handshake_len(s):
    """method selection (+ subneg status) + connect reply, in bytes, at a to-client head."""
    return 2 + (2 if s[1] == 2 else 0) + 10


def coalesce(src, dst, side, extra=200, seg=64):
    """Re-segment `src` so one handshake segment also carries `extra` tunnel bytes.

    Only the segmentation changes: both directions' reassembled streams stay
    byte-identical to the source. side="tc" puts the server's method selection,
    CONNECT reply and the first tunnel bytes in a single to-client segment; side="ts"
    has the client send greeting + CONNECT + tunnel data in one eager to-server
    write, with the server's replies arriving afterwards.
    """
    rows = payload_frames(src)
    cli, cli_port = rows[0][0], rows[0][1]
    srv = next((r[0] for r in rows if r[0] != cli), None)
    srv_port = next((r[1] for r in rows if r[0] != cli), None)
    if srv is None:
        raise SystemExit("only one direction in %s" % src)
    tc = b"".join(d for a, ap, bp, d in rows if a == srv)
    ts = b"".join(d for a, ap, bp, d in rows if a == cli)
    htc, hts = _tc_handshake_len(tc), _ts_handshake_len(ts)
    if htc > len(tc) or hts > len(ts):
        raise SystemExit("%s does not look like a SOCKS handshake" % src)

    f = Flow(cli=cli, srv=srv, cport=cli_port, sport=srv_port)
    if side == "tc":
        merged = tc[:htc + extra]
        f.tcp("cli", ts[:hts])
        f.tcp("srv", merged)
        for c in _chunks(ts[hts:], seg):
            f.tcp("cli", c)
        for c in _chunks(tc[htc + extra:], seg):
            f.tcp("srv", c)
    else:
        merged = ts[:hts + extra]
        f.tcp("cli", merged)
        f.tcp("srv", tc[:htc])
        for c in _chunks(ts[hts + extra:], seg):
            f.tcp("cli", c)
        for c in _chunks(tc[htc:], seg):
            f.tcp("srv", c)
    f.fin("cli")
    f.fin("srv")
    write(dst, f.pkts, fix_macs=True)
    return "%s (%s: %d-byte handshake segment = handshake + %d B of tunnel data, %d data segments, streams byte-identical to source)" % (
        dst, side, len(merged), extra, len(merged) and sum(1 for p in f.pkts if p.haslayer(Raw)))


def churn(src, dst, seg=32, drop=6, move=8, extra=200):
    """Segmentation churn plus a real sequence hole that is filled out of order.

    Payload bytes are Zeek's from `src`; what changes is the segmentation:
      * the greeting is split mid-message into 2 segments,
      * the CONNECT request is split mid-message into 2 segments,
      * the server's selection + grant arrive together with `extra` bytes of
        tunnel data in one to-client segment (the coalesced-handover shape),
      * one to-server tunnel chunk (`drop`) is withheld and delivered `move`
        chunks later, so the stream side sees a gap and then an out-of-order
        fill that has to be joined into the reassembled stream,
      * after the grant, tunnel chunks of <= `seg` bytes alternate client/server.
    """
    rows = payload_frames(src)
    cli, cli_port = rows[0][0], rows[0][1]
    srv = next((r[0] for r in rows if r[0] != cli), None)
    srv_port = next((r[1] for r in rows if r[0] != cli), None)
    if srv is None:
        raise SystemExit("only one direction in %s" % src)
    tc = b"".join(d for a, ap, bp, d in rows if a == srv)
    ts = b"".join(d for a, ap, bp, d in rows if a == cli)
    htc, hts = _tc_handshake_len(tc), _ts_handshake_len(ts)

    greet, conn = ts[:3], ts[3:hts]
    # pieces carry their offset in the reassembled stream, so a chunk that is
    # delivered late keeps its own sequence number and leaves a real hole
    cs = [(hts + i * seg, d) for i, d in enumerate(_chunks(ts[hts:], seg))]
    if drop < len(cs):                       # withhold one chunk, replay it later
        moved = cs[drop]
        rest = cs[:drop] + cs[drop + 1:]
        at = min(drop + move, len(rest))
        cs = rest[:at] + [moved] + rest[at:]
    ss = [(htc + extra + i * seg, d) for i, d in enumerate(_chunks(tc[htc + extra:], seg))]
    plan = [(cli, 0, greet[:1]), (cli, 1, greet[1:]),
            (cli, 3, conn[:6]), (cli, 3 + 6, conn[6:]),
            (srv, 0, tc[:htc + extra])]
    for i in range(max(len(cs), len(ss))):
        if i < len(cs):
            plan.append((cli, cs[i][0], cs[i][1]))
        if i < len(ss):
            plan.append((srv, ss[i][0], ss[i][1]))

    base = {cli: 1002, srv: 5002}            # first data byte, after the SYN
    end = dict(base)                         # highest seq+len seen per direction
    nex = {cli: base[cli], srv: base[srv]}   # next byte in stream order per direction
    out = [pkt(0.0, cli, cli_port, srv, srv_port, "S", 1001, 0),
           pkt(0.0, srv, srv_port, cli, cli_port, "SA", 5001, 1002),
           pkt(0.0, cli, cli_port, srv, srv_port, "A", 1002, 5002)]
    for a, off, data in plan:
        if not data:
            continue
        b, bport = (srv, srv_port) if a == cli else (cli, cli_port)
        ap = cli_port if a == cli else srv_port
        seq = base[a] + off
        if seq + len(data) > nex[a]:
            nex[a] = seq + len(data)
        end[a] = max(end[a], seq + len(data))
        out.append(pkt(0.0, a, ap, b, bport, "PA", seq, end[b], data))
    out.append(pkt(0.0, cli, cli_port, srv, srv_port, "FA", nex[cli], end[srv]))
    out.append(pkt(0.0, srv, srv_port, cli, cli_port, "FA", nex[srv], end[cli]))
    write(dst, out, fix_macs=True)
    late = cs[drop][1] if drop < len(cs) else b""
    return ("%s (%d data segments, <=%d B; greeting and CONNECT each split mid-message; "
            "grant coalesced with %d B of tunnel; one %d-B to-server chunk withheld and sent "
            "%d chunks late -> gap + out-of-order fill; streams otherwise Zeek's bytes)"
            % (dst, len(plan), seg, extra, len(late), move))



def truncated(src, dst, side, extra=1):
    """Handshake plus exactly `extra` tunnel bytes, then close. Nothing else.

    This is the "one byte is all detection ever gets on that side" shape: after
    the grant there is a single tunnel byte and no further payload in either
    direction, so no probing parser can reach its min depth and the flow has to
    end as socks. side "tc": greeting + CONNECT to-server, then one to-client
    segment holding selection + grant + `extra` bytes. side "ts": one eager
    to-server write holding greeting + CONNECT + `extra` bytes, then the server's
    selection + grant. Each direction's stream is a prefix of the source's.
    """
    rows = payload_frames(src)
    cli, cli_port = rows[0][0], rows[0][1]
    srv = next((r[0] for r in rows if r[0] != cli), None)
    srv_port = next((r[1] for r in rows if r[0] != cli), None)
    if srv is None:
        raise SystemExit("only one direction in %s" % src)
    tc = b"".join(d for a, ap, bp, d in rows if a == srv)
    ts = b"".join(d for a, ap, bp, d in rows if a == cli)
    htc, hts = _tc_handshake_len(tc), _ts_handshake_len(ts)

    f = Flow(cli=cli, srv=srv, cport=cli_port, sport=srv_port)
    if side == "tc":
        f.tcp("cli", ts[:hts])
        f.tcp("srv", tc[:htc + extra])
    else:
        f.tcp("cli", ts[:hts + extra])
        f.tcp("srv", tc[:htc])
    f.fin("cli")
    f.fin("srv")
    write(dst, f.pkts, fix_macs=True)
    return ("%s (%s side: handshake + exactly %d tunnel byte%s then close; "
            "no other payload in either direction) -> streams are prefixes of the source"
            % (dst, side, extra, "s" if extra != 1 else ""))


def write(dst, pkts, fix_macs=False):
    if fix_macs:
        table = {}
        for p in pkts:
            if p[IP].src not in table:
                table[p[IP].src] = "02:00:00:00:%02d:01" % (len(table) + 1)
    with PcapWriter(dst, linktype=1, sync=True) as w:
        for p in pkts:
            if fix_macs:
                others = [k for k in table if k != p[IP].src]
                p[Ether].src = table[p[IP].src]
                p[Ether].dst = table[others[0]] if others else table[p[IP].src]
            w.write(p)


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    mode, a = argv[1], argv[2:]
    if mode == "--patch-chosen":
        print(patch_chosen(a[0], a[1], int(a[2], 16)))
    elif mode == "--rechunk":
        print(rechunk(a[0], a[1], int(a[2]), int(a[3]) if len(a) > 3 else 4))
    elif mode == "--embed-tunnel":
        print(embed_tunnel(a[0], a[1], a[2], int(a[3]), int(a[4]),
                           int(a[5]) if len(a) > 5 else 16000))
    elif mode == "--case":
        name, b = a[0], a[1:]
        if name == "udp-associate":
            print(case_udp_associate(b[0], b[1]))
        elif name == "udp-associate-frag":
            print(case_udp_associate(b[0], b[1], frag_test=True))
        elif name == "bind":
            print(case_bind(b[0]))
        elif name == "nomethod":
            print(case_nomethod(b[0]))
        elif name == "auth-fail":
            print(case_auth_fail(b[0]))
        elif name == "auth-retry":
            print(case_auth_fail(b[0], retry=True))
        elif name == "split":
            print(case_split(b[0], b[1], int(b[2])))
        elif name == "creds":
            print(case_creds(b[0], "x" * int(b[1]), "y" * int(b[2])))
        elif name == "creds-seg":
            print(case_creds(b[0], "x" * 200, "y" * 200, seg=int(b[1])))
        elif name == "creds-utf8":
            print(case_creds(b[0], "b\u00f6b", "\u00e4lice-pw"))
        elif name == "onebyte-tc":
            print(truncated(b[1], b[0], "tc", int(b[2]) if len(b) > 2 else 1))
        elif name == "onebyte-ts":
            print(truncated(b[1], b[0], "ts", int(b[2]) if len(b) > 2 else 1))
        elif name == "churn":
            print(churn(b[1], b[0], int(b[2]) if len(b) > 2 else 32,
                        int(b[3]) if len(b) > 3 else 6,
                        int(b[4]) if len(b) > 4 else 8,
                        int(b[5]) if len(b) > 5 else 200))
        elif name == "handover-tc":
            print(coalesce(b[1], b[0], "tc", int(b[2]) if len(b) > 2 else 200,
                           int(b[3]) if len(b) > 3 else 64))
        elif name == "handover-ts":
            print(coalesce(b[1], b[0], "ts", int(b[2]) if len(b) > 2 else 200,
                           int(b[3]) if len(b) > 3 else 64))
        else:
            print("unknown case %s" % name, file=sys.stderr)
            return 2
    else:
        print("unknown mode %s" % mode, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
