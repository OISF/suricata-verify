#!/usr/bin/env python3
"""Generate a pcap testing HPACK evasion across ALL per-name keywords.

For each keyword, sends two headers with the same name:
  1. Benign value via literal-with-incremental-indexing (new name) → Rc::new
  2. Malicious value via literal-without-indexing (indexed name from dyn table) → Rc::clone

Each header pair goes in its own HTTP/2 stream so they don't interfere.
"""

import struct

# ── pcap helpers ──────────────────────────────────────────────────────
PCAP_MAGIC = 0xa1b2c3d4

def pcap_header():
    return struct.pack('<IHHiIII', PCAP_MAGIC, 2, 4, 0, 0, 65535, 1)

def pcap_packet(ts_sec, ts_usec, data):
    return struct.pack('<IIII', ts_sec, ts_usec, len(data), len(data)) + data

# ── network helpers ───────────────────────────────────────────────────
def checksum(data):
    if len(data) % 2:
        data += b'\x00'
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF

def ip_bytes(s):
    return bytes(int(x) for x in s.split('.'))

def eth_ip_tcp(src_mac, dst_mac, src_ip, dst_ip,
               sport, dport, seq, ack, flags, payload, window=65535):
    tcp = struct.pack('!HHIIBBHHH',
        sport, dport, seq, ack, 5 << 4, flags, window, 0, 0) + payload
    pseudo = struct.pack('!4s4sBBH', src_ip, dst_ip, 0, 6, len(tcp))
    tcp_ck = checksum(pseudo + tcp)
    tcp = tcp[:16] + struct.pack('!H', tcp_ck) + tcp[18:]
    ip_len = 20 + len(tcp)
    ip = struct.pack('!BBHHHBBH4s4s',
        0x45, 0, ip_len, 1, 0x4000, 64, 6, 0, src_ip, dst_ip)
    ip_ck = checksum(ip)
    ip = ip[:10] + struct.pack('!H', ip_ck) + ip[12:]
    eth = dst_mac + src_mac + struct.pack('!H', 0x0800)
    return eth + ip + tcp

# ── HPACK encoding ───────────────────────────────────────────────────
def hpack_int(value, prefix_bits, first_byte_mask):
    max_prefix = (1 << prefix_bits) - 1
    if value < max_prefix:
        return bytes([first_byte_mask | value])
    out = bytes([first_byte_mask | max_prefix])
    value -= max_prefix
    while value >= 128:
        out += bytes([(value & 0x7F) | 0x80])
        value >>= 7
    out += bytes([value])
    return out

def hpack_string(s):
    if isinstance(s, str):
        s = s.encode()
    return hpack_int(len(s), 7, 0x00) + s

def hpack_indexed(index):
    return hpack_int(index, 7, 0x80)

def hpack_literal_incindex_newname(name, value):
    return b'\x40' + hpack_string(name) + hpack_string(value)

def hpack_literal_incindex_indexed_name(name_index, value):
    return hpack_int(name_index, 6, 0x40) + hpack_string(value)

def hpack_literal_noindex_indexed_name(name_index, value):
    return hpack_int(name_index, 4, 0x00) + hpack_string(value)

# ── HTTP/2 framing ───────────────────────────────────────────────────
def h2_frame(ftype, flags, stream_id, payload):
    header = struct.pack('!I', len(payload))[1:]
    header += struct.pack('!BBI', ftype, flags, stream_id & 0x7FFFFFFF)
    return header + payload

H2_PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'

# ── Test cases ───────────────────────────────────────────────────────
# Each: (header_name, benign_value, malicious_value, keyword)
# We test each in its own stream with a fresh HPACK dynamic table state
# tracked manually.
TESTS = [
    ("cookie",          "session=legit",  "admin=true",       "http.cookie"),
    ("user-agent",      "Mozilla/5.0",    "EvilBot/1.0",      "http.user_agent"),
    ("content-type",    "text/html",      "evil/payload",     "http.content_type"),
    ("accept",          "text/html",      "evil/accept",      "http.accept"),
    ("accept-language", "en-US",          "evil-lang",        "http.accept_lang"),
    ("accept-encoding", "gzip",           "evil-enc",         "http.accept_enc"),
    ("referer",         "http://good.com","http://evil.com",  "http.referer"),
    ("content-length",  "100",            "99999",            "http.content_len"),
]

# http.host is special — uses :authority first, then host
# We test both
HOST_TESTS = [
    ("host",       "good.example.com", "evil.example.com", "http.host"),
]

def main():
    src_mac = b'\xaa\xbb\xcc\xdd\xee\x01'
    dst_mac = b'\xaa\xbb\xcc\xdd\xee\x02'
    client_ip = ip_bytes('10.0.0.1')
    server_ip = ip_bytes('10.0.0.2')
    sport, dport = 12345, 80
    SYN, SYNACK, ACK, PSH_ACK = 0x02, 0x12, 0x10, 0x18

    packets = []
    ts = 1
    client_seq = 1000
    server_seq = 2000

    def pkt(src_is_client, flags, payload=b''):
        nonlocal client_seq, server_seq, ts
        if src_is_client:
            p = eth_ip_tcp(src_mac, dst_mac, client_ip, server_ip,
                           sport, dport, client_seq, server_seq, flags, payload)
            client_seq += len(payload) + (1 if flags & 0x02 else 0)
        else:
            p = eth_ip_tcp(dst_mac, src_mac, server_ip, client_ip,
                           dport, sport, server_seq, client_seq, flags, payload)
            server_seq += len(payload) + (1 if flags & 0x02 else 0)
        packets.append(pcap_packet(ts, 0, p))
        ts += 1

    # TCP handshake
    pkt(True, SYN)
    pkt(False, SYNACK)
    pkt(True, ACK)

    # HTTP/2 preface + SETTINGS
    pkt(True, PSH_ACK, H2_PREFACE + h2_frame(0x04, 0, 0, b''))
    pkt(False, PSH_ACK, h2_frame(0x04, 0, 0, b'') + h2_frame(0x04, 0x01, 0, b''))
    pkt(True, PSH_ACK, h2_frame(0x04, 0x01, 0, b''))

    # Track dynamic table index (LIFO — newest = 62)
    # Each inc-index insertion shifts all existing entries up by 1
    dyn_next = 62  # next entry will be at this index
    dyn_entries = []  # list of (name, value) in insertion order (newest first after reversal)

    stream_id = 1

    all_tests = TESTS + HOST_TESTS

    for header_name, benign_val, malicious_val, keyword in all_tests:
        # Each stream gets its own HEADERS frame
        # The dyn table is cumulative across the connection

        hpack = b''
        hpack += hpack_indexed(2)   # :method GET
        hpack += hpack_indexed(4)   # :path /
        hpack += hpack_indexed(6)   # :scheme http

        # :authority — use literal inc-index with indexed static name 1
        hpack += hpack_literal_incindex_indexed_name(1, "localhost")
        dyn_entries.insert(0, (":authority", "localhost"))

        # Benign header — literal inc-index with NEW name
        hpack += hpack_literal_incindex_newname(header_name, benign_val)
        dyn_entries.insert(0, (header_name, benign_val))

        # The header we just inserted is at index 62 (most recent)
        # :authority we inserted just before is now at 63
        # Find the index of the header_name we just inserted
        target_idx = 62  # always 62 — it's the most recent insertion

        # Malicious header — literal no-index with INDEXED name from dyn table
        hpack += hpack_literal_noindex_indexed_name(target_idx, malicious_val)

        headers_frame = h2_frame(0x01, 0x05, stream_id, hpack)  # END_STREAM | END_HEADERS
        pkt(True, PSH_ACK, headers_frame)

        # Server response
        resp_hpack = hpack_indexed(8)  # :status 200
        resp_frame = h2_frame(0x01, 0x05, stream_id, resp_hpack)
        pkt(False, PSH_ACK, resp_frame)
        pkt(True, ACK)

        stream_id += 2  # next odd stream

    # Write pcap
    outpath = 'all_keywords_evasion.pcap'
    with open(outpath, 'wb') as f:
        f.write(pcap_header())
        for p in packets:
            f.write(p)

    print(f"Generated {outpath} ({len(packets)} packets, {len(all_tests)} streams)")
    print()
    for i, (name, benign, malicious, kw) in enumerate(all_tests):
        sid_evasion = (i + 1) * 10
        sid_raw = sid_evasion + 1
        sid_control = sid_evasion + 2
        print(f"  Stream {i*2+1}: {kw} ({name})")
        print(f"    SID {sid_evasion}: {kw} content:\"{malicious}\" — should NOT fire (evasion)")
        print(f"    SID {sid_raw}: http.header.raw content:\"{malicious}\" — should fire (control)")
        print(f"    SID {sid_control}: {kw} content:\"{benign}\" — should fire (control)")

if __name__ == '__main__':
    main()
