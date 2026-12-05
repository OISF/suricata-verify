#!/usr/bin/env python3
"""Build input.pcap for windows-pe-large-pe-offset.

One HTTP download of the PE from ../windows-pe-import (malware_imports.exe)
with its PE header moved to file offset 0x11000 (69632), past a padded DOS
stub. Section raw data offsets and SizeOfHeaders move by the same amount, so
the PE stays valid.
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'windows-pe-import'))
import gen_pcap as g  # noqa: E402
from scapy.all import wrpcap  # noqa: E402

NEW_PE_OFFSET = 0x11000


def move_pe_header(pe: bytes, new_off: int) -> bytes:
    old_off = struct.unpack_from('<I', pe, 0x3C)[0]
    delta = new_off - old_off
    out = bytearray(pe[:old_off]) + bytearray(delta) + bytearray(pe[old_off:])
    struct.pack_into('<I', out, 0x3C, new_off)
    num_sections = struct.unpack_from('<H', out, new_off + 6)[0]
    opt_size = struct.unpack_from('<H', out, new_off + 20)[0]
    opt = new_off + 24
    size_of_headers = struct.unpack_from('<I', out, opt + 0x3C)[0]
    struct.pack_into('<I', out, opt + 0x3C, size_of_headers + delta)
    for i in range(num_sections):
        sh = opt + opt_size + i * 40
        raw_ptr = struct.unpack_from('<I', out, sh + 20)[0]
        if raw_ptr:
            struct.pack_into('<I', out, sh + 20, raw_ptr + delta)
    return bytes(out)


def main():
    server = '192.168.1.100'
    client = '192.168.1.50'
    pe = move_pe_header(g.build_pe_with_imports(
        ['KERNEL32.dll', 'WS2_32.dll', 'WININET.dll', 'ADVAPI32.dll']), NEW_PE_OFFSET)
    pkts = g.build_http_stream(client, server, 50001, 80,
                               g.http_request(server, '/far.exe'),
                               g.http_response(pe, 'far.exe'))
    wrpcap('input.pcap', pkts)
    print(f'Wrote input.pcap ({len(pkts)} packets, far.exe={len(pe)}B)')


if __name__ == '__main__':
    main()
