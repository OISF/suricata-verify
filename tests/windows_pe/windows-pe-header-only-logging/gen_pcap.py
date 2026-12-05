#!/usr/bin/env python3
"""Build input.pcap for windows-pe-header-only-logging.

Three HTTP downloads of PE32 files built by the generators in
../windows-pe-import and ../windows-pe-num-exports: small.exe imports
KERNEL32.dll and USER32.dll; big.exe imports four DLLs and is padded with
zeros to 50000 bytes so its file buffer no longer starts at offset 0 when
the fileinfo event is logged; exports.dll exports five functions.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'windows-pe-import'))
import gen_pcap as g  # noqa: E402
sys.path[0] = os.path.join(HERE, '..', 'windows-pe-num-exports')
del sys.modules['gen_pcap']
import gen_pcap as gx  # noqa: E402
from scapy.all import wrpcap  # noqa: E402

BIG_SIZE = 50000


def main():
    server = '192.168.1.100'
    client = '192.168.1.50'
    small = g.build_pe_with_imports(['KERNEL32.dll', 'USER32.dll'])
    big = g.build_pe_with_imports(['KERNEL32.dll', 'WS2_32.dll',
                                   'WININET.dll', 'ADVAPI32.dll'])
    big += b'\0' * (BIG_SIZE - len(big))
    dll = gx.build_pe_with_exports('mylib.dll',
                                   ['f1', 'f2', 'f3', 'f4', 'f5'])

    pkts = []
    pkts += g.build_http_stream(client, server, 50001, 80,
                                g.http_request(server, '/small.exe'),
                                g.http_response(small, 'small.exe'))
    pkts += g.build_http_stream(client, server, 50002, 80,
                                g.http_request(server, '/big.exe'),
                                g.http_response(big, 'big.exe'))
    pkts += g.build_http_stream(client, server, 50003, 80,
                                g.http_request(server, '/exports.dll'),
                                g.http_response(dll, 'exports.dll'))
    wrpcap('input.pcap', pkts)
    print(f'Wrote input.pcap ({len(pkts)} packets, '
          f'small={len(small)}B big={len(big)}B dll={len(dll)}B)')


if __name__ == '__main__':
    main()
