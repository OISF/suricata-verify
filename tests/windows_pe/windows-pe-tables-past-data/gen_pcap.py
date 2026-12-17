#!/usr/bin/env python3
"""Build input.pcap for windows-pe-tables-past-data.

Two HTTP downloads of 200000-byte PE32 files built by the generators in
../windows-pe-import and ../windows-pe-num-exports. In each file the raw data
of the section that holds the import table (imports.exe) or the export
directory (exports.dll) is moved to file offset 150000. With the
default response-body-limit of 100 KiB, Suricata never sees that table.
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'windows-pe-import'))
import gen_pcap as g  # noqa: E402
sys.path[0] = os.path.join(HERE, '..', 'windows-pe-num-exports')
del sys.modules['gen_pcap']
import gen_pcap as gx  # noqa: E402
from scapy.all import wrpcap  # noqa: E402

FILE_SIZE = 200000
NEW_RAW_OFFSET = 150000


def move_section_data(pe: bytes, dd_index: int) -> bytes:
    """Move the raw data of the section holding data directory *dd_index*
    (0 = export directory, 1 = import table) to NEW_RAW_OFFSET."""
    buf = bytearray(pe)
    pe_off = struct.unpack_from('<I', buf, 0x3C)[0]
    num_sections = struct.unpack_from('<H', buf, pe_off + 6)[0]
    opt_size = struct.unpack_from('<H', buf, pe_off + 20)[0]
    opt = pe_off + 24
    assert struct.unpack_from('<H', buf, opt)[0] == 0x10b  # PE32
    rva = struct.unpack_from('<I', buf, opt + 0x60 + dd_index * 8)[0]
    for i in range(num_sections):
        sh = opt + opt_size + i * 40
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from('<IIII', buf, sh + 8)
        if vaddr <= rva < vaddr + max(vsize, raw_size):
            break
    else:
        raise ValueError('no section holds the data directory')
    data = bytes(buf[raw_ptr:raw_ptr + raw_size])
    buf[raw_ptr:raw_ptr + raw_size] = b'\0' * len(data)
    buf += b'\0' * (FILE_SIZE - len(buf))
    buf[NEW_RAW_OFFSET:NEW_RAW_OFFSET + len(data)] = data
    struct.pack_into('<I', buf, sh + 20, NEW_RAW_OFFSET)
    return bytes(buf[:FILE_SIZE])


def main():
    server = '192.168.1.100'
    client = '192.168.1.50'
    imports = move_section_data(g.build_pe_with_imports(
        ['KERNEL32.dll', 'WS2_32.dll', 'WININET.dll', 'ADVAPI32.dll']), 1)
    exports = move_section_data(gx.build_pe_with_exports(
        'mylib.dll', ['f1', 'f2', 'f3', 'f4', 'f5']), 0)

    pkts = []
    pkts += g.build_http_stream(client, server, 50001, 80,
                                g.http_request(server, '/imports.exe'),
                                g.http_response(imports, 'imports.exe'))
    pkts += g.build_http_stream(client, server, 50002, 80,
                                g.http_request(server, '/exports.dll'),
                                g.http_response(exports, 'exports.dll'))
    wrpcap('input.pcap', pkts)
    print(f'Wrote input.pcap ({len(pkts)} packets, '
          f'imports={len(imports)}B exports={len(exports)}B)')


if __name__ == '__main__':
    main()
