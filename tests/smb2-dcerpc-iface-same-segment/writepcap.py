#!/usr/bin/env python3
"""Generate a synthetic SMB2 session where a DCERPC call and a command
changing its pipe are sent in the same TCP segment, so they are parsed
before detection runs on the call.

- the samr pipe is bound to SAMR on context 0. A call on context 0
  (opnum 1) and the CLOSE of the pipe are sent in one segment.
- the lsarpc pipe is bound to LSARPC on context 0. A call on context 0
  (opnum 2) and a new BIND of DRSUAPI on context 0 are sent in one
  segment. The new BIND is accepted, and a call is then made on DRSUAPI
  (opnum 105).

No dependency apart from the python standard library. Usage:

    ./writepcap.py input.pcap
"""

import struct
import sys
import uuid

CLIENT = ("192.168.56.10", 49752, bytes.fromhex("00005e005310"))
SERVER = ("192.168.56.20", 445, bytes.fromhex("00005e005320"))

STATUS_SUCCESS = 0
STATUS_MORE_PROCESSING_REQUIRED = 0xC0000016

SMB2_NEGOTIATE = 0
SMB2_SESSION_SETUP = 1
SMB2_LOGOFF = 2
SMB2_TREE_CONNECT = 3
SMB2_TREE_DISCONNECT = 4
SMB2_CREATE = 5
SMB2_CLOSE = 6
SMB2_READ = 8
SMB2_WRITE = 9
SMB2_IOCTL = 11

FSCTL_PIPE_TRANSCEIVE = 0x0011C017

DCERPC_REQUEST = 0
DCERPC_RESPONSE = 2
DCERPC_BIND = 11
DCERPC_BINDACK = 12
DCERPC_ALTER_CONTEXT = 14
DCERPC_ALTER_CONTEXT_RESP = 15

# presentation context results
ACCEPTANCE = 0
PROVIDER_REJECTION = 2

SAMR = (uuid.UUID("12345778-1234-abcd-ef00-0123456789ac"), 1, 0)
LSARPC = (uuid.UUID("12345778-1234-abcd-ef00-0123456789ab"), 0, 0)
DRSUAPI = (uuid.UUID("e3514235-4b06-11d1-ab04-00c04fc2dcd2"), 4, 0)
NETLOGON = (uuid.UUID("12345678-1234-abcd-ef00-01234567cffb"), 1, 0)
SRVSVC = (uuid.UUID("4b324fc8-1670-01d3-1278-5a47bf6ee188"), 3, 0)
NDR32 = (uuid.UUID("8a885d04-1ceb-11c9-9fe8-08002b104860"), 2)
NULL_SYNTAX = (uuid.UUID(int=0), 0)


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ip_bytes(addr):
    return bytes(int(x) for x in addr.split("."))


class Session:
    """Minimal TCP session writer, without loss or reordering."""

    def __init__(self, filename):
        self.out = open(filename, "wb")
        # pcap global header, ethernet link type
        self.out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        self.usec = 0
        self.ip_id = {CLIENT: 1, SERVER: 1}
        self.seq = {CLIENT: 1000, SERVER: 5000}

    def packet(self, src, dst, flags, payload=b""):
        tcp = struct.pack("!HHIIBBHHH", src[1], dst[1], self.seq[src],
                          self.seq[dst] if flags & 0x10 else 0,
                          5 << 4, flags, 65535, 0, 0)
        pseudo = ip_bytes(src[0]) + ip_bytes(dst[0]) + struct.pack(
            "!BBH", 0, 6, len(tcp) + len(payload))
        tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp + payload)) + tcp[18:]
        ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp) + len(payload),
                         self.ip_id[src], 0x4000, 64, 6, 0)
        ip += ip_bytes(src[0]) + ip_bytes(dst[0])
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        frame = dst[2] + src[2] + b"\x08\x00" + ip + tcp + payload

        sec, usec = divmod(self.usec, 1000000)
        # 2024-01-01 00:00:00 UTC
        self.out.write(struct.pack("<IIII", 1704067200 + sec, usec, len(frame), len(frame)))
        self.out.write(frame)

        self.usec += 1000
        self.ip_id[src] += 1
        self.seq[src] += len(payload)
        if flags & 0x03:
            self.seq[src] += 1

    def handshake(self):
        self.packet(CLIENT, SERVER, 0x02)
        self.packet(SERVER, CLIENT, 0x12)
        self.packet(CLIENT, SERVER, 0x10)

    def send(self, src, dst, payload):
        self.packet(src, dst, 0x18, payload)

    def close(self):
        self.packet(CLIENT, SERVER, 0x11)
        self.packet(SERVER, CLIENT, 0x11)
        self.packet(CLIENT, SERVER, 0x10)
        self.out.close()


class Smb2:
    """Send SMB2 request/response pairs over a Session."""

    def __init__(self, tcp):
        self.tcp = tcp
        self.message_id = 0
        self.session_id = 0
        self.tree_id = 0

    def header(self, command, status, response):
        return struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 1, status, command,
                           1, 1 if response else 0, 0, self.message_id, 0xFEFF,
                           self.tree_id, self.session_id, bytes(16))

    def exchange(self, command, request, response, status=STATUS_SUCCESS,
                 session_id=None, tree_id=None):
        for src, dst, body, is_response in ((CLIENT, SERVER, request, False),
                                            (SERVER, CLIENT, response, True)):
            if is_response:
                # ids given by the server are valid from its response on
                if session_id is not None:
                    self.session_id = session_id
                if tree_id is not None:
                    self.tree_id = tree_id
            msg = self.header(command, status if is_response else 0, is_response) + body
            self.tcp.send(src, dst, struct.pack("!I", len(msg)) + msg)
        self.message_id += 1

    def batch(self, exchanges):
        """Send the requests of several (command, request, response) in
        one segment, then their responses in one segment."""
        segments = {False: b"", True: b""}
        for command, request, response in exchanges:
            for body, is_response in ((request, False), (response, True)):
                msg = self.header(command, 0, is_response) + body
                segments[is_response] += struct.pack("!I", len(msg)) + msg
            self.message_id += 1
        self.tcp.send(CLIENT, SERVER, segments[False])
        self.tcp.send(SERVER, CLIENT, segments[True])


def utf16(s):
    return s.encode("utf-16-le")


def ntlmssp_negotiate():
    return struct.pack("<8sII8s8s", b"NTLMSSP\x00", 1, 0xA2088207, bytes(8), bytes(8))


def ntlmssp_challenge():
    return struct.pack("<8sIHHII8s8sHHI", b"NTLMSSP\x00", 2, 0, 0, 48, 0xA2898205,
                       bytes.fromhex("0123456789abcdef"), bytes(8), 0, 0, 48)


def ntlmssp_authenticate(domain, user, host):
    fields = [bytes(24), bytes(24), utf16(domain), utf16(user), utf16(host), b""]
    hdr = b""
    payload = b""
    for field in fields:
        hdr += struct.pack("<HHI", len(field), len(field), 64 + len(payload))
        payload += field
    return struct.pack("<8sI", b"NTLMSSP\x00", 3) + hdr + struct.pack("<I", 0xA2888205) + payload


def negotiate(smb):
    request = struct.pack("<HHHHI16sQ2H", 36, 2, 1, 0, 0,
                          uuid.UUID(int=0x10).bytes_le, 0, 0x0202, 0x0210)
    response = struct.pack("<HHHH16sIIIIQQHHI", 65, 1, 0x0210, 0,
                           uuid.UUID(int=0x20).bytes_le, 0, 65536, 65536, 65536,
                           0x01DA3C4AA2000000, 0x01DA3C00A2000000, 128, 0, 0)
    smb.exchange(SMB2_NEGOTIATE, request, response)


def session_setup(smb, session_id):
    def request(blob):
        return struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(blob), 0) + blob

    def response(blob):
        return struct.pack("<HHHH", 9, 0, 72, len(blob)) + blob

    smb.exchange(SMB2_SESSION_SETUP, request(ntlmssp_negotiate()),
                 response(ntlmssp_challenge()),
                 status=STATUS_MORE_PROCESSING_REQUIRED, session_id=session_id)
    smb.exchange(SMB2_SESSION_SETUP,
                 request(ntlmssp_authenticate("EXAMPLE", "user", "CLIENT")),
                 response(b""))


def tree_connect(smb, path, tree_id):
    name = utf16(path)
    request = struct.pack("<HHHH", 9, 0, 72, len(name)) + name
    # share type pipe
    response = struct.pack("<HBBIII", 16, 2, 0, 0x30, 0, 0x001F01FF)
    smb.exchange(SMB2_TREE_CONNECT, request, response, tree_id=tree_id)


def create(smb, name, file_id):
    name = utf16(name)
    request = struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, 0x0012019F, 0, 3, 1,
                          0, 120, len(name), 0, 0) + name
    response = struct.pack("<HBBIQQQQQQII16sII", 89, 0, 0, 1, 0, 0, 0, 0, 4096, 0,
                           0x80, 0, file_id, 0, 0)
    smb.exchange(SMB2_CREATE, request, response)


def write(smb, file_id, data):
    request = struct.pack("<HHIQ16sIIHHI", 49, 112, len(data), 0, file_id, 0, 0, 0, 0,
                          0) + data
    response = struct.pack("<HHIIHH", 17, 0, len(data), 0, 0, 0)
    smb.exchange(SMB2_WRITE, request, response)


def read(smb, file_id, data):
    request = struct.pack("<HBBIQ16sIIIHHB", 49, 0, 0, 1024, 0, file_id, 0, 0, 0, 0,
                          0, 0)
    response = struct.pack("<HBBIII", 17, 80, 0, len(data), 0, 0) + data
    smb.exchange(SMB2_READ, request, response)


def transceive(smb, file_id, indata, outdata):
    request = struct.pack("<HHI16sIIIIIIII", 57, 0, FSCTL_PIPE_TRANSCEIVE, file_id,
                          120, len(indata), 0, 0, 0, 1024, 1, 0) + indata
    response = struct.pack("<HHI16sIIIIII", 49, 0, FSCTL_PIPE_TRANSCEIVE, file_id,
                           112, 0, 112, len(outdata), 0, 0) + outdata
    smb.exchange(SMB2_IOCTL, request, response)


def close(smb, file_id):
    request = struct.pack("<HHI16s", 24, 0, 0, file_id)
    response = struct.pack("<HHIQQQQQQI", 60, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    smb.exchange(SMB2_CLOSE, request, response)


def tree_disconnect(smb):
    smb.exchange(SMB2_TREE_DISCONNECT, struct.pack("<HH", 4, 0), struct.pack("<HH", 4, 0))


def logoff(smb):
    smb.exchange(SMB2_LOGOFF, struct.pack("<HH", 4, 0), struct.pack("<HH", 4, 0))


def dcerpc(packet_type, call_id, body):
    return struct.pack("<BBBB4sHHI", 5, 0, packet_type, 0x03, b"\x10\x00\x00\x00",
                       16 + len(body), 0, call_id) + body


def syntax(uuid_version):
    return uuid_version[0].bytes_le + struct.pack("<I", uuid_version[1])


def dcerpc_bind(packet_type, call_id, contexts):
    """BIND or ALTER_CONTEXT proposing a list of (context id, interface)"""
    body = struct.pack("<HHIB3x", 4280, 4280, 0, len(contexts))
    for ctx_id, iface in contexts:
        body += struct.pack("<HBx", ctx_id, 1)
        body += iface[0].bytes_le + struct.pack("<HH", iface[1], iface[2])
        body += syntax(NDR32)
    return dcerpc(packet_type, call_id, body)


def dcerpc_bindack(packet_type, call_id, results, pipe=None):
    """BINDACK or ALTER_CONTEXT_RESP with one result per proposed context.

    The secondary address is only set in a BINDACK.
    """
    addr = pipe.encode() + b"\x00" if pipe else b""
    body = struct.pack("<HHIH", 4280, 4280, 0x53F0, len(addr)) + addr
    body += bytes(-len(body) % 4)
    body += struct.pack("<B3x", len(results))
    for result in results:
        if result == ACCEPTANCE:
            body += struct.pack("<HH", result, 0) + syntax(NDR32)
        else:
            # reason: abstract syntax not supported
            body += struct.pack("<HH", result, 1) + syntax(NULL_SYNTAX)
    return dcerpc(packet_type, call_id, body)


def dcerpc_request(call_id, ctx_id, opnum, stub):
    return dcerpc(DCERPC_REQUEST, call_id,
                  struct.pack("<IHH", len(stub), ctx_id, opnum) + stub)


def dcerpc_response(call_id, ctx_id, stub):
    return dcerpc(DCERPC_RESPONSE, call_id,
                  struct.pack("<IHBx", len(stub), ctx_id, 0) + stub)


def write_body(file_id, data):
    request = struct.pack("<HHIQ16sIIHHI", 49, 112, len(data), 0, file_id, 0, 0, 0, 0,
                          0) + data
    response = struct.pack("<HHIIHH", 17, 0, len(data), 0, 0, 0)
    return (SMB2_WRITE, request, response)


def close_body(file_id):
    request = struct.pack("<HHI16s", 24, 0, 0, file_id)
    response = struct.pack("<HHIQQQQQQI", 60, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    return (SMB2_CLOSE, request, response)


def main():
    tcp = Session(sys.argv[1])
    smb = Smb2(tcp)

    fid1 = bytes.fromhex("0100000000000000" "0100000004000000")
    fid2 = bytes.fromhex("0200000000000000" "0200000004000000")
    handle = bytes.fromhex("00000000" "11111111222233334444555555555555")
    status = struct.pack("<I", 0)

    tcp.handshake()
    negotiate(smb)
    session_setup(smb, 0x0000040000000001)
    tree_connect(smb, "\\\\192.168.56.20\\IPC$", 1)

    # samr is an alias of the lsass pipe, which serves several interfaces
    create(smb, "samr", fid1)
    write(smb, fid1, dcerpc_bind(DCERPC_BIND, 1, [(0, SAMR)]))
    read(smb, fid1, dcerpc_bindack(DCERPC_BINDACK, 1, [ACCEPTANCE], "\\PIPE\\lsass"))
    # a call on SAMR and the CLOSE of the pipe in one segment
    smb.batch([write_body(fid1, dcerpc_request(2, 0, 1, handle)), close_body(fid1)])

    create(smb, "lsarpc", fid2)
    write(smb, fid2, dcerpc_bind(DCERPC_BIND, 1, [(0, LSARPC)]))
    read(smb, fid2, dcerpc_bindack(DCERPC_BINDACK, 1, [ACCEPTANCE], "\\PIPE\\lsass"))
    # a call on LSARPC and a new BIND of DRSUAPI in one segment
    smb.batch([write_body(fid2, dcerpc_request(2, 0, 2, handle)),
               write_body(fid2, dcerpc_bind(DCERPC_BIND, 3, [(0, DRSUAPI)]))])
    read(smb, fid2, dcerpc_bindack(DCERPC_BINDACK, 3, [ACCEPTANCE], "\\PIPE\\lsass"))
    transceive(smb, fid2, dcerpc_request(4, 0, 105, handle), dcerpc_response(4, 0, status))

    close(smb, fid2)
    tree_disconnect(smb)
    logoff(smb)
    tcp.close()


if __name__ == "__main__":
    main()
