#!/usr/bin/env python3
"""Generate a synthetic SMB2 session with mismatched DCERPC BINDACKs.

Three pipes are opened and bound on one connection:

- samr: 2 contexts proposed, 2 results in the BINDACK
- lsarpc: 2 contexts proposed, 1 result in the BINDACK
- srvsvc: 1 context proposed, 2 results in the BINDACK

A call is then made on each proposed context.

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

SAMR = (uuid.UUID("12345778-1234-abcd-ef00-0123456789ac"), 1, 0)
LSARPC = (uuid.UUID("12345778-1234-abcd-ef00-0123456789ab"), 0, 0)
SRVSVC = (uuid.UUID("4b324fc8-1670-01d3-1278-5a47bf6ee188"), 3, 0)
NDR32 = (uuid.UUID("8a885d04-1ceb-11c9-9fe8-08002b104860"), 2)
NDR64 = (uuid.UUID("71710533-beba-4937-8319-b5dbef9ccc36"), 1)
NULL_SYNTAX = (uuid.UUID(int=0), 0)

# BINDACK results: (result, reason, transfer syntax)
ACCEPT_NDR32 = (0, 0, NDR32)
ACCEPT_NDR64 = (0, 0, NDR64)
# provider rejection, proposed transfer syntaxes not supported
REJECT = (2, 2, NULL_SYNTAX)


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


def dcerpc_bind(call_id, iface, transfers):
    """Bind one interface with one context per transfer syntax, the
    context ids starting at 0"""
    body = struct.pack("<HHIB3x", 4280, 4280, 0, len(transfers))
    for ctx_id, transfer in enumerate(transfers):
        body += struct.pack("<HBx", ctx_id, 1)
        body += iface[0].bytes_le + struct.pack("<HH", iface[1], iface[2])
        body += syntax(transfer)
    return dcerpc(DCERPC_BIND, call_id, body)


def dcerpc_bindack(call_id, pipe, results):
    """BINDACK with the given list of (result, reason, transfer syntax)"""
    addr = pipe.encode() + b"\x00"
    body = struct.pack("<HHIH", 4280, 4280, 0x53F0, len(addr)) + addr
    body += bytes(-len(body) % 4)
    body += struct.pack("<B3x", len(results))
    for result, reason, transfer in results:
        body += struct.pack("<HH", result, reason) + syntax(transfer)
    return dcerpc(DCERPC_BINDACK, call_id, body)


def dcerpc_request(call_id, ctx_id, opnum, stub):
    return dcerpc(DCERPC_REQUEST, call_id,
                  struct.pack("<IHH", len(stub), ctx_id, opnum) + stub)


def dcerpc_response(call_id, ctx_id, stub):
    return dcerpc(DCERPC_RESPONSE, call_id,
                  struct.pack("<IHBx", len(stub), ctx_id, 0) + stub)


def main():
    tcp = Session(sys.argv[1])
    smb = Smb2(tcp)

    samr_fid = bytes.fromhex("0100000000000000" "0100000004000000")
    lsarpc_fid = bytes.fromhex("0200000000000000" "0500000004000000")
    srvsvc_fid = bytes.fromhex("0300000000000000" "0900000004000000")
    domain_handle = bytes.fromhex("00000000" "11111111222233334444555555555555")
    alias_handle = bytes.fromhex("00000000" "66666666777788889999aaaaaaaaaaaa")
    policy_handle = bytes.fromhex("00000000" "bbbbbbbbccccddddeeeeffffffffffff")

    tcp.handshake()
    negotiate(smb)
    session_setup(smb, 0x0000040000000001)
    tree_connect(smb, "\\\\192.168.56.20\\IPC$", 1)

    # samr: one result per context, NDR32 is rejected and NDR64 accepted
    create(smb, "samr", samr_fid)
    write(smb, samr_fid, dcerpc_bind(2, SAMR, (NDR32, NDR64)))
    read(smb, samr_fid, dcerpc_bindack(2, "\\PIPE\\samr", (REJECT, ACCEPT_NDR64)))

    # lsarpc: a single result for two contexts, context 1 gets no result
    create(smb, "lsarpc", lsarpc_fid)
    write(smb, lsarpc_fid, dcerpc_bind(2, LSARPC, (NDR32, NDR64)))
    read(smb, lsarpc_fid, dcerpc_bindack(2, "\\PIPE\\lsarpc", (ACCEPT_NDR32,)))

    # srvsvc: two results for a single context
    create(smb, "srvsvc", srvsvc_fid)
    write(smb, srvsvc_fid, dcerpc_bind(2, SRVSVC, (NDR32,)))
    read(smb, srvsvc_fid,
         dcerpc_bindack(2, "\\PIPE\\srvsvc", (ACCEPT_NDR32, ACCEPT_NDR64)))

    # SamrOpenAlias (opnum 27) on samr, on the accepted context: domain
    # handle, access mask, rid
    transceive(smb, samr_fid,
               dcerpc_request(3, 1, 27, domain_handle + struct.pack("<II", 0x0002000C, 544)),
               dcerpc_response(3, 1, alias_handle + struct.pack("<I", 0)))

    # LsarClose (opnum 0) on lsarpc: policy handle. Once on the accepted
    # context and once on the one which got no result.
    for call_id, ctx_id in ((3, 0), (4, 1)):
        transceive(smb, lsarpc_fid,
                   dcerpc_request(call_id, ctx_id, 0, policy_handle),
                   dcerpc_response(call_id, ctx_id, bytes(20) + struct.pack("<I", 0)))

    # NetrRemoteTOD (opnum 28) on srvsvc: null server name. The response
    # has a TIME_OF_DAY_INFO and a status.
    transceive(smb, srvsvc_fid,
               dcerpc_request(3, 0, 28, struct.pack("<I", 0)),
               dcerpc_response(3, 0, struct.pack("<I", 0x00020000) + struct.pack(
                   "<IIIIIIiIIIII", 1704067200, 0, 0, 0, 0, 0, 0, 10000, 1, 1, 2024, 1)
                   + struct.pack("<I", 0)))

    close(smb, samr_fid)
    close(smb, lsarpc_fid)
    close(smb, srvsvc_fid)
    tree_disconnect(smb)
    logoff(smb)
    tcp.close()


if __name__ == "__main__":
    main()
