import struct
from scapy.all import Ether, IP, TCP, Raw, wrpcap

CLIENT, SERVER = "10.0.0.1", "10.0.0.2"
CLIENT_MAC, SERVER_MAC = "02:00:00:00:00:01", "02:00:00:00:00:02"

RST_STREAM = 0x3
CANCEL = 0x8
REFUSED_STREAM = 0x7

def frame(ftype, flags, stream_id, payload):
    return struct.pack(">I", len(payload))[1:] + bytes([ftype, flags]) + \
        struct.pack(">I", stream_id & 0x7FFFFFFF) + payload

def hdr(name, value):
    n, v = name.encode(), value.encode()
    return bytes([0x10, len(n)]) + n + bytes([len(v)]) + v

def request_headers(path):
    return (hdr(":method", "GET") + hdr(":scheme", "http") +
            hdr(":authority", "www.example.com") + hdr(":path", path))

def response_headers():
    return hdr(":status", "200")

def rst(stream_id, code):
    return frame(RST_STREAM, 0, stream_id, struct.pack(">I", code))

MAGIC = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

# (direction, payload), sent in this order
segments = [
    ("c", MAGIC + frame(0x4, 0, 0, b"")),
    ("s", frame(0x4, 0, 0, b"") + frame(0x4, 0x1, 0, b"")),
    ("c", frame(0x4, 0x1, 0, b"")),
    # stream 1: request with END_STREAM, then the client cancels it
    ("c", frame(0x1, 0x5, 1, request_headers("/cancel"))),
    ("c", rst(1, CANCEL)),
    # stream 3: complete request and response (control)
    ("c", frame(0x1, 0x5, 3, request_headers("/complete"))),
    ("s", frame(0x1, 0x5, 3, response_headers())),
    # stream 5: request with END_STREAM, the server refuses it
    ("c", frame(0x1, 0x5, 5, request_headers("/refused"))),
    ("s", rst(5, REFUSED_STREAM)),
]

def client(**kw):
    return Ether(src=CLIENT_MAC, dst=SERVER_MAC) / IP(src=CLIENT, dst=SERVER) / \
        TCP(sport=40000, dport=80, **kw)

def server(**kw):
    return Ether(src=SERVER_MAC, dst=CLIENT_MAC) / IP(src=SERVER, dst=CLIENT) / \
        TCP(sport=80, dport=40000, **kw)

cseq, sseq = 1000, 2000
pkts = [client(flags="S", seq=cseq, ack=0)]
cseq += 1
pkts.append(server(flags="SA", seq=sseq, ack=cseq))
sseq += 1
pkts.append(client(flags="A", seq=cseq, ack=sseq))
# per-segment ACKs so that every frame gets its own detection pass
for d, pl in segments:
    if d == "c":
        pkts.append(client(flags="PA", seq=cseq, ack=sseq) / Raw(pl))
        cseq += len(pl)
        pkts.append(server(flags="A", seq=sseq, ack=cseq))
    else:
        pkts.append(server(flags="PA", seq=sseq, ack=cseq) / Raw(pl))
        sseq += len(pl)
        pkts.append(client(flags="A", seq=cseq, ack=sseq))
pkts.append(server(flags="FA", seq=sseq, ack=cseq))
sseq += 1
pkts.append(client(flags="FA", seq=cseq, ack=sseq))
cseq += 1
pkts.append(server(flags="A", seq=sseq, ack=cseq))
wrpcap("input.pcap", pkts)
