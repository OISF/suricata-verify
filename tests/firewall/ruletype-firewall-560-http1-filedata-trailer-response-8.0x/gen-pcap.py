#!/usr/bin/env python3
"""HTTP1 multipart upload with a chunked body, for the TRAILER window tests.

usage: gen-pcap.py <case> <dir> <out.pcap>
  dir: request (client uploads the file) | response (server sends the file)
  case:
    whole  - "0\r\n\r\n" in the same segment as the last data chunk (control)
    split  - last data chunk + "0\r\n" in one segment, the final "\r\n" in the next
    held   - last data chunk + "0\r\n", then two trailer lines, never terminated

Layout for dir=request (pcap_cnt):
  1-3  handshake
  4    POST headers (Transfer-Encoding: chunked)
  5    chunk with the multipart body + "0\r\n" (+ "\r\n" for whole)
  6    split: "\r\n" / held: "X-A: 1\r\n"
  7    held: "X-B: 2\r\n"
  then server ACK, client FIN, server FIN/ACK, client ACK
"""
import sys
from scapy.all import Ether, IP, TCP, Raw, wrpcap

E = dict(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
C, SV, CP, SP = "192.168.0.1", "192.168.0.2", 44444, 80
B = "AaB03x"
FILE = b"hello world, this is a plain text file\n"
MP = (f"--{B}\r\nContent-Type: text/plain\r\n"
      'Content-Disposition: form-data; name="file"; filename="notes.txt"\r\n\r\n').encode() \
    + FILE + f"\r\n--{B}--\r\n".encode()
CHUNK = b"%x\r\n" % len(MP) + MP + b"\r\n"


def main():
    case, d, out = sys.argv[1], sys.argv[2], sys.argv[3]
    tail = {"whole": [b"0\r\n\r\n"], "split": [b"0\r\n", b"\r\n"],
            "held": [b"0\r\n", b"X-A: 1\r\n", b"X-B: 2\r\n"]}[case]
    first = CHUNK + tail[0]
    rest = tail[1:]
    if d == "request":
        head = (f"POST /upload HTTP/1.1\r\nHost: upload.example.com\r\n"
                f"Content-Type: multipart/form-data; boundary={B}\r\n"
                "Transfer-Encoding: chunked\r\n\r\n").encode()
        c_data = [head, first] + rest
        s_data = [b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"] if case != "held" else []
    else:
        c_data = [b"GET /notes HTTP/1.1\r\nHost: upload.example.com\r\n\r\n"]
        head = (f"HTTP/1.1 200 OK\r\nContent-Type: multipart/form-data; boundary={B}\r\n"
                "Transfer-Encoding: chunked\r\n\r\n").encode()
        s_data = [head, first] + rest
    pk, t = [], [0.0]
    cseq, sseq = 1, 1

    def add(p):
        f = Ether(**E) / p
        f.time = 1700000000 + t[0]  # fixed time: the output is reproducible
        t[0] += 0.01
        pk.append(f)

    add(IP(src=C, dst=SV) / TCP(sport=CP, dport=SP, flags="S", seq=0))
    add(IP(src=SV, dst=C) / TCP(sport=SP, dport=CP, flags="SA", seq=0, ack=1))
    add(IP(src=C, dst=SV) / TCP(sport=CP, dport=SP, flags="A", seq=1, ack=1))
    for x in c_data:
        add(IP(src=C, dst=SV) / TCP(sport=CP, dport=SP, flags="PA", seq=cseq, ack=sseq) / Raw(x))
        cseq += len(x)
    add(IP(src=SV, dst=C) / TCP(sport=SP, dport=CP, flags="A", seq=sseq, ack=cseq))
    for x in s_data:
        add(IP(src=SV, dst=C) / TCP(sport=SP, dport=CP, flags="PA", seq=sseq, ack=cseq) / Raw(x))
        sseq += len(x)
    add(IP(src=C, dst=SV) / TCP(sport=CP, dport=SP, flags="A", seq=cseq, ack=sseq))
    add(IP(src=C, dst=SV) / TCP(sport=CP, dport=SP, flags="FA", seq=cseq, ack=sseq))
    add(IP(src=SV, dst=C) / TCP(sport=SP, dport=CP, flags="FA", seq=sseq, ack=cseq + 1))
    add(IP(src=C, dst=SV) / TCP(sport=CP, dport=SP, flags="A", seq=cseq + 1, ack=sseq + 1))
    wrpcap(out, pk)


if __name__ == "__main__":
    main()
