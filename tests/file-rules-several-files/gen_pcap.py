#!/usr/bin/env python3
"""Generate input.pcap: SMTP messages (client ports 41010 and up) and HTTP
multipart uploads (42010 and up), each carrying two to four files in one
transaction. On ports ending in 0 the files follow each other directly; on
ports ending in 1 a text part comes between them."""

from scapy.all import IP, TCP, Raw, Ether


def tcp_session(client, server, sport, dport, exchanges, seg=1400):
    """Build a TCP session. exchanges is a list of (from_client, payload)."""
    mc, ms = "00:11:22:33:44:01", "00:11:22:33:44:02"
    seq = {True: 1000, False: 5000}
    pkts = []

    def pkt(from_client, flags, payload=b""):
        src, dst = (client, server) if from_client else (server, client)
        sp, dp = (sport, dport) if from_client else (dport, sport)
        p = Ether(src=mc if from_client else ms, dst=ms if from_client else mc) / IP(
            src=src, dst=dst) / TCP(sport=sp, dport=dp, flags=flags,
                                    seq=seq[from_client], ack=seq[not from_client])
        if payload:
            p = p / Raw(load=payload)
        return p

    pkts.append(pkt(True, "S"))
    seq[True] += 1
    pkts.append(pkt(False, "SA"))
    seq[False] += 1
    pkts.append(pkt(True, "A"))
    for from_client, data in exchanges:
        for off in range(0, len(data), seg):
            chunk = data[off:off + seg]
            pkts.append(pkt(from_client, "PA", chunk))
            seq[from_client] += len(chunk)
            pkts.append(pkt(not from_client, "A"))
    for side in (False, True):
        pkts.append(pkt(side, "FA"))
        seq[side] += 1
        pkts.append(pkt(not side, "A"))
    return pkts


import base64, sys
from scapy.all import wrpcap

short_text = b"plain text file " * 3
long_text = b"plain text file " * 4000

FILLER = b"filler line\r\n" * 400


def smtp(files, gap, port):
    msg = (b"From: a@example.com\r\nTo: b@example.com\r\nSubject: two files\r\n"
           b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"XX\"\r\n\r\n")
    for name, data in files:
        enc = base64.b64encode(data)
        msg += (b"--XX\r\nContent-Type: application/octet-stream\r\n"
                b"Content-Disposition: attachment; filename=\"" + name.encode() + b"\"\r\n"
                b"Content-Transfer-Encoding: base64\r\n\r\n" +
                b"\r\n".join(enc[i:i + 76] for i in range(0, len(enc), 76)) + b"\r\n")
        if gap:
            msg += b"--XX\r\nContent-Type: text/plain\r\n\r\n" + FILLER
    msg += b"--XX--\r\n.\r\n"
    return tcp_session("192.168.1.50", "192.168.1.25", port, 25, [
        (False, b"220 mail.example.com ESMTP\r\n"), (True, b"EHLO client.example.com\r\n"),
        (False, b"250 mail.example.com\r\n"), (True, b"MAIL FROM:<a@example.com>\r\n"),
        (False, b"250 OK\r\n"), (True, b"RCPT TO:<b@example.com>\r\n"), (False, b"250 OK\r\n"),
        (True, b"DATA\r\n"), (False, b"354 go ahead\r\n"), (True, msg), (False, b"250 OK\r\n"),
        (True, b"QUIT\r\n"), (False, b"221 bye\r\n")])


def http(files, gap, port, last=b""):
    body = b""
    for name, data in files:
        body += (b"--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"" +
                 name.encode() + b"\"\r\nContent-Type: application/octet-stream\r\n\r\n" +
                 data + b"\r\n")
        if gap:
            body += b"--XX\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\n" + FILLER
    if last:
        body += b"--XX\r\nContent-Disposition: form-data; name=\"l\"\r\n\r\n" + last + b"\r\n"
    body += b"--XX--\r\n"
    req = (b"POST /upload HTTP/1.1\r\nHost: example.com\r\n"
           b"Content-Type: multipart/form-data; boundary=XX\r\n"
           b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
    return tcp_session("192.168.1.50", "192.168.1.100", port, 80,
                       [(True, req), (False, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")])


exe = b"MZ\x07" + b"\0" * 2997
exe2 = b"MZ" + b"\1" * 6998
text = b"plain text file " * 250

LAYOUTS = {
    1: [("a.bin", exe), ("b.txt", text)],
    2: [("a.bin", exe), ("b.txt", long_text)],
    3: [("a.txt", text), ("b.bin", exe)],
    4: [("a.bin", exe), ("b.bin", exe2)],
    5: [("a.bin", exe), ("b.txt", text), ("c.bin", exe2)],
    6: [("a.bin", exe), ("b.txt", text), ("c.txt", long_text)],
    7: [("a.txt", text), ("b.bin", exe), ("c.txt", long_text)],
    8: [("a.bin", exe2), ("b.txt", short_text), ("c.bin", exe), ("d.txt", long_text)],
    9: [("a.bin", text), ("b.bin", text[:300]), ("c.txt", text * 10), ("d.txt", text[:3000])],
}

pkts = []
for i, files in LAYOUTS.items():
    for gap in (0, 1):
        pkts += smtp(files, gap, 41000 + 10 * i + gap)
        pkts += http(files, gap, 42000 + 10 * i + gap, b"" if i != 1 else FILLER + b"LASTMARK\x07")
wrpcap(sys.argv[1] if len(sys.argv) > 1 else "input.pcap", pkts)
