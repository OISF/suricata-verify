# gen.py <out.pcap>: telnet logins; a segment opens with the LF/NUL after a lone CR and ends inside a control sequence
import sys
from scapy.all import Ether, IP, TCP, Raw, wrpcap
LOGIN = [("s", b"host login: "), ("c", b"root\r\n"), ("s", b"Password: "), ("c", b"pw\r\n")]
OK = [("s", b"\r\nLast login: Fri Jan 1 00:00:00 2027\r\n$ ")]
CASES = {
 48001: ("cmd_control", LOGIN + OK + [("c", b"id\r"), ("c", b"\ncat /etc/shadow\r\n")]),
 48002: ("cmd_lf_split", LOGIN + OK + [("c", b"id\r"), ("c", b"\ncat /etc/sh\xff"), ("c", b"\xf1adow\r\n")]),
 48003: ("cmd_nul_split", LOGIN + OK + [("c", b"id\r"), ("c", b"\0cat /etc/sh\xff"), ("c", b"\xf1adow\r\n")]),
 48004: ("fail_control", LOGIN + [("s", b"\r"), ("s", b"\nLogin incorrect\r\n")]),
 48005: ("fail_lf_split", LOGIN + [("s", b"\r"), ("s", b"\nLogin inc\xff"), ("s", b"\xf1orrect\r\n")]),
}
pk = []; t = 1700000000.0
for port, (name, segs) in CASES.items():
    seq = {"c": 1000, "s": 5000}
    def add(d, flags, data=b""):
        global t
        o = "s" if d == "c" else "c"
        ips = ("192.0.2.10", "192.0.2.23") if d == "c" else ("192.0.2.23", "192.0.2.10")
        pp = (port, 23) if d == "c" else (23, port)
        p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")/IP(src=ips[0], dst=ips[1])/TCP(sport=pp[0], dport=pp[1], flags=flags, seq=seq[d], ack=0 if flags == "S" else seq[o], window=65535)
        if data: p = p/Raw(data)
        p.time = t; t += 0.01; pk.append(p)
        seq[d] += len(data) + (1 if "S" in flags or "F" in flags else 0)
    add("c", "S"); add("s", "SA"); add("c", "A")
    for d, b in segs: add(d, "PA", b); add("s" if d == "c" else "c", "A")
    add("c", "FA"); add("s", "FA"); add("c", "A")
wrpcap(sys.argv[1], pk)
