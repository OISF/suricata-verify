"""Writes input.pcap: client data with two holes, then one server ACK whose
SACK option reports both received ranges, then a client segment past the
window by 100 bytes.

The SYN/ACK window is 500, so the client window ends at 1501. The ACK
(ack 1101, window 500) SACKs 1401-1501 and 1201-1301, so the window
counting SACKed data ends at 1101 + 500 + 200 = 1801.

40001 last segment 1701-1801: in window when both blocks count
40002 last segment 1801-1901: out of window either way
"""
from scapy.all import Ether, IP, TCP, Raw, wrpcap

C, S = "10.0.0.1", "198.51.100.9"
P = []


def cpkt(sport, flags, seq, ack=50001, payload=b"", opts=None):
    p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=C, dst=S) / TCP(
        sport=sport, dport=8080, seq=seq, ack=ack, flags=flags, window=65535,
        options=opts or [])
    P.append(p / Raw(payload) if payload else p)


def spkt(sport, flags, ack, seq=50001, win=500, opts=None):
    P.append(Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01") / IP(src=S, dst=C) /
             TCP(sport=8080, dport=sport, seq=seq, ack=ack, flags=flags, window=win,
                 options=opts or []))


def flow(sport, last_seq):
    cpkt(sport, "S", 1000, ack=0, opts=[("MSS", 1460), ("SAckOK", b"")])
    spkt(sport, "SA", 1001, seq=50000, opts=[("MSS", 1460), ("SAckOK", b"")])
    cpkt(sport, "A", 1001)
    # 1101-1201 and 1301-1401 never reach the sensor
    for seq in (1001, 1201, 1401):
        cpkt(sport, "PA", seq, payload=bytes([0x41 + (seq // 100) % 26]) * 100)
    spkt(sport, "A", 1101, opts=[("NOP", None), ("NOP", None),
                                 ("SAck", (1401, 1501, 1201, 1301))])
    cpkt(sport, "PA", last_seq, payload=b"Z" * 100)


flow(40001, 1701)
flow(40002, 1801)
wrpcap("input.pcap", P)
