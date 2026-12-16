"""Writes input.pcap: two established flows that each see a client SYN.

40001 resend of the original SYN (same SEQ as the ISN, ACK field 0)
40002 SYN with another SEQ
"""
from scapy.all import Ether, IP, TCP, Raw, wrpcap

C, S = "10.0.0.1", "198.51.100.9"
P = []


def cpkt(sport, flags, seq, ack, payload=b""):
    p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=C, dst=S) / TCP(
        sport=sport, dport=8080, seq=seq, ack=ack, flags=flags, window=65535)
    P.append(p / Raw(payload) if payload else p)


def spkt(sport, flags, seq, ack):
    P.append(Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01") / IP(src=S, dst=C) /
             TCP(sport=8080, dport=sport, seq=seq, ack=ack, flags=flags, window=65535))


def flow(sport, syn_seq):
    cpkt(sport, "S", 1000, 0)
    spkt(sport, "SA", 50000, 1001)
    cpkt(sport, "A", 1001, 50001)
    cpkt(sport, "PA", 1001, 50001, b"hello")
    spkt(sport, "A", 50001, 1006)
    cpkt(sport, "S", syn_seq, 0)


flow(40001, 1000)
flow(40002, 9000)
wrpcap("input.pcap", P)
