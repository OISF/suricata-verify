#! /usr/bin/env python3
# Generate input.pcap: one TCP segment carrying two pipelined SIP
# requests (INVITE, then BYE) in the same direction.
from scapy.all import Ether, IP, Raw, TCP, wrpcap

CLIENT, SERVER, CPORT, SPORT = "10.0.0.1", "10.0.0.2", 40000, 5060


def request(method, cseq):
    return (
        f"{method} sip:bob@example.com SIP/2.0\r\n"
        f"Via: SIP/2.0/TCP 10.0.0.1:5060\r\n"
        f"From: <sip:alice@example.com>;tag=1\r\n"
        f"To: <sip:bob@example.com>\r\n"
        f"Call-ID: abc@10.0.0.1\r\n"
        f"CSeq: {cseq} {method}\r\n"
        f"Content-Length: 0\r\n\r\n"
    ).encode()


payload = request("INVITE", 1) + request("BYE", 2)
cseq_base, sseq_base = 1000, 5000
pkts = [
    Ether() / IP(src=CLIENT, dst=SERVER) / TCP(sport=CPORT, dport=SPORT, flags="S", seq=cseq_base),
    Ether() / IP(src=SERVER, dst=CLIENT) / TCP(sport=SPORT, dport=CPORT, flags="SA",
                                               seq=sseq_base, ack=cseq_base + 1),
    Ether() / IP(src=CLIENT, dst=SERVER) / TCP(sport=CPORT, dport=SPORT, flags="A",
                                               seq=cseq_base + 1, ack=sseq_base + 1),
    Ether() / IP(src=CLIENT, dst=SERVER) / TCP(sport=CPORT, dport=SPORT, flags="PA",
                                               seq=cseq_base + 1, ack=sseq_base + 1) / Raw(payload),
    Ether() / IP(src=SERVER, dst=CLIENT) / TCP(sport=SPORT, dport=CPORT, flags="A",
                                               seq=sseq_base + 1, ack=cseq_base + 1 + len(payload)),
]
for i, p in enumerate(pkts):
    p.time = 1700000000.0 + i

wrpcap("input.pcap", pkts)
