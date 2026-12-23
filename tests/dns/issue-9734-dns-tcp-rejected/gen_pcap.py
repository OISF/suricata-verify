"""Generate offline DNS/TCP sessions with and without rejected messages."""

from pathlib import Path
from struct import pack

from scapy.all import DNS, DNSQR, DNSRR, DNSRROPT, EDNS0COOKIE, Ether, IP, TCP, wrpcap


def frame(message):
    return pack("!H", len(message)) + message


def lookup(msg_id, name):
    question = DNSQR(qname=name, qtype="A")
    answer = DNSRR(rrname=name, type="A", ttl=60, rdata="192.0.2.3")
    yield bytes(DNS(id=msg_id, qd=question))
    yield bytes(DNS(id=msg_id, qr=1, ra=1, qd=question, an=answer))


def keepalive(length=None):
    # RFC 8490: DSO opcode, empty DNS sections, primary Keepalive TLV.
    # Inactivity timeout and keepalive interval are in milliseconds.
    tlv = pack("!HHII", 1, 8, 120000, 30000)
    for qr in (0, 1):
        yield bytes(DNS(id=2, opcode=6, qr=qr, rd=0, qd=[])) + tlv[:length]


def cookie_only():
    # RFC 7873 section 5.4: no question, just an OPT record with COOKIE.
    for qr in (0, 1):
        cookie = EDNS0COOKIE(client_cookie=b"12345678", server_cookie=b"abcdefgh" if qr else b"")
        opt = DNSRROPT(rclass=1232, z=0, rdata=[cookie])
        yield bytes(DNS(id=2, qr=qr, ra=qr, qd=[], ar=opt))


def session(port, extra=None, trailer=b""):
    client = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(
        src="192.0.2.1", dst="192.0.2.2") / TCP(sport=port, dport=53)
    server = Ether(src=client.dst, dst=client.src) / IP(
        src=client[IP].dst, dst=client[IP].src) / TCP(sport=53, dport=port)
    packets = []

    def append(sender, peer, flags, data=b""):
        packet = sender.copy()
        packet[TCP].flags = flags
        packet[TCP].ack = peer[TCP].seq
        packets.append(packet / data if data else packet)
        sender[TCP].seq += len(data) + int("S" in flags or "F" in flags)

    append(client, server, "S")
    append(server, client, "SA")
    append(client, server, "A")
    exchanges = [lookup(1, "before.example")]
    if extra is not None:
        exchanges.append(extra)
    exchanges.append(lookup(3, "after.example"))
    for i, (request, response) in enumerate(exchanges):
        data = frame(request)
        if i == len(exchanges) - 1:
            data += trailer
        append(client, server, "PA", data)
        append(server, client, "A")
        if response is not None:
            append(server, client, "PA", frame(response))
            append(client, server, "A")
    append(client, server, "FA")
    append(server, client, "FA")
    append(client, server, "A")
    return packets


packets = session(40000)
packets += session(40001, keepalive())
packets += session(40002, cookie_only())
# Present an ordinary response to the request parser, with no reply.
_, response = lookup(2, "response.example")
packets += session(40003, (response, None))
# A message too short for a DNS header, in the same segment as a valid query.
packets += session(40004, trailer=frame(b"\0\0\0"))
# DSO messages with a TLV that is longer than the message.
packets += session(40005, keepalive(length=8))
for i, packet in enumerate(packets):
    packet.time = 1700000000 + i / 1000
wrpcap(str(Path(__file__).with_name("input.pcap")), packets)
