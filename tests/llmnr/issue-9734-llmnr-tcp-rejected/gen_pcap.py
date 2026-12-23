"""Generate offline LLMNR/TCP sessions with and without rejected messages."""

from pathlib import Path
from struct import pack

from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, TCP, wrpcap


def frame(message):
    return pack("!H", len(message)) + message


def lookup(msg_id, name):
    question = DNSQR(qname=name, qtype="A")
    answer = DNSRR(rrname=name, type="A", ttl=30, rdata="192.0.2.2")
    query = DNS(id=msg_id, rd=0, qd=question)
    response = DNS(id=msg_id, qr=1, rd=0, qd=question, an=answer)
    return frame(bytes(query)), frame(bytes(response))


def session(port, extra=b"", trailer=b""):
    client = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(
        src="192.0.2.1", dst="192.0.2.2") / TCP(sport=port, dport=5355)
    server = Ether(src=client.dst, dst=client.src) / IP(
        src=client[IP].dst, dst=client[IP].src) / TCP(sport=5355, dport=port)
    packets = []

    def append(sender, peer, flags, data=b""):
        packet = sender.copy()
        packet[TCP].flags = flags
        packet[TCP].ack = peer[TCP].seq
        packets.append(packet / data if data else packet)
        sender[TCP].seq += len(data) + int("S" in flags or "F" in flags)

    def send(sender, peer, data):
        append(sender, peer, "PA", data)
        append(peer, sender, "A")

    append(client, server, "S")
    append(server, client, "SA")
    append(client, server, "A")
    query, response = lookup(1, "before")
    send(client, server, query)
    send(server, client, response)
    if extra:
        send(client, server, extra)
    query, response = lookup(3, "after")
    send(client, server, query + trailer)
    send(server, client, response)
    append(client, server, "FA")
    append(server, client, "FA")
    append(client, server, "A")
    return packets


packets = session(41000)
packets += session(41001, extra=frame(pack("!6H", 2, 0, 1, 0, 0, 0)))
packets += session(41002, trailer=frame(b"\0\0\0"))
for i, packet in enumerate(packets):
    packet.time = 1700000000 + i / 1000
wrpcap(str(Path(__file__).with_name("input.pcap")), packets)
