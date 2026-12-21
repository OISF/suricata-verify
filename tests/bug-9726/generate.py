"""Generate the UDP payload used by the Redmine #9726 regression test."""

from scapy.all import Ether, IP, UDP, Raw, wrpcap

payload = bytes.fromhex("05 10 05 11")
packet = (
    Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:02")
    / IP(src="10.0.0.1", dst="10.0.0.2", ttl=64)
    / UDP(sport=12345, dport=54321)
    / Raw(load=payload)
)

wrpcap("input.pcap", [packet])
print("Wrote input.pcap with payload", payload.hex(" "))
