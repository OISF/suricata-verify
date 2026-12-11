#!/usr/bin/env python3

from scapy.all import IP, UDP, Ether, wrpcap

CLIENT = ("02:00:00:00:00:0a", "192.0.2.10", 40000)
DEVICE = ("02:00:00:00:00:14", "192.0.2.20", 1900)

# Unicast M-SEARCH (UPnP 1.1): HOST names the device and MX is not used.
msearch = (
    b"M-SEARCH * HTTP/1.1\r\n"
    b"HOST: 192.0.2.20:1900\r\n"
    b'MAN: "ssdp:discover"\r\n'
    b"ST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
    b"USER-AGENT: TestOS/1.0 UPnP/1.1 TestCP/1.0\r\n"
    b"\r\n"
)

response = (
    b"HTTP/1.1 200 OK\r\n"
    b"CACHE-CONTROL: max-age=1800\r\n"
    b"EXT:\r\n"
    b"LOCATION: http://192.0.2.20:49152/description.xml\r\n"
    b"SERVER: TestOS/1.0 UPnP/1.1 TestDevice/1.0\r\n"
    b"ST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
    b"USN: uuid:device-20::urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
    b"BOOTID.UPNP.ORG: 1\r\n"
    b"CONFIGID.UPNP.ORG: 1\r\n"
    b"\r\n"
)


def udp(src, dst, payload, ts):
    pkt = (
        Ether(src=src[0], dst=dst[0])
        / IP(src=src[1], dst=dst[1])
        / UDP(sport=src[2], dport=dst[2])
        / payload
    )
    pkt.time = ts
    return pkt


wrpcap(
    "input.pcap",
    [
        udp(CLIENT, DEVICE, msearch, 1700000000.0),
        udp(DEVICE, CLIENT, response, 1700000000.1),
    ],
)
