#!/usr/bin/env python3

from scapy.all import IP, UDP, Ether, wrpcap

CLIENT = ("02:00:00:00:00:0a", "192.0.2.10", 40000)
DEVICE = ("02:00:00:00:00:14", "192.0.2.20", 1900)

# Bare LF on every line.
msearch_lf = (
    b"M-SEARCH * HTTP/1.1\n"
    b"HOST: 192.0.2.20:1900\n"
    b'MAN: "ssdp:discover"\n'
    b"ST: upnp:rootdevice\n"
    b"USER-AGENT: TestOS/1.0 UPnP/1.1 TestCP/1.0\n"
    b"\n"
)

# CRLF and bare LF mixed within one message, including the start line and
# the blank line ending the header block.
response_mixed = (
    b"HTTP/1.1 200 OK\r\n"
    b"CACHE-CONTROL: max-age=1800\n"
    b"EXT:\r\n"
    b"LOCATION: http://192.0.2.20:49152/description.xml\n"
    b"SERVER: TestOS/1.0 UPnP/1.1 TestDevice/1.0\r\n"
    b"ST: upnp:rootdevice\r\n"
    b"USN: uuid:device-20::upnp:rootdevice\n"
    b"\n"
)

# Mixed line endings, and the datagram ends without the blank line.
msearch_no_blank_line = (
    b"M-SEARCH * HTTP/1.1\n"
    b"HOST: 192.0.2.20:1900\r\n"
    b'MAN: "ssdp:discover"\r\n'
    b"ST: ssdp:all\n"
    b"USER-AGENT: TestOS/1.0 UPnP/1.1 TestCP/1.0\r\n"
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
        udp(CLIENT, DEVICE, msearch_lf, 1700000000.0),
        udp(DEVICE, CLIENT, response_mixed, 1700000000.1),
        udp(CLIENT, DEVICE, msearch_no_blank_line, 1700000000.2),
    ],
)
