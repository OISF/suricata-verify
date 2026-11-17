#!/usr/bin/env python3

from scapy.all import IP, UDP, Ether, wrpcap

CLIENT = ("02:00:00:00:00:0a", "192.0.2.10", 40000)
MULTICAST = ("01:00:5e:7f:ff:fa", "239.255.255.250", 1900)

START = b"M-SEARCH * HTTP/1.1\r\n"
HOST = b"HOST: 239.255.255.250:1900\r\n"
MAN = b'MAN: "ssdp:discover"\r\n'
ST = b"ST: ssdp:all\r\n"

# Each datagram is one transaction and triggers at most one event.
messages = [
    # tx 0: missing_required_header (no MAN).
    START + HOST + ST + b"\r\n",
    # tx 1: duplicate_header (ST twice).
    START + HOST + MAN + ST + b"ST: upnp:rootdevice\r\n" + b"\r\n",
    # tx 2: invalid_notification_subtype.
    b"NOTIFY * HTTP/1.1\r\n"
    + HOST
    + b"NT: upnp:rootdevice\r\n"
    + b"NTS: ssdp:propchange\r\n"
    + b"USN: uuid:device-20::upnp:rootdevice\r\n"
    + b"\r\n",
    # tx 3: too_many_headers. 64 headers are kept, the 65th, USER-AGENT,
    # is parsed but dropped.
    START
    + HOST
    + MAN
    + ST
    + b"".join(b"X-Filler-%d: %d\r\n" % (n, n) for n in range(1, 62))
    + b"USER-AGENT: HiddenAgent/1.0\r\n"
    + b"\r\n",
    # tx 4: data after the blank line is ignored, no event.
    START + HOST + MAN + ST + b"\r\n" + b"trailing",
    # tx 5: malformed_data (invalid start line).
    b"M-SEARCH * HTTP/1.0\r\n" + HOST + MAN + ST + b"\r\n",
    # tx 6: invalid_header. The line without a colon is skipped, the headers
    # after it are kept.
    START + HOST + b"X-Invalid-Header\r\n" + MAN + ST + b"\r\n",
]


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
        udp(CLIENT, MULTICAST, msg, 1700000000.0 + i * 0.1)
        for i, msg in enumerate(messages)
    ],
)
