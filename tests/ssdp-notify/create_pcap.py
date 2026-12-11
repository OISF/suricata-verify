#!/usr/bin/env python3

from scapy.all import IP, UDP, Ether, wrpcap

DEVICE = ("02:00:00:00:00:14", "192.0.2.20", 1900)
MULTICAST = ("01:00:5e:7f:ff:fa", "239.255.255.250", 1900)

# One NOTIFY per subtype, each with exactly the headers its profile requires.
alive = (
    b"NOTIFY * HTTP/1.1\r\n"
    b"HOST: 239.255.255.250:1900\r\n"
    b"CACHE-CONTROL: max-age=1800\r\n"
    b"LOCATION: http://192.0.2.20:49152/description.xml\r\n"
    b"NT: upnp:rootdevice\r\n"
    b"NTS: ssdp:alive\r\n"
    b"SERVER: TestOS/1.0 UPnP/1.1 TestDevice/1.0\r\n"
    b"USN: uuid:device-20::upnp:rootdevice\r\n"
    b"\r\n"
)

update = (
    b"NOTIFY * HTTP/1.1\r\n"
    b"HOST: 239.255.255.250:1900\r\n"
    b"LOCATION: http://192.0.2.20:49152/description.xml\r\n"
    b"NT: upnp:rootdevice\r\n"
    b"NTS: ssdp:update\r\n"
    b"USN: uuid:device-20::upnp:rootdevice\r\n"
    b"BOOTID.UPNP.ORG: 1\r\n"
    b"CONFIGID.UPNP.ORG: 1\r\n"
    b"NEXTBOOTID.UPNP.ORG: 2\r\n"
    b"\r\n"
)

byebye = (
    b"NOTIFY * HTTP/1.1\r\n"
    b"HOST: 239.255.255.250:1900\r\n"
    b"NT: upnp:rootdevice\r\n"
    b"NTS: ssdp:byebye\r\n"
    b"USN: uuid:device-20::upnp:rootdevice\r\n"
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
        udp(DEVICE, MULTICAST, alive, 1700000000.0),
        udp(DEVICE, MULTICAST, update, 1700000000.1),
        udp(DEVICE, MULTICAST, byebye, 1700000000.2),
    ],
)
