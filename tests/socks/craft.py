#!/usr/bin/env python3
"""Craft SOCKS5 captures for the tests/socks tests.

Each test dir keeps a copy of the part it needs; this is the reference
version with all cases. Run as: craft.py <outdir>

The proxy sits on 10.0.0.2:1080, except case_offport_http, which moves
it to 9200 with RFC 5737 documentation-space addresses.
"""

import ipaddress
import os
import sys

from scapy.all import IP, Raw, TCP, wrpcap

CIP, SIP = "10.0.0.1", "10.0.0.2"
CPORT, SPORT = 4000, 1080


def greeting(methods):
    """Client method selection: version, count, methods."""
    return bytes([5, len(methods)] + methods)


def greeting_reply(method):
    """Server method selection: version, chosen method."""
    return bytes([5, method])


def userpass_request(user, password):
    """RFC 1929 subnegotiation: version 1, user, password."""
    u, p = user.encode(), password.encode()
    return bytes([1, len(u)]) + u + bytes([len(p)]) + p


def userpass_reply(status):
    return bytes([1, status])


def connect_request(cmd, target, port):
    """SOCKS5 request: version, command, reserved, address, port."""
    return bytes([5, cmd, 0]) + addr_bytes(target) + port.to_bytes(2, "big")


def connect_reply(status, target="0.0.0.0", port=0):
    return bytes([5, status, 0]) + addr_bytes(target) + port.to_bytes(2, "big")


def addr_bytes(target):
    if isinstance(target, bytes):  # domain name: length + name
        return bytes([3, len(target)]) + target
    if ":" in target:
        return bytes([4]) + ipaddress.IPv6Address(target).packed
    return bytes([1]) + bytes(int(p) for p in target.split("."))


class Session:
    """A TCP session with sequence numbers tracked, so reassembly accepts it."""

    def __init__(self, cip=CIP, sip=SIP, cport=CPORT, sport=SPORT):
        self.cip, self.sip, self.cport, self.sport = cip, sip, cport, sport
        self.cseq, self.sseq = 1001, 2001
        self.pkts = []
        self.pkts.append(IP(src=self.cip, dst=self.sip) / TCP(sport=self.cport, dport=self.sport, seq=self.cseq, flags="S"))
        self.pkts.append(
            IP(src=self.sip, dst=self.cip) / TCP(sport=self.sport, dport=self.cport, seq=self.sseq, ack=self.cseq + 1, flags="SA")
        )
        self.cseq += 1
        self.sseq += 1
        self.pkts.append(
            IP(src=self.cip, dst=self.sip) / TCP(sport=self.cport, dport=self.sport, seq=self.cseq, ack=self.sseq, flags="A")
        )

    def to_client(self, payload, flags="PA"):
        p = IP(src=self.sip, dst=self.cip) / TCP(
            sport=self.sport, dport=self.cport, seq=self.sseq, ack=self.cseq, flags=flags
        ) / Raw(load=payload)
        self.sseq += len(payload)
        self.pkts.append(p)

    def to_server(self, payload, flags="PA", ack=False):
        p = IP(src=self.cip, dst=self.sip) / TCP(
            sport=self.cport, dport=self.sport, seq=self.cseq, ack=self.sseq, flags=flags
        ) / Raw(load=payload)
        self.cseq += len(payload)
        self.pkts.append(p)
        if ack:
            # bare ACK from the server, as a real stack sends between reads:
            # without it the next write merges into the same reassembled chunk
            self.pkts.append(
                IP(src=self.sip, dst=self.cip) / TCP(
                    sport=self.sport, dport=self.cport, seq=self.sseq, ack=self.cseq, flags="A"
                )
            )

    def ack_to_server(self):
        """A bare ACK from the client, as a real stack would send."""
        self.pkts.append(
            IP(src=self.cip, dst=self.sip) / TCP(sport=self.cport, dport=self.sport, seq=self.cseq, ack=self.sseq, flags="A")
        )

    def split_to_server(self, payload, size):
        for i in range(0, len(payload), size):
            self.to_server(payload[i : i + size])

    def close(self):
        # a full close, both directions: the engine flushes what a parser
        # holds back only once the session reaches TCP_CLOSED, and that
        # needs FINs from both ends
        self.pkts.append(
            IP(src=self.cip, dst=self.sip) / TCP(sport=self.cport, dport=self.sport, seq=self.cseq, ack=self.sseq, flags="FA")
        )
        self.cseq += 1
        self.pkts.append(
            IP(src=self.sip, dst=self.cip) / TCP(sport=self.sport, dport=self.cport, seq=self.sseq, ack=self.cseq, flags="FA")
        )
        self.sseq += 1
        self.pkts.append(
            IP(src=self.cip, dst=self.sip) / TCP(sport=self.cport, dport=self.sport, seq=self.cseq, ack=self.sseq, flags="A")
        )


def hello_http(domain="example.org"):
    """Tunnelled client request."""
    return (
        b"GET /index.html HTTP/1.1\r\nHost: " + domain.encode() + b"\r\n\r\n"
    )


def case_noauth_domain_http(out):
    """Baseline: greeting, reply, CONNECT, reply, then HTTP through the tunnel."""
    s = Session()
    s.to_server(greeting([0]))
    s.to_client(greeting_reply(0))
    s.to_server(connect_request(1, b"example.org", 80))
    s.to_client(connect_reply(0))
    s.to_server(hello_http())
    s.to_client(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    s.close()
    wrpcap(os.path.join(out, "socks-noauth-domain-http.pcap"), s.pkts)


def case_split_1byte(out):
    """Same bytes as the baseline, one byte per segment."""
    s = Session()
    # the baseline request bytes, one per segment
    s.split_to_server(greeting([0]) + connect_request(1, b"example.org", 80), 1)
    s.to_client(greeting_reply(0) + connect_reply(0))
    s.to_server(hello_http())
    s.to_client(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    s.close()
    wrpcap(os.path.join(out, "socks-split-1byte.pcap"), s.pkts)


def case_pipelined(out):
    """Greeting and CONNECT in one segment, before any reply."""
    s = Session()
    s.to_server(greeting([0]) + connect_request(1, b"example.org", 80))
    s.to_client(greeting_reply(0))
    s.to_client(connect_reply(0))
    s.to_server(hello_http())
    s.to_client(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    s.close()
    wrpcap(os.path.join(out, "socks-pipelined-greeting-connect.pcap"), s.pkts)


def case_optimistic(out):
    """CONNECT and the tunnelled request in one segment."""
    s = Session()
    s.to_server(greeting([0]))
    s.to_client(greeting_reply(0))
    s.to_server(connect_request(1, b"example.org", 80) + hello_http())
    s.to_client(connect_reply(0))
    s.ack_to_server()
    s.to_client(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    s.close()
    wrpcap(os.path.join(out, "socks-optimistic-connect-plus-http.pcap"), s.pkts)


def case_reply_plus_banner(out):
    """CONNECT reply and the tunnelled server banner in one segment."""
    s = Session()
    s.to_server(greeting([0]))
    s.to_client(greeting_reply(0))
    s.to_server(connect_request(1, "203.0.113.7", 22))
    s.to_client(connect_reply(0) + b"SSH-2.0-OpenSSH_9.6\r\n")
    s.to_server(b"SSH-2.0-libssh_0.10.5\r\n")
    s.close()
    wrpcap(os.path.join(out, "socks-reply-plus-banner.pcap"), s.pkts)


def case_gssapi(out):
    """GSSAPI chosen: what follows is not RFC 1929."""
    s = Session()
    s.to_server(greeting([0, 1]))
    s.to_client(greeting_reply(1))
    s.to_server(bytes([1, 1]) + (6).to_bytes(2, "big") + b"GSSAPI")
    s.to_client(bytes([1, 1]) + (2).to_bytes(2, "big") + b"\x00\x00")
    s.close()
    wrpcap(os.path.join(out, "socks-gssapi.pcap"), s.pkts)


def case_no_reply(out):
    """Greeting, and the server says nothing."""
    s = Session()
    s.to_server(greeting([0]))
    s.close()
    wrpcap(os.path.join(out, "socks-greeting-no-reply.pcap"), s.pkts)


def case_connect_rst(out):
    """CONNECT, then the client resets before the server answers."""
    s = Session()
    s.to_server(greeting([0]))
    s.to_client(greeting_reply(0))
    s.to_server(connect_request(1, b"example.org", 80))
    s.pkts.append(
        IP(src=CIP, dst=SIP) / TCP(sport=CPORT, dport=SPORT, seq=s.cseq, ack=s.sseq, flags="RA")
    )
    wrpcap(os.path.join(out, "socks-connect-then-rst.pcap"), s.pkts)


def case_ipv6_target(out):
    """CONNECT to an IPv6 target."""
    s = Session()
    s.to_server(greeting([0]))
    s.to_client(greeting_reply(0))
    s.to_server(connect_request(1, "2001:db8::1", 8080))
    s.to_client(connect_reply(0, "::", 0))
    s.to_server(hello_http())
    s.to_client(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
    s.close()
    wrpcap(os.path.join(out, "socks-connect-ipv6.pcap"), s.pkts)


def case_refused(out):
    """CONNECT refused, and username/password rejected in the same family."""
    s = Session()
    s.to_server(greeting([0]))
    s.to_client(greeting_reply(0))
    s.to_server(connect_request(1, "203.0.113.9", 443))
    s.to_client(connect_reply(5))
    s.close()
    wrpcap(os.path.join(out, "socks-connect-refused.pcap"), s.pkts)


def case_userpass_rejected(out):
    """RFC 1929 accepted method, rejected credentials."""
    s = Session()
    s.to_server(greeting([0, 2]))
    s.to_client(greeting_reply(2))
    s.to_server(userpass_request("jo", "s3cret"))
    s.to_client(userpass_reply(1))
    s.close()
    wrpcap(os.path.join(out, "socks-userpass-rejected.pcap"), s.pkts)


def case_frame_password_truncated(out):
    """RFC 1929 request cut off in the middle of the password."""
    s = Session()
    s.to_server(greeting([0, 2]))
    s.to_client(greeting_reply(2))
    auth = userpass_request("jo", "s3cret")
    s.to_server(auth[:-2])
    s.close()
    wrpcap(os.path.join(out, "socks-frame-password-truncated.pcap"), s.pkts)


def case_frame_password_split(out):
    """A valid RFC 1929 login split after the username."""
    s = Session()
    s.to_server(greeting([0, 2]))
    s.to_client(greeting_reply(2))
    auth = userpass_request("jo", "s3cret")
    s.to_server(auth[:4], ack=True)
    s.to_server(auth[4:], ack=True)
    s.to_client(userpass_reply(0))
    s.close()
    wrpcap(os.path.join(out, "socks-frame-password-split.pcap"), s.pkts)


def case_midstream_pickup(out):
    """Pickup midstream: no handshake, and the greeting already exchanged.

    The first byte the engine sees must be parseable without assuming the
    conversation started at a greeting. Needs stream.midstream enabled.
    """
    s = Session()
    s.to_server(greeting([0]))
    s.to_client(greeting_reply(0))
    s.to_server(connect_request(1, b"www.example.com", 80))
    s.to_client(connect_reply(0))
    s.to_server(hello_http("www.example.com"))
    s.to_client(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    s.close()
    keep = []
    for q in s.pkts:
        flags = str(q[TCP].flags)
        payload = bytes(q[TCP].payload)
        if flags in ("S", "SA"):
            continue
        if flags == "A" and len(payload) == 0:
            # the bare handshake ACK must go too: left in, it becomes the
            # stream base and the CONNECT that follows opens a 3-byte hole
            continue
        if payload in (bytes(greeting([0])), bytes(greeting_reply(0))):
            continue
        keep.append(q)
    wrpcap(os.path.join(out, "socks-midstream-pickup.pcap"), keep)


def case_udp_associate(out):
    """UDP ASSOCIATE: valid SOCKS5 the parser does not follow."""
    s = Session()
    s.to_server(bytes.fromhex("050100"))
    s.to_client(bytes.fromhex("0500"))
    s.to_server(bytes.fromhex("050300010a0000020035"))
    s.to_client(bytes.fromhex("050000010a000002" + "7037"))
    s.close()
    wrpcap(os.path.join(out, "socks-udp-associate.pcap"), s.pkts)


def case_midstream(out):
    """First thing the sensor sees is a complete CONNECT, no greeting."""
    s = Session()
    s.to_server(connect_request(1, b"example.org", 80))
    s.to_client(connect_reply(0))
    s.to_server(hello_http())
    s.to_client(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
    s.close()
    wrpcap(os.path.join(out, "socks-midstream.pcap"), s.pkts)


def case_reply_no_request(out):
    """A completed greeting is followed by unsolicited server chunks, no CONNECT."""
    s = Session()
    s.to_server(greeting([0]))
    s.to_client(greeting_reply(0))
    s.to_client(b"\x00" * 8)
    s.ack_to_server()
    s.to_client(b"\x00" * 8)
    s.to_server(b"\x00" * 8)
    s.close()
    wrpcap(os.path.join(out, "socks-reply-no-request.pcap"), s.pkts)


def case_offport_http(out):
    """HTTP POST through a granted tunnel, proxy on 9200, doc-space hosts.

    The off-port counterpart of the imported socks-http capture: same
    shape, every byte synthesized here, so requirement 1 of #4965 needs
    no observed traffic and no generator outside this repository.
    """
    s = Session(cip="192.0.2.10", sip="192.0.2.20", sport=9200)
    s.to_server(greeting([0]))
    s.to_client(greeting_reply(0))
    s.to_server(connect_request(1, b"example.net", 80))
    s.to_client(connect_reply(0, "192.0.2.20", 9200))
    body = bytes((i * 7 + 32) % 96 + 32 for i in range(512))
    s.to_server(
        b"POST /submit HTTP/1.1\r\nHost: example.net\r\n"
        b"Content-Type: application/octet-stream\r\nContent-Length: 512\r\n"
        b"Connection: close\r\n\r\n" + body
    )
    s.to_client(b"HTTP/1.1 100 Continue\r\n\r\n")
    s.to_client(
        b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\n"
        + b"GOODBYE-WORLD-16"
    )
    s.close()
    wrpcap(os.path.join(out, "socks-offport-http.pcap"), s.pkts)



def case_split_greeting(out):
    """Greeting 05 02 00 02 cut after its first two bytes, ACKed, then HTTP.

    The server ACKs between the halves so reassembly cannot merge them: the
    parser must hold the 05 02 prefix for the rest of the greeting, not read
    it as a UDP_ASSOCIATE. Before the fix the tunnel went unparsed end to end.
    """
    s = Session()
    s.to_server(bytes([5, 2]), ack=True)
    s.to_server(bytes([0, 2]), ack=True)
    s.to_client(greeting_reply(2))
    s.to_server(userpass_request("user", "pass"), ack=True)
    s.to_client(userpass_reply(0))
    s.to_server(connect_request(1, b"example.org", 80), ack=True)
    s.to_client(connect_reply(0))
    s.to_server(hello_http(), ack=True)
    s.to_client(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    s.close()
    wrpcap(os.path.join(out, "socks-split-greeting.pcap"), s.pkts)


def case_grant_coalesced_server_next(out):
    """The CONNECT grant in one segment with the server's first tunnel bytes.

    When the protocol change fires on a grant that shares its segment, the
    bytes behind it must reach the takeover parser whole: an SSH banner
    coalesced like this was logged from its next segment on only, before the
    parser held the tail instead of consuming it. The second server segment
    stands in for the tunnel chatter that follows a banner in the real
    world; it also keeps the case honest in a detection-less run, where
    without the fix the data shows up late (on the end-of-session flush)
    rather than absent, which the test's pkt_src check pins down.
    """
    s = Session()
    s.to_server(greeting([0]))
    s.to_client(greeting_reply(0))
    s.to_server(connect_request(1, "10.0.0.22", 22))
    s.to_client(connect_reply(0, "10.0.0.22", 22) + b"SSH-2.0-coalesced.srv\r\n")
    s.to_client(bytes(range(64)))
    s.to_server(b"SSH-2.0-coalesced.cli\r\n")
    s.close()
    wrpcap(os.path.join(out, "socks-grant-coalesced-server-next.pcap"), s.pkts)


def case_terminal_pipelined(out):
    """A terminal method reply closes a pipelined login without a reply."""
    s = Session()
    s.to_server(greeting([0, 2]) + userpass_request("user", "pass"))
    s.to_client(greeting_reply(3))
    s.close()
    wrpcap(os.path.join(out, "socks-terminal-pipelined.pcap"), s.pkts)


def case_pipelined_greeting_auth(out):
    """Greeting 05 02 00 02 and the RFC 1929 request in one segment.

    What curl sends with credentials configured: the greeting is complete
    inside a longer buffer and must not lose to a two-byte command probe.
    """
    s = Session()
    s.to_server(greeting([0, 2]) + userpass_request("user", "pass"))
    s.to_client(greeting_reply(2))
    s.to_client(userpass_reply(0))
    s.to_server(connect_request(1, b"example.org", 80))
    s.to_client(connect_reply(0))
    s.to_server(hello_http())
    s.to_client(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    s.close()
    wrpcap(os.path.join(out, "socks-pipelined-greeting-auth.pcap"), s.pkts)


def case_pipelined_greeting_connect_methods(out):
    """Pipelined greetings whose method bytes look like BIND/UDP address types."""
    for methods, filename in [
        ([0, 1], "socks-pipelined-greeting-01.pcap"),
        ([0, 1, 2], "socks-pipelined-greeting-012.pcap"),
    ]:
        s = Session()
        request = greeting(methods) + connect_request(1, b"example.org", 80)
        s.to_server(request[:10], ack=True)
        s.to_server(request[10:], ack=True)
        s.to_client(greeting_reply(0))
        s.to_client(connect_reply(0))
        s.to_server(hello_http())
        s.to_client(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        s.close()
        wrpcap(os.path.join(out, filename), s.pkts)


def case_pipelined_greeting_auth_methods(out):
    """A pipelined greeting followed by a segmented RFC 1929 request."""
    methods = [0, 1, 2]
    auth = userpass_request("user", "pass")
    s = Session()
    s.to_server(greeting(methods) + auth[:2], ack=True)
    s.to_server(auth[2:], ack=True)
    s.to_client(greeting_reply(2))
    s.to_client(userpass_reply(0))
    s.to_server(connect_request(1, b"example.org", 80))
    s.to_client(connect_reply(0))
    s.to_server(hello_http())
    s.to_client(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    s.close()
    wrpcap(os.path.join(out, "socks-pipelined-greeting-012-auth.pcap"), s.pkts)


CASES = [
    case_noauth_domain_http,
    case_split_1byte,
    case_pipelined,
    case_optimistic,
    case_reply_plus_banner,
    case_gssapi,
    case_no_reply,
    case_connect_rst,
    case_ipv6_target,
    case_refused,
    case_userpass_rejected,
    case_frame_password_truncated,
    case_frame_password_split,
    case_midstream,
    case_reply_no_request,
    case_midstream_pickup,
    case_udp_associate,
    case_offport_http,
    case_split_greeting,
    case_terminal_pipelined,
    case_pipelined_greeting_auth,
    case_pipelined_greeting_connect_methods,
    case_pipelined_greeting_auth_methods,
    case_grant_coalesced_server_next,
]


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "pcaps"
    os.makedirs(out, exist_ok=True)
    for case in CASES:
        case(out)
        print("wrote", case.__name__)


if __name__ == "__main__":
    main()
