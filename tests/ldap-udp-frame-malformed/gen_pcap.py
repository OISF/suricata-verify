# Writes the traffic for this test: a valid CLDAP search, its response, a
# datagram whose body is not an LDAPMessage, then a second exchange. The
# malformed datagram has to produce a frame: on main it is created before the
# message is decoded, so a rule looking at the bytes still sees it.
import sys
from scapy.all import Ether, IP, UDP, Raw, wrpcap

out = sys.argv[1] if len(sys.argv) > 1 else "cldap-bad.pcap"
C, S, cp = "10.0.0.1", "10.0.0.2", 50000


def ber(tag, body):
    return bytes([tag]) + bytes([len(body)]) + body


def search_req(mid, marker):
    # equalityMatch ([3] = 0xa3) on objectClass with the marker as the value: the parser
    # needs a valid scope (0..2), and the eve logger only serializes present
    # filters, which etc/schema.json does not define - so the marker lives in a
    # filter type the logger leaves alone.
    ava = ber(0x04, b"objectClass") + ber(0x04, marker)
    filt = ber(0xA3, ava)
    body = (
        ber(0x04, b"dc=example") + b"\x0a\x01\x02" + b"\x0a\x01\x00"
        + b"\x02\x01\x00" + b"\x02\x01\x00" + b"\x01\x01\x00" + filt + b"\x30\x00"
    )
    return ber(0x30, b"\x02\x01" + bytes([mid]) + ber(0x63, body))


def search_done(mid):
    op = b"\x65\x07\x0a\x01\x00\x04\x00\x04\x00"
    m = b"\x02\x01" + bytes([mid]) + op
    return b"\x30" + bytes([len(m)]) + m


pl = [
    (C, S, cp, 389, search_req(1, b"objectClass")),
    (S, C, 389, cp, search_done(1)),
    # a BER SEQUENCE whose content is not an LDAPMessage: it does not parse
    (C, S, cp, 389, b"\x30\x0b" + b"MALFORMEDxx"),
    (C, S, cp, 389, search_req(2, b"objectClass")),
    (S, C, 389, cp, search_done(2)),
]
frames = []
for i, (s, d, sp, dp, data) in enumerate(pl):
    f = Ether(src="00:00:00:00:00:01", dst="00:00:00:00:00:02") / IP(src=s, dst=d) / UDP(sport=sp, dport=dp) / Raw(data)
    f.time = 1700000000 + i * 0.001
    frames.append(f)
wrpcap(out, frames)
