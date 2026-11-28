"""Generate input.pcap: malformed records where the call opened no transaction.

Flow A (TCP): a COMMIT call, then a 628-byte reply to it with an undefined
reply_stat, padded with junk, split over two segments. The call
opens no transaction, so an event raised on the state reports nothing.

Flow B (UDP): a LOOKUP exchange, then a corrupt reply (reply_stat 2). The
malformed transaction must not be logged as an `nfs` record with procedure
NULL.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from nfs_sv_common import Pcap, be32, be64, rpc_record, v3_call, v3_fh, v3_reply

SRC, SRV = "192.168.1.10", "192.168.1.20"
FH3 = v3_fh(0x42)
CLIENT_TCP, CLIENT_UDP = 941, 942


def tcp_flow(p, steps):
    cli, srv = (SRC, CLIENT_TCP), (SRV, 2049)
    p.tcp(cli, srv, syn=True)
    p.tcp(srv, cli, synack=True)
    for d, payload in steps:
        if d == "c":
            p.tcp(cli, srv, payload=payload)
            p.tcp(srv, cli, pure_ack=True)
        else:
            p.tcp(srv, cli, payload=payload)
            p.tcp(cli, srv, pure_ack=True)


def main():
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "input.pcap")
    p = Pcap(out)

    # flow A: COMMIT opens no transaction; the reply is malformed and segmented
    commit = v3_call(1, 21, FH3 + be64(0) + be32(0))
    junk = be32(1) + be32(1) + be32(2) + be32(0) + be32(0) + be32(0) + b"\x00" * 600
    rec = rpc_record(junk)
    assert len(rec) > 512
    tcp_flow(p, [("c", commit), ("s", rec[:500]), ("s", rec[500:])])

    # flow B: a valid LOOKUP exchange over UDP, then a corrupt reply
    cli, srv = (SRC, CLIENT_UDP), (SRV, 2049)
    lookup = v3_call(2, 3, FH3 + be32(5) + b"cfile" + b"\x00" * 3)
    good = v3_reply(2, be32(0) + FH3 + be32(0) + be32(0))
    p.udp(cli, srv, payload=lookup)
    p.udp(srv, cli, payload=good)
    # an unmarked UDP reply with reply_stat 2, which RFC 5531 does not define
    p.udp(srv, cli, payload=be32(3) + be32(1) + be32(2) + b"\x00" * 8)
    p.close()


if __name__ == "__main__":
    main()
