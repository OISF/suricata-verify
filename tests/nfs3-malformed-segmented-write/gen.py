"""Generate input.pcap: a segmented, malformed NFSv3 WRITE.

The record is over 512 bytes so it takes the partial-record fast path, and it
arrives in two segments. Its arguments set `stable` to 3, which RFC 1813 does
not allow, so the argument parser fails. Before the fix that failure raised the
event on the state: a first record of a flow has no transaction, so nothing was
reported, and later in a flow it went to the newest, unrelated transaction.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from nfs_sv_common import Pcap, be32, be64, v3_call, v3_fh

SRC, SRV = "192.168.1.10", "192.168.1.20"
FH3 = v3_fh(0x42)
PAD = b"\x00" * 512


def flow(p, client_port, steps):
    cli, srv = (SRC, client_port), (SRV, 2049)
    p.tcp(cli, srv, syn=True)
    p.tcp(srv, cli, synack=True)
    for d, payload in steps:
        if d == "c":
            p.tcp(cli, srv, payload=payload)
            p.tcp(srv, cli, pure_ack=True)
        else:
            p.tcp(srv, cli, payload=payload)


def main():
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "input.pcap")
    p = Pcap(out)
    lookup = v3_call(1, 3, FH3 + be32(5) + b"cfile" + b"\x00" * 3)
    # stable = 3 is out of spec, so the argument parser rejects the record
    args = FH3 + be64(0) + be32(len(PAD)) + be32(3) + be32(len(PAD)) + PAD
    rec = v3_call(2, 7, args)
    assert len(rec) > 512
    # flow A: the segmented malformed WRITE opens the flow
    flow(p, 941, [("c", rec[:500]), ("c", rec[500:])])
    # flow B: a valid LOOKUP first, so the anomaly must not land on its tx
    flow(p, 942, [("c", lookup), ("c", rec[:500]), ("c", rec[500:])])
    p.close()


if __name__ == "__main__":
    main()
