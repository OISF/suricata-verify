#!/usr/bin/env python3
"""Generate input.pcap for tests/nfs-udp-malformed-directions.

Two NFSv3/UDP flows, each locked in as NFS by a LOOKUP call/reply pair
(datagrams above the 48 B probe minimum), then hit with exactly one
corrupt datagram (64 B of 0xFF: a 0x7FFFFFFF claim on a 64 B buffer) on
one side only:

- flow A (client port 940): corrupt datagram to server. The event-only
  transaction carries the request direction, so only the "malformed
  request data" rule (sid 2223000, flow:to_server) may fire. The flow
  then sees one more valid datagram to client, so the reply-direction
  rule also gets to inspect the event transaction: without a following
  datagram the corrupt one is the flow's last inspection point and the
  test cannot tell the engines apart.
- flow B (client port 941): the twin, corrupt datagram to client: only
  sid 2223001 may fire, followed by a fresh request to server.

Before the direction scoping, both UDP corrupt-datagram handlers set
updated_ts and updated_tc with no skip-inspect flag, so every corrupt
datagram alerted both rules on its flow.

Regenerate: python3 gen.py (deterministic, scapy only).
"""
from scapy.all import IP, UDP, Raw, wrpcap

CLIENT = "10.27.0.1"
SERVER = "10.27.0.2"


def be32(v):
    return v.to_bytes(4, "big")


def call(xid, proc, prog_data):
    # unmarked ONC/UDP: xid, CALL, rpcvers 2, prog, ver, proc,
    # cred (none), verf (none), args
    return (
        be32(xid) + be32(0) + be32(2) + be32(100003) + be32(3) + be32(proc)
        + be32(0) + be32(0) + be32(0) + be32(0)
        + prog_data
    )


def reply(xid, prog_data):
    return be32(xid) + be32(1) + be32(0) + be32(0) + be32(0) + be32(0) + prog_data


GARBAGE = b"\xff" * 64


def fh(data):
    return be32(len(data)) + data


def nfspath(name):
    return be32(len(name)) + name + b"\x00" * (-len(name) % 4)


LOOKUP_ARGS = fh(b"\x11" * 16) + nfspath(b"file0001")
# LOOKUP3resok: status, no post-attrs, object handle, no dir/obj attrs
LOOKUP_RES = be32(0) + be32(0) + fh(b"\x22" * 16) + be32(0) + be32(0)

pkts = []
for port, corrupt_to_client in ((940, False), (941, True)):
    xid = 0x10 + port
    pkts.append(IP(src=CLIENT, dst=SERVER) / UDP(sport=port, dport=2049)
                / Raw(load=call(xid, 3, LOOKUP_ARGS)))
    pkts.append(IP(src=SERVER, dst=CLIENT) / UDP(sport=2049, dport=port)
                / Raw(load=reply(xid, LOOKUP_RES)))
    if corrupt_to_client:
        pkts.append(IP(src=SERVER, dst=CLIENT) / UDP(sport=2049, dport=port)
                    / Raw(load=GARBAGE))
        # fresh request after the corrupt reply (xid 958): the to-server
        # rule's chance to inspect the event transaction
        pkts.append(IP(src=CLIENT, dst=SERVER) / UDP(sport=port, dport=2049)
                    / Raw(load=call(958, 3, LOOKUP_ARGS)))
    else:
        pkts.append(IP(src=CLIENT, dst=SERVER) / UDP(sport=port, dport=2049)
                    / Raw(load=GARBAGE))
        # the reply again (retransmission, same xid): the to-client rule's
        # chance to inspect the event transaction
        pkts.append(IP(src=SERVER, dst=CLIENT) / UDP(sport=2049, dport=port)
                    / Raw(load=reply(xid, LOOKUP_RES)))

wrpcap("input.pcap", pkts)
print(f"wrote input.pcap ({len(pkts)} packets)")
