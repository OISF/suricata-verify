#!/usr/bin/env python3
"""Generate input.pcap for tests/nfs3-acl-calls-skipped.

NFSACL (program 100227) speaks on the NFS connection with the v3
version number, so its procedures alias ours: GETACL is procedure 1
(GETATTR), SETACL procedure 2 (SETATTR), GETACL_LIST procedure 3
(LOOKUP). Dispatch that keys on the version alone parses ACL
administration with NFS argument handlers.

Flow (client port 952): two v3 LOOKUP pairs, with GETACL, SETACL and
GETACL_LIST exchanges in between. Nothing on program 100227 may create
state: no transactions, no records, no events. The second LOOKUP shows
parsing continues after the unrelated calls; on a version-only dispatch
the ACL calls are logged as GETATTR/SETATTR/LOOKUP records of their own
and their arguments are flagged against the SETATTR parser.

Regenerate: python3 gen.py (deterministic, no dependencies).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from nfs_sv_common import (
    Pcap, be32, fh3, fh3p, rpc_record, unix_cred, null_verf, v3_call, v3_reply,
)

CLIENT = ("10.0.0.1", 952)
SERVER = ("10.0.0.2", 2049)

DIR_FH = fh3(b"\x11" * 16)
FILE_FH = fh3(b"\x22" * 16)


def lookup_call(xid):
    return v3_call(xid, 3, DIR_FH + fh3p(b"file0001"))


def lookup_reply(xid):
    # status OK, no post-op attrs, object handle, no dir/obj attrs
    return v3_reply(xid, be32(0) + be32(0) + FILE_FH + be32(0) + be32(0))


def acl_call(xid, proc, prog_data):
    # RPC CALL for NFSACL: the v3_call shape with a different program
    body = (
        be32(xid) + be32(0) + be32(2) + be32(100227) + be32(3) + be32(proc)
        + unix_cred() + null_verf() + prog_data
    )
    return rpc_record(body)


def ace(who=b"owner@"):
    # nfsace3: ALLOW, inheritable off, read/write, who
    return be32(3) + be32(0) + be32(0x12) + fh3p(who)


# GETACL3args = file, maxcount
GETACL_ARGS = DIR_FH + be32(4096)
# SETACL3args = file, acl { count, nfsace3[] }
SETACL_ARGS = DIR_FH + be32(2) + ace() + ace(b"group@")
# GETACL_LIST3args = file, maxentries, cookieverf
GETACL_LIST_ARGS = DIR_FH + be32(2) + be32(0)

p = Pcap(os.path.join(os.path.dirname(os.path.abspath(__file__)), "input.pcap"))
p.tcp(CLIENT, SERVER, syn=True)
p.tcp(SERVER, CLIENT, synack=True)
p.tcp(CLIENT, SERVER, pure_ack=True)
p.tcp(CLIENT, SERVER, payload=lookup_call(1))
p.tcp(SERVER, CLIENT, payload=lookup_reply(1))
# GETACL, answered: status OK, acl { count, aces }, no attrs bitmap noise
p.tcp(CLIENT, SERVER, payload=acl_call(2, 1, GETACL_ARGS))
p.tcp(SERVER, CLIENT, payload=v3_reply(2, be32(0) + be32(2) + ace() + ace(b"group@")))
# SETACL, answered: status OK, no post-op attrs
p.tcp(CLIENT, SERVER, payload=acl_call(3, 2, SETACL_ARGS))
p.tcp(SERVER, CLIENT, payload=v3_reply(3, be32(0) + be32(0)))
# GETACL_LIST, answered: status OK, EOF, empty list
p.tcp(CLIENT, SERVER, payload=acl_call(4, 3, GETACL_LIST_ARGS))
p.tcp(SERVER, CLIENT, payload=v3_reply(4, be32(0) + be32(0)))
p.tcp(CLIENT, SERVER, payload=lookup_call(5))
p.tcp(SERVER, CLIENT, payload=lookup_reply(5))
p.close()
print("wrote input.pcap")
