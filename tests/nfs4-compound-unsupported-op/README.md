# NFSv4 COMPOUND with a defined but unparsed op

Five well-formed NFSv4.0 `COMPOUND {PUTFH, LOCK}` calls, each answered
`NFS4_OK` (tshark dissects all of them cleanly). `LOCK` is defined by RFC 7530,
but the request parser does not implement it, so the compound fails to parse.

That is unsupported traffic, not malformed traffic. Rejecting every such record
on a transaction of its own logs one `malformed_data` tx and anomaly per
compound for ordinary locking traffic (the same holds for `LOCKU`, `LOCKT`,
`READLINK`, `RESTOREFH`, `SECINFO`, `TEST_STATEID` and the v4.2 ops). The checks
pin that none is logged here.

Flow 2 (ports 871) pins the misattribution: a `{PUTFH, CLOSE}` whose transaction
is still open when a `{SEQUENCE, PUTFH, LOCK}` compound arrives pipelined behind
it. The LOCK failure must not raise anything on that unrelated transaction:
with the old `set_event()` the anomaly landed on the newest open transaction and
both event sids fired around ordinary locking traffic (verified on the pre-fix
head). `test.rules` carries both rules so the zero-alert checks cannot pass
vacuously.

Regenerate the capture with `python3 gen.py` (deterministic, no deps).
