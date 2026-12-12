# Description

Pins the fail-closed behaviour of an unconstrained packet deny rule,
which is what the Redmine #9285 report was originally about.

```
pass tls ...                                sid:1
drop tcp ... flow:to_server,established;    sid:2
```

The rule does not constrain ``app-layer-protocol``, so it matches the
ClientHello tail while the flow's protocol is still unknown (the tail
arrives ahead of a gap, no contiguous data from the stream base is
available yet). The packet scope drop verdict is applied immediately.
The head then fills the gap and the flow is detected as TLS, but the
verdict on the earlier segment is final.

This is deliberate: a deny rule that does not name a protocol is a
fail-closed catch-all, evaluated on every packet. A policy that must not
deny traffic before classification constrains the rule with a negated
``app-layer-protocol`` (see `issue-9285-01-ips`) or accepts the
pre-detection window explicitly (see `issue-9285-04-ips`).

Expected: 1 alert and 1 drop, both on pcap_cnt 4, sid 2, action
blocked; the flow itself is still logged with `app_proto: tls`.

# PCAP

`input.pcap` is `ooo-clienthello.pcap` from the Redmine ticket, the same
flow as `issue-9285-01-ips`.

# Redmine Ticket

https://redmine.openinfosecfoundation.org/issues/9285
