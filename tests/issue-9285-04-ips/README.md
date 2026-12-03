# Description

Alternative IPS policy for Redmine #9285: accept the pre-detection window
explicitly instead of constraining the deny rule.

```
pass tls ...                                            sid:1
pass tcp ... app-layer-protocol:unknown;                sid:9
drop tcp ... flow:to_server,established;                sid:2
```

The ClientHello tail arrives ahead of a gap, so the flow is still
unknown when it is inspected. The `unknown` pass rule matches and the
segment is accepted. For a pass rule that only matches on packet state, as
this one does, the pass applies to the packet (the action is not applied to
the flow), so inspection continues and the later segments are still evaluated: if the flow had turned out to be
something else, the deny rule would have applied from then on.

The acceptance is bounded: protocol detection gives up once a direction
carries more undecided data than the detection bail-out allows, the flow
becomes `failed`, and the `unknown` rule stops matching.

Expected: no drops, flow passed as TLS.

# PCAP

`input.pcap` is `ooo-clienthello.pcap` from the Redmine ticket, the same
flow as `issue-9285-01-ips`.

# Redmine Ticket

https://redmine.openinfosecfoundation.org/issues/9285
