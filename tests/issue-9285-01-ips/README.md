# Description

IPS allowlist policy for Redmine #9285, expressed with a negated
app-layer protocol on the deny rule:

```
pass tls,final ...                          sid:1
drop tcp ... app-layer-protocol:!tls,final; sid:2
```

The TLS ClientHello is split over two segments (1448 bytes head, 2 bytes
tail). The first segment is lost: the tail (relative seq 1449) arrives
first, the head arrives later and fills the gap.

When the tail arrives there is no contiguous data from the start of the
stream yet, so app-layer protocol detection has not run and the flow's
app proto is still unknown. A negated ``app-layer-protocol`` value does
not match while the protocol is unknown, so the deny rule does not fire
on the pre-detection segment. The head then completes the ClientHello,
the flow is classified as TLS and the pass rule applies.

The ``final`` mode makes the deny rule read the flow wide protocol, so a
flow that latched a protocol but was given up on later still matches
(``failed`` counts as known).

Expected: no drops, flow passed as TLS.

# PCAP

`input.pcap` is `ooo-clienthello.pcap` from the Redmine ticket. Single
synthetic flow, 192.0.2.10:34154 -> 198.51.100.20:443.

| # | Direction | Packet |
|---|-----------|--------|
| 1-3 | | 3-way handshake (MSS 1460) |
| 4 | client -> server | ClientHello tail at relative seq 1449, 2 bytes |
| 5 | server -> client | duplicate ACK 1 |
| 6 | client -> server | ClientHello head at relative seq 1, 1448 bytes |
| 7+ | | ServerHello, FIN exchange |

# Redmine Ticket

https://redmine.openinfosecfoundation.org/issues/9285
