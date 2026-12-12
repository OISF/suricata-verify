# Description

Firewall-mode expression of the Redmine #9285 policy: allow TLS to an
allowlisted SNI, deny everything else.

The connection is carried to the app-layer hook explicitly:

```
accept:hook tcp:all $HOME_NET any -> $EXTERNAL_NET any (tcp.session:setup,established; app-layer-protocol:unknown|tls; sid:1;)
accept:hook tcp:all $EXTERNAL_NET any -> $HOME_NET any (tcp.session:setup,established; app-layer-protocol:unknown|tls; sid:2;)
accept:flow tls:<client_hello $HOME_NET any -> $EXTERNAL_NET any (tls.sni; content:"cloudflare-ech.com"; sid:3;)
```

The ClientHello is split and the tail (relative seq 1449) arrives before the
head. At that point the flow is still unknown, so the `unknown` term of the
packet carrier accepts the segment; it is not judged by a deny rule. The head
arrives later, completes the ClientHello, and the TLS hook runs: the
allowlisted SNI matches and `accept:flow` accepts the flow.

Expected: no drops, 12 packets accepted, flow accepted as TLS, SNI logged.
This is the policy the ticket's reporter wanted; comparing it with the
classic-IPS rule shape shows why the unconstrained packet deny fired on the
pre-detection segment.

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
