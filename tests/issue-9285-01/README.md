# Description

In IPS mode, a TLS ClientHello split over two segments where the first
segment is lost and the second arrives first. The early segment is
inspected before app-layer protocol detection has run, so a "pass TLS,
drop other TCP" policy drops it even though the flow is later detected as
TLS.

The flow must be detected as TLS and passed with no packets dropped.

# PCAP

Synthetic, provided with the Redmine ticket (ooo-clienthello.pcap).

| # | Direction | Packet |
|---|-----------|--------|
| 1-3 | | 3-way handshake |
| 4 | client -> server | ClientHello tail at relative seq 1449, 2 bytes |
| 5 | server -> client | duplicate ACK 1 |
| 6 | client -> server | ClientHello head at relative seq 1, 1448 bytes |
| 7+ | | ServerHello, FIN exchange |

# Redmine Ticket

https://redmine.openinfosecfoundation.org/issues/9285
