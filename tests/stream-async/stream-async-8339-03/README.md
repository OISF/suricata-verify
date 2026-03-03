Test
----

SYN followed by a to-client ACK whose SEQ doesn't match (e.g. an RFC 5961
challenge ACK), with ``stream.async-oneside: true``: the ACK fails the async
SEQ check (``3whs_async_wrong_seq``) and, as both directions were seen, the
session is not counted as asymmetric (``tcp.asymmetric_sessions: 0``).

Pcap
----

Crafted with Scapy: SYN 10.0.0.1:40000 -> 10.0.0.2:80 (SEQ 1000), then
ACK 10.0.0.2:80 -> 10.0.0.1:40000 (SEQ 5000). No TCP options.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/8339
