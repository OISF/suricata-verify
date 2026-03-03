Test
----

SYN followed by a to-client ACK, with ``stream.async-oneside: false``: as both
directions were seen, the session is not counted as asymmetric
(``tcp.asymmetric_sessions: 0``).

Pcap
----

Reused from ``stream-async-8339-03``.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/8339
