Expectation
-----------

A `drop` rule on the `pre_stream` hook drops the first packet of the server (a TCP segment
without flags). The IP-only `drop` rule on the address of the server still applies to the
session: it matches once and the session is dropped.

Pcap
----

`mkpcap.py` (scapy). SYN, server segment without flags, SYN/ACK, HTTP request/response.

Ticket
------

https://redmine.openinfosecfoundation.org/issues/10320
